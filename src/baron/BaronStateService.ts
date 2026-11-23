import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { required } from '../core/required';
import { Approval } from '../ops/approval';
import { OP_BARON_INSPECT, OP_BARON_PREPARE, OP_STATE_CAS } from '../ops/catalog';
import { SafetyGate } from '../ops/safety';
import { ConnectionManager, SudoMode } from '../transport/ConnectionManager';
import type { Prompter } from '../ui/prompter';
import { LAYOUT, STATE_FILE } from './layout';
import { BaronServerState, initialState, nextState, validateState } from './state';

export interface PathInfo {
  path: string;
  kind: 'missing' | 'symlink' | 'directory' | 'file' | 'other';
  owner?: string;
  group?: string;
  mode?: string;
}

export interface InspectResult {
  collectedAt: string;
  sshUser: string;
  paths: PathInfo[];
  /** Layout complete and correct, and state.json valid. */
  prepared: boolean;
  /** Nothing of the layout exists yet. */
  pristine: boolean;
  issues: string[];
  state?: BaronServerState;
  stateErrors: string[];
}

/** Pure parser + verifier for OP_BARON_INSPECT output. */
export function parseInspect(stdout: string): InspectResult {
  const paths: PathInfo[] = [];
  let sshUser = '';
  for (const line of stdout.split('\n')) {
    const m = /^@@BARON@@ path (\S+) (.+)$/.exec(line);
    if (m) {
      const rest = m[2].trim();
      if (rest === 'missing' || rest === 'symlink') {
        paths.push({ path: m[1], kind: rest });
      } else {
        const [owner, group, mode, ...type] = rest.split(' ');
        const t = type.join(' ');
        paths.push({ path: m[1], owner, group, mode, kind: t === 'directory' ? 'directory' : /regular/.test(t) ? 'file' : 'other' });
      }
    }
    const u = /^@@BARON@@ user (\S+) (\S+)$/.exec(line);
    if (u) {
      sshUser = u[1];
    }
  }
  const idx = stdout.indexOf('@@BARON@@ state\n');
  const stateText = idx >= 0 ? stdout.slice(idx + '@@BARON@@ state\n'.length).trim() : '';

  const issues: string[] = [];
  const byPath = new Map(paths.map((p) => [p.path, p]));
  for (const l of LAYOUT) {
    const p = byPath.get(l.path);
    const expectOwner = l.owner === 'root' ? 'root' : sshUser;
    if (!p || p.kind === 'missing') {
      issues.push(`${l.path} is missing`);
    } else if (p.kind === 'symlink') {
      issues.push(`${l.path} is a symlink (refused)`);
    } else if (p.kind !== 'directory') {
      issues.push(`${l.path} is not a directory`);
    } else {
      if (p.owner !== expectOwner) {
        issues.push(`${l.path} owner is ${p.owner}, expected ${expectOwner}`);
      }
      if (p.mode !== l.mode) {
        issues.push(`${l.path} mode is ${p.mode}, expected ${l.mode}`);
      }
    }
  }
  const sf = byPath.get(STATE_FILE);
  let state: BaronServerState | undefined;
  let stateErrors: string[] = [];
  if (!sf || sf.kind === 'missing') {
    issues.push('state.json is missing');
  } else if (sf.kind !== 'file') {
    issues.push(`state.json is a ${sf.kind} (refused)`);
  } else {
    if (sf.owner !== sshUser) {
      issues.push(`state.json owner is ${sf.owner}, expected ${sshUser}`);
    }
    try {
      const parsed = JSON.parse(stateText) as unknown;
      stateErrors = validateState(parsed);
      if (!stateErrors.length) {
        state = parsed as BaronServerState;
      }
    } catch {
      stateErrors = ['state.json is not valid JSON'];
    }
    issues.push(...stateErrors.map((e) => `state.json: ${e}`));
  }
  const pristine = LAYOUT.filter((l) => l.path !== '/opt/baron' && l.path !== '/opt/baron/jobs').every(
    (l) => (byPath.get(l.path)?.kind ?? 'missing') === 'missing',
  );
  return { collectedAt: new Date().toISOString(), sshUser, paths, prepared: issues.length === 0, pristine, issues, state, stateErrors };
}

export interface PrepareOutcome {
  changed: string[];
  kept: string[];
}

export function parsePrepareOutput(out: string): PrepareOutcome & { error?: string; done: boolean } {
  const changed: string[] = [];
  const kept: string[] = [];
  let error: string | undefined;
  for (const line of out.split('\n')) {
    const m = /^@@BARON@@ (created|kept|error) (.*)$/.exec(line.trim());
    if (m?.[1] === 'created') {
      changed.push(m[2]);
    } else if (m?.[1] === 'kept') {
      kept.push(m[2]);
    } else if (m?.[1] === 'error') {
      error = m[2];
    }
  }
  return { changed, kept, error, done: /^@@BARON@@ prepared$/m.test(out) };
}

export const WRITER = 'baron-frappe-manager';

/**
 * Baron's server-side state: inspection (read-only), one-time preparation (sudo, approved) and compare-and-swap updates.
 */
export class BaronStateService {
  private readonly cache = new Map<string, InspectResult>();
  private readonly listeners = new Set<(serverId: string) => void>();

  constructor(
    private readonly store: ServerStore,
    private readonly connections: ConnectionManager,
    private readonly gate: SafetyGate,
    private readonly logger: Logger,
    private readonly defaults: () => { subnetPool: string; mariadbVersion: string; version: string },
  ) {}

  onDidChange(l: (serverId: string) => void): { dispose(): void } {
    this.listeners.add(l);
    return { dispose: () => this.listeners.delete(l) };
  }

  get(serverId: string): InspectResult | undefined {
    return this.cache.get(serverId);
  }

  forget(serverId: string): void {
    this.cache.delete(serverId);
  }

  async inspect(serverId: string): Promise<InspectResult> {
    const r = await this.connections.run(serverId, OP_BARON_INSPECT, []);
    const res = parseInspect(r.stdout);
    this.cache.set(serverId, res);
    this.listeners.forEach((l) => l(serverId));
    return res;
  }

  /** Human-readable plan for the preparation (shown before approval). */
  planText(serverName: string, res: InspectResult, init: BaronServerState): string {
    const lines = [
      `# Prepare ${serverName} for Baron`,
      '',
      `SSH user: ${res.sshUser}`,
      '',
      '## Directories (owner / mode) — created if missing, owner/mode corrected if different (never recursive)',
      ...LAYOUT.map((l) => {
        const cur = res.paths.find((p) => p.path === l.path);
        const now = !cur || cur.kind === 'missing' ? 'missing → create' : `${cur.owner}:${cur.group} ${cur.mode}`;
        return `- ${l.path}  →  ${l.owner === 'root' ? 'root' : res.sshUser} ${l.mode}   (now: ${now})`;
      }),
      '',
      `## ${STATE_FILE}`,
      res.paths.find((p) => p.path === STATE_FILE)?.kind === 'file'
        ? '- exists → kept unchanged (never overwritten)'
        : `- created with revision 0, serverUuid ${init.serverUuid}, MariaDB target ${init.infra.mariadb.targetVersion}, subnet pool ${init.network.subnetPool}`,
      '',
      '## Refusals',
      '- any symlink at a layout path, or a non-directory where a directory is expected, aborts without changes.',
      '',
      '## Not touched',
      '- Docker, packages, services, other directories. Nothing outside /opt/baron.',
    ];
    return lines.join('\n') + '\n';
  }

  async prepare(
    prompter: Prompter,
    serverId: string,
    showPlan: (title: string, text: string) => Promise<void>,
  ): Promise<InspectResult> {
    const server = this.store.require(serverId);
    const before = await prompter.progress(`Baron: inspecting ${server.name} (read-only)…`, () => this.inspect(serverId));
    if (before.prepared) {
      prompter.info(`"${server.name}" is already prepared for Baron (state revision ${before.state?.revision}). Nothing to do.`);
      return before;
    }
    const d = this.defaults();
    const init = initialState({ subnetPool: d.subnetPool, mariadbVersion: d.mariadbVersion, writer: `${WRITER}/${d.version}` });
    await showPlan(`Prepare ${server.name} for Baron`, this.planText(server.name, before, init));
    const blockers = before.issues.filter((i) => /symlink|not a directory/.test(i));
    if (blockers.length) {
      // Refuse before asking for any credentials; the gate records the block in the audit log.
      await this.gate.request({
        server, op: OP_BARON_PREPARE, args: [before.sshUser, 'AAAA'], target: `server ${server.name} (/opt/baron)`, confirmName: server.name,
        impact: { level: 'isolated', blockers, effects: [], affectedGroups: [], requireTypedConfirmation: true },
      });
    }

    let sudo: SudoMode = { mode: 'root' };
    if (before.sshUser !== 'root') {
      const method = required(
        await prompter.pick<'password' | 'nopasswd'>(
          [
            { label: 'sudo with password', detail: 'Asked now, used once via stdin, never stored or logged.', value: 'password' },
            { label: 'passwordless sudo (NOPASSWD)', value: 'nopasswd' },
          ],
          { title: `How should Baron become root on ${server.name}?` },
        ),
      );
      sudo =
        method === 'password'
          ? { mode: 'password', password: required(await prompter.input({ title: `sudo password for ${before.sshUser}@${server.name}`, prompt: 'Used once; not stored.', password: true })) }
          : { mode: 'nopasswd' };
    }

    const args = [before.sshUser, Buffer.from(JSON.stringify(init), 'utf8').toString('base64')];
    const req = { server, op: OP_BARON_PREPARE, args, target: `server ${server.name} (/opt/baron)`, confirmName: server.name };
    const approval = await this.gate.request({
      ...req,
      impact: {
        level: 'isolated',
        blockers: before.issues.filter((i) => /symlink|not a directory/.test(i)),
        effects: [
          'Creates /opt/baron/{state,profiles,sites,secrets} owned by the SSH user; /opt/baron and /opt/baron/jobs stay root-owned.',
          before.paths.find((p) => p.path === STATE_FILE)?.kind === 'file' ? 'Existing state.json is kept unchanged.' : 'Creates state.json (revision 0).',
          'Touches nothing outside /opt/baron.',
        ],
        affectedGroups: [],
        requireTypedConfirmation: server.environment === 'production',
      },
      details: ['The full plan is open in the editor.'],
    });
    const r = await this.connections.run(serverId, OP_BARON_PREPARE, args, { approval, sudo });
    const out = parsePrepareOutput(r.stdout);
    if (r.code !== 0 || !out.done) {
      const err = out.error ?? (r.stderr || r.stdout).trim().split('\n').slice(-2).join(' ');
      await this.gate.record(req, 'failed', err);
      if (/incorrect password|a password is required|Sorry, try again|no password was provided/i.test(r.stderr + r.stdout)) {
        throw new BaronError('Auth', 'sudo refused the credentials. Nothing was changed.');
      }
      throw new BaronError('Remote', `Preparation failed: ${err || `exit ${r.code}`}`);
    }
    await this.gate.record(req, 'succeeded', `created: ${out.changed.join(', ') || 'nothing'}; kept: ${out.kept.length}`);
    const after = await this.inspect(serverId);
    if (!after.prepared) {
      throw new BaronError('Remote', `Preparation finished but the layout is not correct: ${after.issues.join('; ')}`);
    }
    this.logger.info(`"${server.name}" prepared for Baron (state ${after.state!.serverUuid}, rev ${after.state!.revision})`);
    return after;
  }

  /**
   * Compare-and-swap update. `approve(args)` must return an Approval for OP_STATE_CAS with exactly these args (callers
   * decide how the user approves — e.g. as part of a larger approved operation). Throws on conflict (no retry with a
   * stale approval).
   */
  async update(
    serverId: string,
    mutate: (draft: BaronServerState) => void,
    approve: (args: string[]) => Promise<Approval>,
  ): Promise<BaronServerState> {
    const cur = await this.inspect(serverId);
    if (!cur.prepared || !cur.state) {
      throw new BaronError('Validation', `Server is not prepared for Baron: ${cur.issues.join('; ')}`);
    }
    const next = nextState(cur.state, mutate, `${WRITER}/${this.defaults().version}`);
    const args = [String(cur.state.revision), Buffer.from(JSON.stringify(next), 'utf8').toString('base64')];
    const approval = await approve(args);
    const r = await this.connections.run(serverId, OP_STATE_CAS, args, { approval });
    if (r.code === 3) {
      throw new BaronError('Remote', 'The server state was changed by someone else in the meantime (revision conflict). Nothing was written; refresh and retry.');
    }
    if (r.code !== 0 || !/@@BARON@@ written/.test(r.stdout)) {
      throw new BaronError('Remote', `State update refused: ${(r.stdout + r.stderr).trim().split('\n').pop()}`);
    }
    await this.inspect(serverId);
    return next;
  }
}
