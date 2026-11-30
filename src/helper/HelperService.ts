import { gzipSync } from 'node:zlib';
import { randomUUID } from 'node:crypto';
import { ServerStore } from '../core/config/serverStore';
import type { ServerRecord } from '../core/model/server';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { required } from '../core/required';
import { Approval } from '../ops/approval';
import { OP_H_AUDIT_TAIL, OP_HELPER_INSTALL, OP_HELPER_PROBE, OP_HELPER_REMOVE, OpSpec } from '../ops/catalog';
import { SafetyGate } from '../ops/safety';
import { ConnectionManager, RunOpts, SudoMode } from '../transport/ConnectionManager';
import { ProcResult } from '../transport/ssh/process';
import type { Prompter } from '../ui/prompter';
import { HELPER_SHA256, HELPER_SOURCE, HELPER_VERSION } from './helperSource.generated';
import { HELPER_EXIT, HELPER_PATH, helperReply } from './protocol';
import { DockerAccessState, evaluateHelperProbe, HelperEvaluation, parseHelperProbe, sudoersFor } from './scripts';

export interface UpgradeAllResult {
  upgraded: string[];
  failed: { server: string; reason: string }[];
  skipped: { server: string; reason: string }[];
  current: string[];
}

export interface HelperStatus extends HelperEvaluation {
  checkedAt: string;
}

const STATE_TEXT: Record<DockerAccessState, string> = {
  'helper-verified': 'Baron Helper (verified)',
  'legacy-group': 'docker group — READ-ONLY (root-equivalent access; install Baron Helper to manage Docker)',
  'helper-outdated': 'Baron Helper OUTDATED — READ-ONLY (upgrade with "Install Baron Helper")',
  'helper-integrity-failed': 'Baron Helper INTEGRITY FAILED — READ-ONLY',
  none: 'no Docker access (install Baron Helper)',
};

export function describeAccess(s: HelperStatus | undefined): string {
  return s ? STATE_TEXT[s.state] : 'not checked';
}

/**
 * Docker access per server. Access model (0.5.2) like VS Code Remote-SSH: whoever can log in as the Baron account over
 * SSH (each developer with their own SSH key) may use the helper's fixed operations; changes are confirmed in the
 * extension (SafetyGate). No per-computer keys or registration. Management requires an installed helper that passes the
 * integrity check; otherwise Docker is read-only. The helper is installed once per server with the sudo password — never
 * silently.
 */
export class HelperService {
  private readonly status = new Map<string, HelperStatus>();
  private readonly probing = new Map<string, Promise<HelperStatus>>();
  private readonly listeners = new Set<(serverId: string) => void>();

  constructor(
    private readonly store: ServerStore,
    private readonly connections: ConnectionManager,
    private readonly gate: SafetyGate,
    private readonly logger: Logger,
    private readonly testMode = false,
  ) {}

  /**
   * Integration tests on the unprivileged local sshd only (BARON_TEST_MODE): the helper there runs from a test root that
   * the real probe cannot see, so the test sets the evaluated state directly. Refused outside test mode.
   */
  setStatusForTesting(serverId: string, st: HelperStatus): void {
    if (!this.testMode) {
      throw new BaronError('Internal', 'setStatusForTesting is available only in test mode');
    }
    this.status.set(serverId, st);
    this.emit(serverId);
  }

  onDidChange(l: (serverId: string) => void): { dispose(): void } {
    this.listeners.add(l);
    return { dispose: () => this.listeners.delete(l) };
  }

  private emit(serverId: string): void {
    this.listeners.forEach((l) => {
      try {
        l(serverId);
      } catch {
        /* ignore */
      }
    });
  }

  get(serverId: string): HelperStatus | undefined {
    return this.status.get(serverId);
  }

  forget(serverId: string): void {
    this.status.delete(serverId);
    this.emit(serverId);
  }

  /** Read-only integrity check (coalesced). */
  probe(serverId: string): Promise<HelperStatus> {
    const running = this.probing.get(serverId);
    if (running) {
      return running;
    }
    const p = (async () => {
      const r = await this.connections.run(serverId, OP_HELPER_PROBE, []);
      const st: HelperStatus = { ...evaluateHelperProbe(parseHelperProbe(r.stdout)), checkedAt: new Date().toISOString() };
      this.status.set(serverId, st);
      this.emit(serverId);
      if (st.state !== 'helper-verified') {
        this.logger.warn(`Docker access on "${this.store.require(serverId).name}": ${describeAccess(st)}${st.problems.length && st.installed ? ` — ${st.problems.join('; ')}` : ''}`);
      }
      return st;
    })().finally(() => this.probing.delete(serverId));
    this.probing.set(serverId, p);
    return p;
  }

  /** Status, probing first when unknown. */
  async access(serverId: string): Promise<HelperStatus> {
    return this.status.get(serverId) ?? this.probe(serverId);
  }

  /** How read-only Docker data is obtained. */
  async readVia(serverId: string): Promise<'helper' | 'group' | 'none'> {
    return (await this.access(serverId)).readVia;
  }

  /** Throws (with the reason and the remedy) unless Docker may be managed on this server. */
  async assertCanManage(serverId: string): Promise<void> {
    const st = await this.access(serverId);
    const name = this.store.require(serverId).name;
    if (st.state !== 'helper-verified') {
      throw new BaronError(
        'Validation',
        `Docker on "${name}" is read-only: ${describeAccess(st)}.${st.installed && st.problems.length ? ` Problems: ${st.problems.join('; ')}.` : ''} ` +
          'Changes require a verified Baron Helper ("Baron: Install Baron Helper…"). Baron never falls back to direct Docker access.',
      );
    }
  }

  /** Run a change/destructive helper verb approved in the UI (SafetyGate). */
  async runChange(serverId: string, op: OpSpec, args: readonly string[], approval: Approval, opts: Omit<RunOpts, 'approval'> = {}): Promise<ProcResult> {
    if (!op.helper || op.risk === 'read') {
      throw new BaronError('Internal', `${op.id} is not a helper change`);
    }
    await this.assertCanManage(serverId);
    const r = await this.connections.run(serverId, op, args, { ...opts, approval });
    this.explainRefusal(r);
    return r;
  }

  /** Turn helper refusal codes into clear errors (the helper never executes anything on refusal). */
  private explainRefusal(r: ProcResult): void {
    const code = r.code ?? -1;
    if ([64, 65, 69, 75].includes(code) || (code === 70 && helperReply(r.stdout)?.ok === false)) {
      const reply = helperReply(r.stdout);
      // 64/65/69/75 are refusals before anything ran; 70 can come from a step that failed part-way
      const tail = code === 70 ? '' : ' Nothing was executed.';
      throw new BaronError(code === 65 ? 'Validation' : 'Remote', `baron-helper: ${reply?.message ?? HELPER_EXIT[code]} (${reply?.code ?? code}).${tail}`);
    }
  }

  // ---------------------------------------------------------------- install / upgrade / remove (explicit, once per server)

  /** Install or upgrade. Shows the plan, asks for the sudo PASSWORD (D1), needs approval. */
  async install(prompter: Prompter, serverId: string, showPlan: (title: string, text: string) => Promise<void>): Promise<HelperStatus> {
    const server = this.store.require(serverId);
    const before = await prompter.progress(`Baron: checking ${server.name} (read-only)…`, () => this.probe(serverId));
    const user = server.username;
    if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(user) || user === 'root') {
      throw new BaronError('Validation', `Baron Helper needs a dedicated non-root SSH account with a simple name (got "${user}").`);
    }
    const removeGroup = before.inDockerGroup;
    const helperServerId = before.state === 'helper-verified' && before.helperServerId && /^[0-9a-f-]{36}$/.test(before.helperServerId) ? before.helperServerId : randomUUID();
    await showPlan(`${before.installed ? 'Upgrade Baron Helper' : 'Install Baron Helper'} — ${server.name}`, this.planText(server.name, user, before, removeGroup));
    const password = required(await prompter.input({ title: `sudo password for ${user}@${server.name}`, prompt: 'Used once via stdin; never stored or logged.', password: true }));
    const sudo: SudoMode = { mode: 'password', password };
    const args = [gzipSync(Buffer.from(HELPER_SOURCE, 'utf8'), { level: 9 }).toString('base64'), HELPER_SHA256, helperServerId, user, removeGroup ? '1' : '0'];
    const req = { server, op: OP_HELPER_INSTALL, args, target: `server ${server.name} (Baron Helper ${HELPER_VERSION})`, confirmName: server.name };
    const approval = await this.gate.request({
      ...req,
      impact: {
        level: 'isolated',
        blockers: [],
        effects: [
          `Installs ${HELPER_PATH} (root-owned, sha256 ${HELPER_SHA256.slice(0, 16)}…) and the sudoers rule "${user} ALL=(root) NOPASSWD: ${HELPER_PATH}" (validated with visudo).`,
          removeGroup ? `Removes ${user} from the docker group: afterwards Docker is reachable ONLY through the helper's fixed operations.` : 'Group membership unchanged.',
          `Every developer who logs in as ${user} over SSH (with their own SSH key) can then manage Docker through these operations — no further setup per developer.`,
        ],
        affectedGroups: [],
        requireTypedConfirmation: true,
      },
      details: ['The full plan is open in the editor.'],
    });
    return this.apply(server, args, req, approval, sudo, removeGroup);
  }

  /** Run an approved install on one server, record it, reconnect (group changes) and verify. */
  private async apply(server: ServerRecord, args: string[], req: { server: ServerRecord; op: OpSpec; args: string[]; target: string; confirmName: string },
    approval: Approval, sudo: SudoMode, removeGroup: boolean): Promise<HelperStatus> {
    const serverId = server.id;
    const r = await this.connections.run(serverId, OP_HELPER_INSTALL, args, { approval, sudo });
    const ok = r.code === 0 && /^@@BARON@@ helper-installed /m.test(r.stdout);
    if (!ok) {
      const err = /^@@BARON@@ error (\S+)/m.exec(r.stdout)?.[1] ?? (r.stderr || r.stdout).trim().split('\n').slice(-2).join(' ');
      await this.gate.record(req, 'failed', err);
      if (/incorrect password|a password is required|Sorry, try again|no password was provided/i.test(r.stderr + r.stdout)) {
        throw new BaronError('Auth', 'sudo refused the credentials. Nothing was changed.');
      }
      throw new BaronError('Remote', `Baron Helper installation failed: ${err || `exit ${r.code}`}. The previous state was kept where possible; nothing was deleted.`);
    }
    await this.gate.record(req, 'succeeded', `helper ${HELPER_VERSION}; docker group ${removeGroup ? 'removed' : 'unchanged'}`);
    // Group changes apply to new logins only: drop the shared connection, then verify.
    await this.connections.disconnect(serverId);
    await this.connections.connect(serverId);
    const after = await this.probe(serverId);
    if (after.state !== 'helper-verified') {
      throw new BaronError('Remote', `Baron Helper was installed but is not verified: ${after.problems.join('; ')}`);
    }
    this.logger.info(`Baron Helper ${HELPER_VERSION} verified on "${server.name}"`);
    return after;
  }

  /**
   * 1.1.6: upgrade an OUTDATED helper (a known older Baron release, checksum verified) on every server at once: one list,
   * one approval, one sudo password tried on each. Servers that cannot be reached, have no helper, fail the integrity check
   * or refuse the password are left as they are and reported — those go through "Install / Upgrade Baron Helper" alone.
   */
  async upgradeAll(prompter: Prompter, showPlan: (title: string, text: string) => Promise<void>): Promise<UpgradeAllResult> {
    const servers = this.store.list();
    const checked = await prompter.progress(`Baron: checking Baron Helper on ${servers.length} server(s) (read-only)…`, () =>
      Promise.all(servers.map(async (server) => {
        try {
          return { server, st: await this.probe(server.id) };
        } catch (e) {
          return { server, error: e instanceof Error ? e.message : String(e) };
        }
      })));
    const skipped: { server: string; reason: string }[] = [];
    const outdated: { server: ServerRecord; st: HelperStatus }[] = [];
    for (const c of checked) {
      if (!c.st) {
        skipped.push({ server: c.server.name, reason: `not reachable: ${c.error}` });
      } else if (c.st.state === 'helper-outdated') {
        outdated.push({ server: c.server, st: c.st });
      } else if (c.st.state !== 'helper-verified') {
        skipped.push({ server: c.server.name, reason: describeAccess(c.st) });
      }
    }
    const current = checked.filter((c) => c.st?.state === 'helper-verified').map((c) => c.server.name);
    if (!outdated.length) {
      prompter.info(`Baron Helper ${HELPER_VERSION}: nothing to upgrade.${current.length ? ` Up to date: ${current.join(', ')}.` : ''}${skipped.length ? ` Not upgraded here: ${skipped.map((x) => `${x.server} (${x.reason})`).join('; ')}.` : ''}`);
      return { upgraded: [], failed: [], skipped, current };
    }
    const chosen = await prompter.pickMany(
      outdated.map((o) => ({ label: o.server.name, description: `${o.st.version ?? '?'} → ${HELPER_VERSION}`, detail: `${o.server.username}@${o.server.host}${o.server.environment === 'production' ? ' · PRODUCTION' : ''}`, value: o, picked: true })),
      { title: `Upgrade Baron Helper to ${HELPER_VERSION}`, placeHolder: 'Servers with an older Baron Helper (all selected)' },
    );
    if (!chosen?.length) {
      throw new BaronError('Cancelled', 'No server selected.');
    }
    for (const o of chosen) {
      if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(o.server.username) || o.server.username === 'root') {
        throw new BaronError('Validation', `Baron Helper needs a dedicated non-root SSH account with a simple name ("${o.server.name}" uses "${o.server.username}").`);
      }
    }
    const jobs = chosen.map((o) => {
      const removeGroup = o.st.inDockerGroup;
      const hsid = randomUUID(); // as the single upgrade does for an outdated helper
      const args = [gzipSync(Buffer.from(HELPER_SOURCE, 'utf8'), { level: 9 }).toString('base64'), HELPER_SHA256, hsid, o.server.username, removeGroup ? '1' : '0'];
      return { ...o, removeGroup, args, req: { server: o.server, op: OP_HELPER_INSTALL, args, target: `server ${o.server.name} (Baron Helper ${HELPER_VERSION})`, confirmName: o.server.name } };
    });
    await showPlan(`Upgrade Baron Helper — ${jobs.length} server(s)`, [
      `# Upgrade Baron Helper to ${HELPER_VERSION} — ${jobs.length} server(s)`,
      '',
      ...jobs.map((j) => `- **${j.server.name}** (${j.server.username}@${j.server.host}): ${j.st.version ?? '?'} → ${HELPER_VERSION}`),
      '',
      'On each server, the same steps as "Install / Upgrade Baron Helper" (shown here for the first one):',
      '',
      ...this.planText(jobs[0].server.name, jobs[0].server.username, jobs[0].st, jobs[0].removeGroup).split('\n').slice(1),
      '',
      '## Order',
      '- One server after the other. A server that fails (or refuses the sudo password) keeps its current helper; the others continue.',
      '- Sites keep running: only the helper file and its settings are replaced.',
    ].join('\n'));
    const plan = await this.gate.requestPlan({
      title: `Upgrade Baron Helper to ${HELPER_VERSION} on ${jobs.length} server(s)`,
      summary: [`Replaces the root-owned ${HELPER_PATH} (sha256 ${HELPER_SHA256.slice(0, 16)}…) and its sudoers rule on each server.`, 'The full plan is open in the editor.'],
      steps: jobs.map((j) => ({ server: j.server, op: OP_HELPER_INSTALL, args: j.args, target: j.req.target })),
      confirmName: 'upgrade',
      typed: true,
    });
    const password = required(await prompter.input({
      title: 'sudo password',
      prompt: `Tried on each selected server, once (a server that refuses it is skipped). Used via stdin; never stored or logged.`,
      password: true,
    }));
    const upgraded: string[] = [];
    const failed: { server: string; reason: string }[] = [];
    await prompter.progress(`Baron: upgrading Baron Helper on ${jobs.length} server(s)…`, async () => {
      for (const j of jobs) {
        try {
          await this.apply(j.server, j.args, j.req, plan.approve(OP_HELPER_INSTALL, j.server.id, j.args), { mode: 'password', password }, j.removeGroup);
          upgraded.push(j.server.name);
        } catch (e) {
          failed.push({ server: j.server.name, reason: e instanceof Error ? e.message : String(e) });
        }
      }
    });
    return { upgraded, failed, skipped, current };
  }

  private planText(name: string, user: string, before: HelperStatus, removeGroup: boolean): string {
    return [
      `# ${before.installed ? 'Upgrade' : 'Install'} Baron Helper — ${name}`,
      '',
      `Current Docker access: ${describeAccess(before)}`,
      ...(before.problems.length && before.installed ? ['', 'Problems found:', ...before.problems.map((p) => `- ${p}`)] : []),
      '',
      '## What will be done (as root, with your sudo password, once per server)',
      `1. Write \`${HELPER_PATH}\` (version ${HELPER_VERSION}, sha256 \`${HELPER_SHA256}\`), owner root, mode 0755; the checksum is verified on the server before it is moved into place.`,
      '2. Write `/etc/baron/helper.json` (no secrets) and recreate `/etc/baron/docker-config/` EMPTY; remove the approval key file of older versions.',
      '3. Write `/etc/logrotate.d/baron-helper`; the audit log is `/var/log/baron/helper.jsonl` (root only).',
      '4. Write `/etc/sudoers.d/baron-helper` (0440), validated with `visudo -cf` before it is installed:',
      '',
      '```',
      sudoersFor(user).trimEnd(),
      '```',
      '',
      `5. ${removeGroup ? `Remove \`${user}\` from the \`docker\` group (\`gpasswd -d ${user} docker\`).` : `\`${user}\` is not in the docker group — unchanged.`}`,
      `6. Self-test: \`sudo -n ${HELPER_PATH} version\` as ${user}.`,
      '',
      '## Access model (like VS Code Remote-SSH)',
      `- Every developer who can log in as \`${user}\` over SSH (own SSH key in its authorized_keys) can manage Docker — no keys or registration per computer.`,
      '- Only the helper\'s fixed operations exist: no shell, no Docker passthrough, no `docker run`, no shells in privileged/host-namespace containers.',
      '- Every change is confirmed in the extension and written to the local audit log and the server audit log.',
      '- Without a verified helper, Baron shows Docker read-only and never falls back to direct Docker access.',
    ].join('\n');
  }

  async remove(prompter: Prompter, serverId: string): Promise<void> {
    const server = this.store.require(serverId);
    const password = required(await prompter.input({ title: `sudo password for ${server.username}@${server.name}`, prompt: 'Used once via stdin; never stored or logged.', password: true }));
    const args = [server.username];
    const req = { server, op: OP_HELPER_REMOVE, args, target: `Baron Helper on ${server.name}`, confirmName: server.name };
    const approval = await this.gate.request({
      ...req,
      impact: {
        level: 'isolated',
        blockers: [],
        effects: ['Removes the sudoers rule first, then the helper and its configuration. The audit log is kept.', 'Docker management on this server is no longer possible (for every developer); groups are not changed.'],
        affectedGroups: [],
        requireTypedConfirmation: true,
      },
    });
    const r = await this.connections.run(serverId, OP_HELPER_REMOVE, args, { approval, sudo: { mode: 'password', password } });
    const ok = r.code === 0 && /helper-removed/.test(r.stdout);
    await this.gate.record(req, ok ? 'succeeded' : 'failed', (r.stdout + r.stderr).trim().split('\n').slice(-1)[0] ?? '');
    if (!ok) {
      throw new BaronError('Remote', 'Removing Baron Helper failed.');
    }
    await this.probe(serverId);
  }

  async auditTail(serverId: string, n = 200): Promise<string> {
    const st = await this.access(serverId);
    if (st.state !== 'helper-verified') {
      throw new BaronError('Validation', 'The server audit log is available only through a verified Baron Helper.');
    }
    const r = await this.connections.run(serverId, OP_H_AUDIT_TAIL, [String(n)]);
    return r.stdout;
  }
}
