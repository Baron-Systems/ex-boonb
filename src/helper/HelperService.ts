import { randomUUID } from 'node:crypto';
import { ServerStore } from '../core/config/serverStore';
import { Secrets } from '../core/config/secrets';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { required } from '../core/required';
import { Approval } from '../ops/approval';
import {
  OP_H_APPROVAL_REVOKE,
  OP_H_APPROVAL_ROTATE,
  OP_H_AUDIT_TAIL,
  OP_H_CHALLENGE,
  OP_HELPER_INSTALL,
  OP_HELPER_PROBE,
  OP_HELPER_REMOVE,
  OpSpec,
} from '../ops/catalog';
import { SafetyGate } from '../ops/safety';
import { ConnectionManager, RunOpts, SudoMode } from '../transport/ConnectionManager';
import { ProcResult } from '../transport/ssh/process';
import type { Prompter } from '../ui/prompter';
import { HELPER_SHA256, HELPER_SOURCE, HELPER_VERSION } from './helperSource.generated';
import { ApprovalKey, authLine, HELPER_EXIT, HELPER_PATH, helperReply, keyVerifier, newApprovalKey, newRequestId, parseChallenge } from './protocol';
import { DockerAccessState, evaluateHelperProbe, HelperEvaluation, parseHelperProbe, sudoersFor } from './scripts';

/** What is stored in SecretStorage per server (never on disk, never on the server). */
interface StoredKey extends ApprovalKey {
  /** serverId of the helper installation the key belongs to (from /etc/baron/helper.json). */
  helperServerId: string;
}

export interface HelperStatus extends HelperEvaluation {
  checkedAt: string;
  /** The approval key in SecretStorage matches the server's key id and helper installation. */
  keyOk: boolean;
  keyProblem?: string;
}

const STATE_TEXT: Record<DockerAccessState, string> = {
  'helper-verified': 'Baron Helper (verified)',
  'legacy-group': 'docker group — READ-ONLY (root-equivalent access; install Baron Helper to manage Docker)',
  'helper-integrity-failed': 'Baron Helper INTEGRITY FAILED — READ-ONLY',
  none: 'no Docker access (install Baron Helper)',
};

export function describeAccess(s: HelperStatus | undefined): string {
  return s ? STATE_TEXT[s.state] + (s.state === 'helper-verified' && !s.keyOk ? ' — approval key missing on this computer (read-only)' : '') : 'not checked';
}

/**
 * Docker access per server (Phase 4d.0). Detection is read-only. Management operations require a VERIFIED helper and
 * the matching approval key in SecretStorage; otherwise Docker is read-only (D2). The helper is installed only by an
 * explicit, approved command with the sudo password (D1) — never silently.
 */
export class HelperService {
  private readonly status = new Map<string, HelperStatus>();
  private readonly probing = new Map<string, Promise<HelperStatus>>();
  private readonly listeners = new Set<(serverId: string) => void>();

  constructor(
    private readonly store: ServerStore,
    private readonly connections: ConnectionManager,
    private readonly gate: SafetyGate,
    private readonly secrets: Secrets,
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
      const ev = evaluateHelperProbe(parseHelperProbe(r.stdout));
      const key = await this.readKey(serverId);
      let keyOk = false;
      let keyProblem: string | undefined;
      if (ev.state === 'helper-verified') {
        if (!key) {
          keyProblem = 'no approval key for this server in this computer\'s secret storage';
        } else if (!ev.approvalKid) {
          keyProblem = 'the approval key was revoked on the server';
        } else if (ev.approvalKid !== key.kid) {
          keyProblem = `the server expects approval key ${ev.approvalKid}, this computer has ${key.kid}`;
        } else if (ev.helperServerId !== key.helperServerId) {
          keyProblem = 'the approval key belongs to another helper installation';
        } else {
          keyOk = true;
        }
      }
      const st: HelperStatus = { ...ev, keyOk, ...(keyProblem ? { keyProblem } : {}), checkedAt: new Date().toISOString() };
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
    if (!st.keyOk) {
      throw new BaronError('Validation', `Docker on "${name}" is read-only: ${st.keyProblem}. Use "Baron: Reset Approval Key…" (needs the sudo password).`);
    }
  }

  /**
   * Run a change/destructive helper verb: needs the UI Approval (minted by the SafetyGate) AND a fresh signed approval.
   * The key is read from SecretStorage just in time and travels only on stdin.
   */
  async runSigned(serverId: string, op: OpSpec, args: readonly string[], approval: Approval, opts: Omit<RunOpts, 'approval' | 'helperAuth'> = {}): Promise<ProcResult> {
    if (!op.helper || op.risk === 'read') {
      throw new BaronError('Internal', `${op.id} is not a signed helper verb`);
    }
    await this.assertCanManage(serverId);
    const st = this.status.get(serverId)!;
    const key = await this.readKey(serverId);
    if (!key) {
      throw new BaronError('Validation', 'Approval key missing.');
    }
    const auth = await this.sign(serverId, op, args, key, st.helperServerId!);
    const r = await this.connections.run(serverId, op, args, { ...opts, approval, helperAuth: auth });
    this.explainRefusal(r);
    return r;
  }

  private async sign(serverId: string, op: OpSpec, args: readonly string[], key: ApprovalKey, helperServerId: string): Promise<string> {
    const c = await this.connections.run(serverId, OP_H_CHALLENGE, []);
    if (c.code !== 0) {
      throw new BaronError('Remote', `baron-helper challenge failed: ${helperReply(c.stdout)?.message ?? HELPER_EXIT[c.code ?? -1] ?? c.code}`);
    }
    const ch = parseChallenge(c.stdout);
    const { pos, flags } = op.helper!.build(args);
    return authLine({ key, serverId: helperServerId, verb: op.helper!.verb, args: pos, flags, req: newRequestId(), nonce: ch.nonce, exp: ch.exp });
  }

  /** Turn helper refusal codes into clear errors (the helper never executes anything on refusal). */
  private explainRefusal(r: ProcResult): void {
    const code = r.code ?? -1;
    if ([64, 65, 66, 69, 75].includes(code) || (code === 70 && helperReply(r.stdout)?.ok === false)) {
      const reply = helperReply(r.stdout);
      throw new BaronError(code === 65 ? 'Validation' : 'Remote', `baron-helper: ${reply?.message ?? HELPER_EXIT[code]} (${reply?.code ?? code}). Nothing was executed.`);
    }
  }

  /** Exec ticket for an interactive container shell (signed exec-authorize). */
  async execTicket(serverId: string, op: OpSpec, args: readonly string[], approval: Approval): Promise<string> {
    const r = await this.runSigned(serverId, op, args, approval);
    const reply = helperReply(r.stdout);
    const ticket = typeof reply?.ticket === 'string' ? reply.ticket : '';
    if (r.code !== 0 || !/^[0-9a-f]{32}$/.test(ticket)) {
      throw new BaronError('Remote', `Could not open the container shell: ${reply?.message ?? `exit ${r.code}`}`);
    }
    return ticket;
  }

  // ---------------------------------------------------------------- keys (SecretStorage only)

  private async readKey(serverId: string): Promise<StoredKey | undefined> {
    const raw = await this.secrets.get(serverId, 'approvalKey');
    if (!raw) {
      return undefined;
    }
    try {
      const k = JSON.parse(raw) as StoredKey;
      this.logger.redactor.addSecret(k.key);
      return /^[0-9a-f]{8}$/.test(k.kid) && typeof k.key === 'string' && typeof k.helperServerId === 'string' ? k : undefined;
    } catch {
      return undefined;
    }
  }

  private async writeKey(serverId: string, k: StoredKey): Promise<void> {
    this.logger.redactor.addSecret(k.key);
    await this.secrets.set(serverId, 'approvalKey', JSON.stringify(k));
  }

  // ---------------------------------------------------------------- install / upgrade / reset / remove (explicit)

  /**
   * Install, upgrade or reset the key. Shows the plan, asks for the sudo PASSWORD (D1), needs approval. A NEW approval key
   * is generated here; the server receives only its verifier. The new key is stored in SecretStorage only after success.
   */
  async install(prompter: Prompter, serverId: string, showPlan: (title: string, text: string) => Promise<void>, mode: 'install' | 'reset' = 'install'): Promise<HelperStatus> {
    const server = this.store.require(serverId);
    const before = await prompter.progress(`Baron: checking ${server.name} (read-only)…`, () => this.probe(serverId));
    const user = server.username;
    if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(user) || user === 'root') {
      throw new BaronError('Validation', `Baron Helper needs a dedicated non-root SSH account with a simple name (got "${user}").`);
    }
    const removeGroup = before.inDockerGroup;
    const key = newApprovalKey();
    const helperServerId = mode === 'reset' && before.helperServerId && /^[0-9a-f-]{36}$/.test(before.helperServerId) ? before.helperServerId : randomUUID();
    const plan = this.planText(server.name, user, before, removeGroup, key.kid, mode);
    await showPlan(`${mode === 'reset' ? 'Reset approval key' : before.installed ? 'Upgrade Baron Helper' : 'Install Baron Helper'} — ${server.name}`, plan);
    const password = required(await prompter.input({ title: `sudo password for ${user}@${server.name}`, prompt: 'Used once via stdin; never stored or logged.', password: true }));
    const sudo: SudoMode = { mode: 'password', password };
    const args = [Buffer.from(HELPER_SOURCE, 'utf8').toString('base64'), HELPER_SHA256, helperServerId, user, key.kid, keyVerifier(helperServerId, key.key), removeGroup ? '1' : '0'];
    const req = { server, op: OP_HELPER_INSTALL, args, target: `server ${server.name} (Baron Helper ${HELPER_VERSION})`, confirmName: server.name };
    const approval = await this.gate.request({
      ...req,
      impact: {
        level: 'isolated',
        blockers: [],
        effects: [
          `Installs ${HELPER_PATH} (root-owned, sha256 ${HELPER_SHA256.slice(0, 16)}…) and the sudoers rule "${user} ALL=(root) NOPASSWD: ${HELPER_PATH}" (validated with visudo).`,
          removeGroup ? `Removes ${user} from the docker group: afterwards Docker is reachable ONLY through the helper's fixed operations.` : 'Group membership unchanged.',
          'A new approval key is created and kept only in this computer\'s secret storage; the server stores a one-way verifier.',
        ],
        affectedGroups: [],
        requireTypedConfirmation: true,
      },
      details: ['The full plan is open in the editor.'],
    });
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
    await this.writeKey(serverId, { ...key, helperServerId });
    await this.gate.record(req, 'succeeded', `helper ${HELPER_VERSION}; key ${key.kid}; docker group ${removeGroup ? 'removed' : 'unchanged'}`);
    // Group changes apply to new logins only: drop the shared connection, then verify.
    await this.connections.disconnect(serverId);
    await this.connections.connect(serverId);
    const after = await this.probe(serverId);
    if (after.state !== 'helper-verified' || !after.keyOk) {
      throw new BaronError('Remote', `Baron Helper was installed but is not verified: ${[...after.problems, after.keyProblem ?? ''].filter(Boolean).join('; ')}`);
    }
    this.logger.info(`Baron Helper ${HELPER_VERSION} verified on "${server.name}" (approval key ${key.kid})`);
    return after;
  }

  private planText(name: string, user: string, before: HelperStatus, removeGroup: boolean, kid: string, mode: 'install' | 'reset'): string {
    return [
      `# ${mode === 'reset' ? 'Reset approval key' : 'Install / upgrade Baron Helper'} — ${name}`,
      '',
      `Current Docker access: ${describeAccess(before)}`,
      ...(before.problems.length && before.installed ? ['', 'Problems found:', ...before.problems.map((p) => `- ${p}`)] : []),
      '',
      '## What will be done (as root, with your sudo password, once)',
      `1. Write \`${HELPER_PATH}\` (version ${HELPER_VERSION}, sha256 \`${HELPER_SHA256}\`), owner root, mode 0755; the checksum is verified on the server before it is moved into place.`,
      '2. Write `/etc/baron/helper.json` (no secrets), `/etc/baron/docker-config/` (empty), and `/etc/baron/approval.json` containing only a one-way verifier of the new approval key (key id ' + kid + ').',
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
      '## Security model',
      '- The account can reach Docker only through the helper\'s fixed operations (no shell, no Docker passthrough, no `docker run`).',
      '- Changes need a signed, single-use, 2-minute approval bound to this server, the operation and its exact arguments.',
      '- The approval key stays in this computer\'s secret storage; it is sent only on stdin when an operation is approved.',
      '- Without the helper, Baron shows Docker read-only and never falls back to direct Docker access.',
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
        effects: ['Removes the sudoers rule first, then the helper and its configuration. The audit log is kept.', 'Docker management on this server is no longer possible; groups are not changed.'],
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
    await this.secrets.delete(serverId, 'approvalKey');
    await this.probe(serverId);
  }

  /** Rotate: authenticated with the CURRENT key; the new key is stored only after the server accepted its verifier. */
  async rotateKey(serverId: string): Promise<string> {
    const server = this.store.require(serverId);
    await this.assertCanManage(serverId);
    const st = this.status.get(serverId)!;
    const next = newApprovalKey();
    const args = [next.kid, keyVerifier(st.helperServerId!, next.key)];
    const req = { server, op: OP_H_APPROVAL_ROTATE, args, target: `approval key of ${server.name}`, confirmName: server.name };
    const approval = await this.gate.request(req);
    const r = await this.runSigned(serverId, OP_H_APPROVAL_ROTATE, args, approval);
    if (r.code !== 0) {
      await this.gate.record(req, 'failed', helperReply(r.stdout)?.message ?? '');
      throw new BaronError('Remote', 'Key rotation failed; the previous key remains valid.');
    }
    await this.writeKey(serverId, { ...next, helperServerId: st.helperServerId! });
    await this.gate.record(req, 'succeeded', `new key ${next.kid}`);
    await this.probe(serverId);
    return next.kid;
  }

  /** Revoke: the server forgets the verifier; changes stay impossible until "Reset Approval Key" (sudo password). */
  async revokeKey(serverId: string): Promise<void> {
    const server = this.store.require(serverId);
    await this.assertCanManage(serverId);
    const req = { server, op: OP_H_APPROVAL_REVOKE, args: [] as string[], target: `approval key of ${server.name}`, confirmName: server.name };
    const approval = await this.gate.request(req);
    const r = await this.runSigned(serverId, OP_H_APPROVAL_REVOKE, [], approval);
    await this.gate.record(req, r.code === 0 ? 'succeeded' : 'failed', helperReply(r.stdout)?.message ?? '');
    if (r.code !== 0) {
      throw new BaronError('Remote', 'Revocation failed.');
    }
    await this.secrets.delete(serverId, 'approvalKey');
    await this.probe(serverId);
  }

  async auditTail(serverId: string, n = 200): Promise<string> {
    const st = await this.access(serverId);
    if (!st.installed || st.state === 'helper-integrity-failed') {
      throw new BaronError('Validation', 'The server audit log is available only through a verified Baron Helper.');
    }
    const r = await this.connections.run(serverId, OP_H_AUDIT_TAIL, [String(n)]);
    return r.stdout;
  }
}
