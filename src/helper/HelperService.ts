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
  helperNeedsSignature,
  OpSpec,
} from '../ops/catalog';
import { SafetyGate } from '../ops/safety';
import { ConnectionManager, RunOpts, SudoMode } from '../transport/ConnectionManager';
import { ProcResult } from '../transport/ssh/process';
import type { Prompter } from '../ui/prompter';
import { HELPER_SHA256, HELPER_SOURCE, HELPER_VERSION } from './helperSource.generated';
import { ApprovalKey, authLine, HELPER_EXIT, HELPER_PATH, helperReply, newApprovalKey, newRequestId, parseChallenge, publicKeyFor } from './protocol';
import { DockerAccessState, evaluateHelperProbe, HelperEvaluation, parseHelperProbe, sudoersFor } from './scripts';

/** What is stored in SecretStorage per server (never on disk, never on the server). */
interface StoredKey extends ApprovalKey {
  /** serverId of the helper installation the key belongs to (from /etc/baron/helper.json). */
  helperServerId: string;
  alg: 'ed25519';
}

/**
 * A server whose helper FAILED its integrity check. Kept on this computer until the user explicitly clears it: re-installing
 * the helper rewrites Baron's files but does not prove the server is clean (whoever changed root-owned files had root).
 */
export interface IntegrityIncident {
  detectedAt: string;
  problems: string[];
  reregisteredAt?: string;
}

export interface IncidentStore {
  get(serverId: string): IntegrityIncident | undefined;
  set(serverId: string, i: IntegrityIncident): Promise<void>;
  clear(serverId: string): Promise<void>;
}

export class MemoryIncidentStore implements IncidentStore {
  private readonly m = new Map<string, IntegrityIncident>();
  get(id: string) {
    return this.m.get(id);
  }
  async set(id: string, i: IntegrityIncident) {
    this.m.set(id, i);
  }
  async clear(id: string) {
    this.m.delete(id);
  }
}

export interface HelperStatus extends HelperEvaluation {
  checkedAt: string;
  /** The approval key in SecretStorage matches the server's key id, PUBLIC key and helper installation. */
  keyOk: boolean;
  keyProblem?: string;
  incident?: IntegrityIncident;
}

/** Typed acknowledgement before re-registering a server whose helper failed its integrity check. */
export function compromiseAcknowledgement(serverName: string): string {
  return `${serverName} may be compromised`;
}

const STATE_TEXT: Record<DockerAccessState, string> = {
  'helper-verified': 'Baron Helper (verified)',
  'legacy-group': 'docker group — READ-ONLY (root-equivalent access; install Baron Helper to manage Docker)',
  'helper-outdated': 'Baron Helper OUTDATED — READ-ONLY (upgrade with "Install Baron Helper")',
  'helper-integrity-failed': 'Baron Helper INTEGRITY FAILED — READ-ONLY',
  none: 'no Docker access (install Baron Helper)',
};

export function describeAccess(s: HelperStatus | undefined): string {
  if (!s) {
    return 'not checked';
  }
  const key = s.state === 'helper-verified' && !s.keyOk ? ' — approval key missing on this computer (read-only)' : '';
  const inc = s.incident && s.state !== 'helper-integrity-failed'
    ? ` — TRUST NOT RESTORED: integrity failure detected ${s.incident.detectedAt.slice(0, 16).replace('T', ' ')}${s.incident.reregisteredAt ? ', helper re-registered since' : ''}`
    : '';
  return STATE_TEXT[s.state] + key + inc;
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
    private readonly incidents: IncidentStore = new MemoryIncidentStore(),
  ) {}

  incident(serverId: string): IntegrityIncident | undefined {
    return this.incidents.get(serverId);
  }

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
      if (ev.state === 'helper-integrity-failed') {
        const prev = this.incidents.get(serverId);
        if (!prev || prev.reregisteredAt) {
          await this.incidents.set(serverId, { detectedAt: new Date().toISOString(), problems: ev.problems.slice(0, 20) });
          this.logger.error(`Baron Helper INTEGRITY FAILURE on "${this.store.require(serverId).name}": ${ev.problems.join('; ')}. Docker is read-only; nothing is repaired automatically.`);
        }
      }
      const incident = this.incidents.get(serverId);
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
        } else if (ev.approvalPub !== key.pub) {
          keyProblem = 'the public key registered on the server does not match this computer\'s approval key';
        } else if (ev.helperServerId !== key.helperServerId) {
          keyProblem = 'the approval key belongs to another helper installation';
        } else {
          keyOk = true;
        }
      }
      const st: HelperStatus = { ...ev, keyOk, ...(keyProblem ? { keyProblem } : {}), ...(incident ? { incident } : {}), checkedAt: new Date().toISOString() };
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
    if (st.incident) {
      this.logger.warn(`"${name}": ${describeAccess(st)} — proceeding because the helper is verified, but the server itself is not known to be clean.`);
    }
  }

  /**
   * Signed READ (logs, imagetools-inspect): no UI prompt, but only the holder of this server's private key can trigger it.
   * Returns the stdin auth line. Requires a verified helper and the matching key.
   */
  async signedReadAuth(serverId: string, op: OpSpec, args: readonly string[]): Promise<string> {
    if (!op.helper?.signedRead || op.risk !== 'read') {
      throw new BaronError('Internal', `${op.id} is not a signed read`);
    }
    await this.assertCanManage(serverId);
    const st = this.status.get(serverId)!;
    const key = await this.readKey(serverId);
    if (!key) {
      throw new BaronError('Validation', 'Approval key missing.');
    }
    return this.sign(serverId, op, args, key, st.helperServerId!);
  }

  async runSignedRead(serverId: string, op: OpSpec, args: readonly string[], opts: Omit<RunOpts, 'approval' | 'helperAuth'> = {}): Promise<ProcResult> {
    const auth = await this.signedReadAuth(serverId, op, args);
    return this.connections.run(serverId, op, args, { ...opts, helperAuth: auth });
  }

  /**
   * Run a change/destructive helper verb: needs the UI Approval (minted by the SafetyGate) AND a fresh signed approval.
   * The key is read from SecretStorage just in time and travels only on stdin.
   */
  async runSigned(serverId: string, op: OpSpec, args: readonly string[], approval: Approval, opts: Omit<RunOpts, 'approval' | 'helperAuth'> = {}): Promise<ProcResult> {
    if (!helperNeedsSignature(op) || op.risk === 'read') {
      throw new BaronError('Internal', `${op.id} is not a signed helper change`);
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
      const k = JSON.parse(raw) as Partial<StoredKey>;
      if (k.alg !== 'ed25519' || typeof k.seed !== 'string' || typeof k.pub !== 'string' || !/^[0-9a-f]{8}$/.test(k.kid ?? '') || typeof k.helperServerId !== 'string') {
        return undefined; // e.g. a 0.5.0 HMAC key: unusable, the server must be re-registered
      }
      this.logger.redactor.addSecret(k.seed);
      if (publicKeyFor(k.seed) !== k.pub) {
        return undefined;
      }
      return k as StoredKey;
    } catch {
      return undefined;
    }
  }

  private async writeKey(serverId: string, k: StoredKey): Promise<void> {
    this.logger.redactor.addSecret(k.seed);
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
    // A server whose helper failed its integrity check (now or earlier) is re-registered only after a SEPARATE security
    // acknowledgement. Re-registration never restores trust in the server: the incident stays until cleared explicitly.
    const compromised = before.state === 'helper-integrity-failed' || !!this.incidents.get(serverId);
    const key = newApprovalKey();
    // Always a NEW registration: new serverId and key pair. Nothing reported by the existing (possibly tampered) helper is reused.
    const helperServerId = randomUUID();
    const plan = this.planText(server.name, user, before, removeGroup, key.kid, mode, compromised);
    await showPlan(`${compromised ? 'Re-register after INTEGRITY FAILURE' : mode === 'reset' ? 'Reset approval key' : before.installed ? 'Upgrade Baron Helper' : 'Install Baron Helper'} — ${server.name}`, plan);
    if (compromised) {
      const inc = this.incidents.get(serverId);
      const ok = await prompter.confirm(
        `SECURITY: Baron Helper on "${server.name}" failed its integrity check.`,
        [
          `Detected: ${inc?.detectedAt ?? 'now'}. Problems: ${(inc?.problems ?? before.problems).join('; ') || 'see the plan'}.`,
          'Root-owned files were changed. Whoever did that had root on this server and may have left other changes that Baron cannot see or remove (other sudo rules, services, binaries, Docker itself).',
          'Re-registering rewrites ONLY Baron\'s own files, creates a new registration and key, and invalidates the previous ones. It does NOT make the server trustworthy again.',
          'Recommended: investigate the server (or rebuild it) before managing it again.',
        ].join('\n\n'),
        'I understand — continue',
      );
      if (!ok) {
        throw new BaronError('Cancelled', 'Re-registration cancelled. Docker stays read-only.');
      }
      const phrase = compromiseAcknowledgement(server.name);
      required(
        await prompter.input({
          title: 'Security acknowledgement (separate from the operation confirmation)',
          prompt: `Type exactly: ${phrase}`,
          validate: (v) => (v === phrase ? undefined : `Type exactly: ${phrase}`),
        }),
      );
      // invalidate the previous registration on this computer right away (the server side is replaced by the install)
      await this.secrets.delete(serverId, 'approvalKey');
      this.logger.warn(`"${server.name}": re-registration after an integrity failure acknowledged; previous approval key deleted from this computer.`);
    }
    const password = required(await prompter.input({ title: `sudo password for ${user}@${server.name}`, prompt: 'Used once via stdin; never stored or logged.', password: true }));
    const sudo: SudoMode = { mode: 'password', password };
    const args = [Buffer.from(HELPER_SOURCE, 'utf8').toString('base64'), HELPER_SHA256, helperServerId, user, key.kid, key.pub, removeGroup ? '1' : '0', compromised ? '1' : '0'];
    const req = { server, op: OP_HELPER_INSTALL, args, target: `server ${server.name} (Baron Helper ${HELPER_VERSION})`, confirmName: server.name };
    const approval = await this.gate.request({
      ...req,
      impact: {
        level: 'isolated',
        blockers: [],
        effects: [
          `Installs ${HELPER_PATH} (root-owned, sha256 ${HELPER_SHA256.slice(0, 16)}…) and the sudoers rule "${user} ALL=(root) NOPASSWD: ${HELPER_PATH}" (validated with visudo).`,
          removeGroup ? `Removes ${user} from the docker group: afterwards Docker is reachable ONLY through the helper's fixed operations.` : 'Group membership unchanged.',
          'A new Ed25519 approval key pair is created: the private key stays only in this computer\'s secret storage, the server receives only the public key.',
          ...(compromised ? ['RE-REGISTRATION AFTER AN INTEGRITY FAILURE: previous registration and key are invalidated; the server is NOT considered trustworthy afterwards.'] : []),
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
    await this.writeKey(serverId, { ...key, helperServerId, alg: 'ed25519' });
    if (compromised) {
      const inc = this.incidents.get(serverId) ?? { detectedAt: new Date().toISOString(), problems: before.problems };
      await this.incidents.set(serverId, { ...inc, reregisteredAt: new Date().toISOString() });
    }
    await this.gate.record(req, 'succeeded', `helper ${HELPER_VERSION}; registration ${helperServerId.slice(0, 8)}; key ${key.kid}; docker group ${removeGroup ? 'removed' : 'unchanged'}${compromised ? '; after integrity failure (trust not restored)' : ''}`);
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

  private planText(name: string, user: string, before: HelperStatus, removeGroup: boolean, kid: string, mode: 'install' | 'reset', compromised: boolean): string {
    return [
      `# ${compromised ? 'Re-register after an INTEGRITY FAILURE' : mode === 'reset' ? 'Reset approval key' : 'Install / upgrade Baron Helper'} — ${name}`,
      '',
      `Current Docker access: ${describeAccess(before)}`,
      ...(before.problems.length && before.installed ? ['', 'Problems found:', ...before.problems.map((p) => `- ${p}`)] : []),
      ...(compromised
        ? [
            '',
            '## ⚠ Security warning',
            'Root-owned Baron files on this server were changed. Re-registering rewrites only Baron\'s files and creates a NEW registration',
            '(new serverId, new key pair); the previous key and all outstanding approvals/tickets become invalid. It does **not** prove the',
            'server is clean: other changes made with root (sudo rules, services, binaries, Docker) are not detected or removed.',
            'The incident stays recorded on this computer until you clear it explicitly ("Baron: Clear Integrity Incident…").',
            'A separate typed acknowledgement is required.',
          ]
        : []),
      '',
      '## What will be done (as root, with your sudo password, once)',
      `1. Write \`${HELPER_PATH}\` (version ${HELPER_VERSION}, sha256 \`${HELPER_SHA256}\`), owner root, mode 0755; the checksum is verified on the server before it is moved into place.`,
      '2. Write `/etc/baron/helper.json` (no secrets, NEW registration id), recreate `/etc/baron/docker-config/` EMPTY (anything inside is deleted), clear `/run/baron-helper` (outstanding approvals/tickets), and write `/etc/baron/approval.json` containing only the Ed25519 PUBLIC key (key id ' + kid + ').',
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
      '- Changes (and container logs / registry lookups) need an Ed25519-signed, single-use, 2-minute approval bound to this registration, the operation and its exact arguments.',
      '- The private key never leaves this computer\'s secret storage; the server holds only the public key and verifies with the system OpenSSL.',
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
    const args = [next.kid, next.pub];
    const req = { server, op: OP_H_APPROVAL_ROTATE, args, target: `approval key of ${server.name}`, confirmName: server.name };
    const approval = await this.gate.request(req);
    const r = await this.runSigned(serverId, OP_H_APPROVAL_ROTATE, args, approval);
    if (r.code !== 0) {
      await this.gate.record(req, 'failed', helperReply(r.stdout)?.message ?? '');
      throw new BaronError('Remote', 'Key rotation failed; the previous key remains valid.');
    }
    await this.writeKey(serverId, { ...next, helperServerId: st.helperServerId!, alg: 'ed25519' });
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

  /** Explicit: the user states the server was investigated. Typed confirmation; recorded in the local audit log. */
  async clearIncident(prompter: Prompter, serverId: string): Promise<boolean> {
    const server = this.store.require(serverId);
    const inc = this.incidents.get(serverId);
    if (!inc) {
      return false;
    }
    const phrase = `${server.name} was verified independently`;
    required(
      await prompter.input({
        title: `Clear the integrity incident of ${server.name} (detected ${inc.detectedAt})`,
        prompt: `Only if the server was investigated or rebuilt. Type exactly: ${phrase}`,
        validate: (v) => (v === phrase ? undefined : `Type exactly: ${phrase}`),
      }),
    );
    await this.incidents.clear(serverId);
    this.logger.warn(`"${server.name}": integrity incident of ${inc.detectedAt} cleared by the user (stated: verified independently).`);
    await this.probe(serverId);
    return true;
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
