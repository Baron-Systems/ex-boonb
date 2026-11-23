import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { required } from '../core/required';
import {
  OP_GIT_CHECK,
  OP_HOSTKEY_PIN,
  OP_HOSTKEY_SCAN,
  OP_KEY_CREATE,
  OP_KEY_DELETE,
  OP_KEY_ROTATE,
  OP_KEYS_STATUS,
} from '../ops/catalog';
import { SafetyGate } from '../ops/safety';
import { ConnectionManager } from '../transport/ConnectionManager';
import { CapturedHostKey, normaliseFingerprint, parseKnownHostsLines } from '../transport/ssh/hostKeys';
import type { Prompter } from '../ui/prompter';
import { CheckReport, evaluateCheck } from './appMeta';
import { OFFICIAL_HOST_FINGERPRINTS } from './gitScripts';
import { AppDefinition, parseGitUrl, ParsedGitUrl } from './model';

export interface DeployKeyInfo {
  appId: string;
  fingerprint: string;
  retired: number;
  /** Public key (safe to show/copy). */
  publicKey?: string;
}

export interface ServerGitStatus {
  collectedAt: string;
  prepared: boolean;
  keys: Map<string, DeployKeyInfo>;
  /** known_hosts host field → fingerprints of pinned keys */
  hosts: Map<string, { type: string; sha256: string }[]>;
}

export interface CheckRecord extends CheckReport {
  at: string;
  branch: string;
  pinnedCommit?: string;
  /** Tail of raw output when the result could not be interpreted (redacted; never contains key material). */
  diagnostic?: string;
}

/** known_hosts host field for a host/port, as ssh writes it. */
export function khHost(host: string, port: number): string {
  return port === 22 ? host : `[${host}]:${port}`;
}

/** Pure parser for OP_KEYS_STATUS output. */
export function parseKeysStatus(out: string): ServerGitStatus {
  const st: ServerGitStatus = { collectedAt: new Date().toISOString(), prepared: !/^@@BARON@@ not-prepared/m.test(out), keys: new Map(), hosts: new Map() };
  for (const line of out.split('\n')) {
    let m = /^@@BARON@@ key (\S+) (SHA256:\S+) (\d+)(?: (ssh-ed25519 \S+(?: \S+)?))?$/.exec(line);
    if (m) {
      st.keys.set(m[1], { appId: m[1], fingerprint: m[2], retired: Number(m[3]), ...(m[4] ? { publicKey: m[4] } : {}) });
      continue;
    }
    m = /^@@BARON@@ host (\S+) (\S+) (\S+)$/.exec(line);
    if (m) {
      const [k] = parseKnownHostsLines(`${m[1]} ${m[2]} ${m[3]}`);
      if (k) {
        st.hosts.set(m[1], [...(st.hosts.get(m[1]) ?? []), { type: k.type, sha256: k.sha256 }]);
      }
    }
  }
  return st;
}

/** Pure parser for key create/rotate output. */
export function parseKeyOutput(out: string): { publicKey?: string; fingerprint?: string; retired?: string; error?: string } {
  return {
    publicKey: /^@@BARON@@ pub (ssh-ed25519 \S+ \S+)$/m.exec(out)?.[1],
    fingerprint: /^@@BARON@@ fp (SHA256:\S+)$/m.exec(out)?.[1],
    retired: /^@@BARON@@ retired (SHA256:\S+)$/m.exec(out)?.[1],
    error: /^@@BARON@@ error (\S+)/m.exec(out)?.[1],
  };
}

const keyComment = (serverName: string, app: AppDefinition) =>
  `baron:${serverName.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 64)}:${app.name}`;

/**
 * Server-side access for registered applications. The registry (local) never holds secrets; deploy keys and pinned Git
 * host keys live on each server under /opt/baron/secrets.
 */
export class AppAccessService {
  private readonly status = new Map<string, ServerGitStatus>();
  private readonly checks = new Map<string, CheckRecord>(); // `${serverId}:${appId}`
  private readonly listeners = new Set<() => void>();

  constructor(
    private readonly store: ServerStore,
    private readonly connections: ConnectionManager,
    private readonly gate: SafetyGate,
    private readonly logger: Logger,
  ) {}

  onDidChange(l: () => void): { dispose(): void } {
    this.listeners.add(l);
    return { dispose: () => this.listeners.delete(l) };
  }

  private emit(): void {
    this.listeners.forEach((l) => l());
  }

  statusOf(serverId: string): ServerGitStatus | undefined {
    return this.status.get(serverId);
  }

  lastCheck(serverId: string, appId: string): CheckRecord | undefined {
    return this.checks.get(`${serverId}:${appId}`);
  }

  forgetServer(serverId: string): void {
    this.status.delete(serverId);
    for (const k of [...this.checks.keys()]) {
      if (k.startsWith(`${serverId}:`)) {
        this.checks.delete(k);
      }
    }
    this.emit();
  }

  async refresh(serverId: string): Promise<ServerGitStatus> {
    const r = await this.connections.run(serverId, OP_KEYS_STATUS, []);
    const st = parseKeysStatus(r.stdout);
    this.status.set(serverId, st);
    this.emit();
    return st;
  }

  private url(app: AppDefinition): ParsedGitUrl {
    const u = parseGitUrl(app.repoUrl);
    if ('error' in u) {
      throw new BaronError('Validation', u.error);
    }
    return u;
  }

  /**
   * Make sure the Git host of an SSH repository is pinned on the server. github.com keys are compared with GitHub's
   * published fingerprints; other hosts need a fingerprint obtained out-of-band (or an explicit, weaker trust-on-first-use).
   */
  async ensureHostKey(prompter: Prompter, serverId: string, app: AppDefinition): Promise<void> {
    const u = this.url(app);
    if (u.transport !== 'ssh') {
      return;
    }
    const server = this.store.require(serverId);
    const field = khHost(u.host, u.port);
    const st = await this.refresh(serverId);
    const scan = await prompter.progress(`Baron: fetching ${u.host} host keys from ${server.name}…`, () =>
      this.connections.run(serverId, OP_HOSTKEY_SCAN, [u.host, String(u.port)]),
    );
    const scanned = parseKnownHostsLines(scan.stdout);
    if (!scanned.length) {
      throw new BaronError('Connection', `${server.name} could not read host keys from ${u.host}:${u.port}.`);
    }
    const pinned = st.hosts.get(field) ?? [];
    if (pinned.length && scanned.some((k) => pinned.some((p) => p.sha256 === k.sha256))) {
      return; // already pinned and unchanged
    }
    const changed = pinned.length > 0;
    const official = OFFICIAL_HOST_FINGERPRINTS[u.host];
    let chosen: CapturedHostKey[];
    let method: string;
    if (official) {
      chosen = scanned.filter((k) => official.includes(k.sha256));
      if (!chosen.length) {
        throw new BaronError('HostKey', `${u.host} presented keys that do NOT match its published fingerprints (${scanned.map((k) => k.sha256).join(', ')}). Possible interception; nothing was pinned.`);
      }
      method = `matches ${u.host} published fingerprints`;
    } else {
      const choice = required(
        await prompter.pick<'manual' | 'tofu'>(
          [
            { label: 'Compare with a fingerprint from the Git server administrator / console', description: 'Recommended', value: 'manual' },
            ...(changed ? [] : [{ label: 'Trust on first use', description: 'Weaker', detail: scanned.map((k) => `${k.type} ${k.sha256}`).join(' | '), value: 'tofu' as const }]),
          ],
          { title: `${changed ? 'CHANGED ' : ''}Git host key for ${u.host}:${u.port} (seen from ${server.name})`, placeHolder: scanned.map((k) => k.sha256).join(' | ') },
        ),
      );
      if (choice === 'manual') {
        const fp = normaliseFingerprint(required(await prompter.input({
          title: `Fingerprint of ${u.host}`,
          prompt: 'Paste the SHA256 fingerprint of the Git server host key (from ssh-keygen -lf on that server).',
          validate: (v) => (normaliseFingerprint(v) ? undefined : 'Expected SHA256:<43 base64 characters>'),
        })));
        chosen = scanned.filter((k) => k.sha256 === fp);
        if (!chosen.length) {
          throw new BaronError('HostKey', `The fingerprint does not match any key ${u.host} presented. Nothing was pinned.`);
        }
        method = 'manual fingerprint';
      } else {
        chosen = scanned.slice(0, 1);
        method = 'trust on first use';
      }
    }
    const lines = chosen.map((k) => `${field} ${k.type} ${k.publicKey}`).join('\n');
    const args = [field, Buffer.from(lines, 'utf8').toString('base64')];
    const req = { server, op: OP_HOSTKEY_PIN, args, target: `Git host ${u.host}:${u.port}`, confirmName: u.host };
    const approval = await this.gate.request({
      ...req,
      impact: {
        level: 'isolated',
        blockers: [],
        effects: [`Pins ${chosen.map((k) => `${k.type} ${k.sha256}`).join(', ')} (${method}) for ${field}.`, ...(changed ? ['REPLACES a previously pinned, different key.'] : [])],
        affectedGroups: [],
        requireTypedConfirmation: changed || server.environment === 'production',
      },
    });
    const r = await this.connections.run(serverId, OP_HOSTKEY_PIN, args, { approval });
    await this.gate.record(req, r.code === 0 ? 'succeeded' : 'failed', r.stdout.trim());
    if (r.code !== 0) {
      throw new BaronError('Remote', `Pinning the Git host key failed: ${r.stdout.trim()}`);
    }
    await this.refresh(serverId);
  }

  async createKey(serverId: string, app: AppDefinition): Promise<{ publicKey: string; fingerprint: string }> {
    const server = this.store.require(serverId);
    const args = [app.id, keyComment(server.name, app)];
    const req = { server, op: OP_KEY_CREATE, args, target: `deploy key for ${app.name}`, confirmName: app.name };
    const approval = await this.gate.request({
      ...req,
      impact: { level: 'isolated', blockers: [], effects: ['Creates an ed25519 key pair on the server. The private key never leaves the server; only the public key is shown.'], affectedGroups: [], requireTypedConfirmation: false },
    });
    const r = await this.connections.run(serverId, OP_KEY_CREATE, args, { approval });
    const o = parseKeyOutput(r.stdout);
    await this.gate.record(req, r.code === 0 ? 'succeeded' : 'failed', o.fingerprint ?? o.error ?? '');
    if (r.code !== 0 || !o.publicKey || !o.fingerprint) {
      throw new BaronError('Remote', o.error === 'exists' ? 'A deploy key already exists for this application on this server (use Rotate).' : `Creating the deploy key failed${o.error ? `: ${o.error}` : ''}.`);
    }
    await this.refresh(serverId);
    return { publicKey: o.publicKey, fingerprint: o.fingerprint };
  }

  async rotateKey(serverId: string, app: AppDefinition): Promise<{ publicKey: string; fingerprint: string; retired?: string }> {
    const server = this.store.require(serverId);
    const args = [app.id, keyComment(server.name, app)];
    const req = { server, op: OP_KEY_ROTATE, args, target: `deploy key for ${app.name}`, confirmName: app.name };
    const approval = await this.gate.request({
      ...req,
      impact: {
        level: 'isolated',
        blockers: [],
        effects: ['A new key replaces the current one immediately; builds fail until you add the NEW public key to the repository.', 'The previous key is kept (retired) on the server until you delete it.'],
        affectedGroups: [],
        requireTypedConfirmation: true,
      },
    });
    const r = await this.connections.run(serverId, OP_KEY_ROTATE, args, { approval });
    const o = parseKeyOutput(r.stdout);
    await this.gate.record(req, r.code === 0 ? 'succeeded' : 'failed', `${o.retired ?? ''} → ${o.fingerprint ?? o.error ?? ''}`);
    if (r.code !== 0 || !o.publicKey || !o.fingerprint) {
      throw new BaronError('Remote', o.error === 'missing' ? 'No deploy key to rotate on this server.' : 'Rotating the deploy key failed.');
    }
    this.checks.delete(`${serverId}:${app.id}`);
    await this.refresh(serverId);
    return { publicKey: o.publicKey, fingerprint: o.fingerprint, ...(o.retired ? { retired: o.retired } : {}) };
  }

  async deleteKey(serverId: string, app: AppDefinition): Promise<number> {
    const server = this.store.require(serverId);
    const st = await this.refresh(serverId);
    const key = st.keys.get(app.id);
    const args = [app.id];
    const req = { server, op: OP_KEY_DELETE, args, target: `deploy key for ${app.name}${key ? ` (${key.fingerprint})` : ''}`, confirmName: app.name };
    const approval = await this.gate.request({
      ...req,
      impact: {
        level: 'isolated',
        blockers: key ? [] : ['There is no deploy key for this application on this server.'],
        effects: [`Shreds the private key${key?.retired ? ` and ${key.retired} retired key(s)` : ''}. Builds of this private application on ${server.name} fail until a new key is set up.`, 'Remember to remove the public key from the repository Deploy Keys as well.'],
        affectedGroups: [],
        requireTypedConfirmation: true,
      },
    });
    const r = await this.connections.run(serverId, OP_KEY_DELETE, args, { approval });
    const n = Number(/@@BARON@@ deleted (\d+)/.exec(r.stdout)?.[1] ?? 0);
    await this.gate.record(req, r.code === 0 ? 'succeeded' : 'failed', `deleted ${n}`);
    if (r.code !== 0) {
      throw new BaronError('Remote', 'Deleting the deploy key failed.');
    }
    this.checks.delete(`${serverId}:${app.id}`);
    await this.refresh(serverId);
    return n;
  }

  /** Read-only check of access, branch, commit and structure for one app (or overrides) on one server. */
  async check(serverId: string, app: AppDefinition, override?: { branch?: string; commit?: string }): Promise<CheckRecord> {
    const branch = override?.branch ?? app.defaultBranch;
    const commit = override?.commit ?? app.pinnedCommit ?? '';
    const r = await this.connections.run(serverId, OP_GIT_CHECK, [app.repoUrl, branch, commit, app.auth === 'deployKey' ? app.id : '', app.name]);
    const rep = evaluateCheck(r.stdout, app.name);
    const unexplained = rep.errors.some((e) => e.code === 'unknown');
    const diagnostic = unexplained ? this.logger.redactor.redact(`exit ${r.code}; stdout: ${JSON.stringify(r.stdout.slice(0, 400))} … ${JSON.stringify(r.stdout.slice(-300))}; stderr: ${JSON.stringify(r.stderr.slice(-300))}`) : undefined;
    const rec: CheckRecord = { ...rep, at: new Date().toISOString(), branch, ...(commit ? { pinnedCommit: commit } : {}), ...(diagnostic ? { diagnostic } : {}) };
    this.checks.set(`${serverId}:${app.id}`, rec);
    this.logger.info(`git.check ${app.name}@${branch}${commit ? `:${commit.slice(0, 12)}` : ''} on ${this.store.get(serverId)?.name}: ${rec.ok ? 'OK' : rec.errors.map((e) => e.code).join(',')}`);
    this.emit();
    return rec;
  }
}
