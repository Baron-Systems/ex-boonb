import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream, promises as fs } from 'node:fs';
import * as path from 'node:path';
import { Secrets } from '../core/config/secrets';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import type { ServerRecord } from '../core/model/server';
import type { HelperService } from '../helper/HelperService';
import { helperReply } from '../helper/protocol';
import {
  OP_H_OFFSITE_CONFIG,
  OP_H_OFFSITE_DISABLE,
  OP_H_OFFSITE_KEY,
  OP_H_OFFSITE_PUSH,
  OP_H_OFFSITE_STATUS,
  OP_H_OFFSITE_TEST,
  OP_H_VAULT_AUTHORIZE,
  OP_H_VAULT_DELETE,
  OP_H_VAULT_INIT,
  OP_H_VAULT_LIST,
  OP_H_VAULT_READ,
  OP_H_VAULT_RETENTION,
  OP_H_VAULT_REVOKE,
  OP_H_VAULT_STATUS,
  OP_H_VAULT_VERIFY,
  OpSpec,
} from '../ops/catalog';
import type { Approval } from '../ops/approval';
import { SafetyGate } from '../ops/safety';
import { ConnectionManager } from '../transport/ConnectionManager';
import { knownHostsLine, newVaultKey, OffsiteStatus, VAULT_KEY_RE, vaultLabel, VaultBackup, VaultStatus } from './model';

type Reply = { ok?: boolean; message?: string; [k: string]: unknown };

/**
 * Phase 9: backup servers and offsite backups. Every remote action goes through baron-helper's fixed verbs; changes are
 * confirmed in the SafetyGate. The encryption key of a backup server lives in this computer's SecretStorage and on the
 * site servers (root-only file) — never on the backup server.
 */
export class VaultService {
  private readonly statusCache = new Map<string, VaultStatus>();
  private readonly offsiteCache = new Map<string, OffsiteStatus>();
  /** 1.1.8: offsite copies per backup server and site server (for the tree) */
  private readonly listCache = new Map<string, VaultBackup[]>();
  private readonly listing = new Set<string>();
  private readonly listeners = new Set<(serverId: string) => void>();

  constructor(
    private readonly store: ServerStore,
    private readonly connections: ConnectionManager,
    private readonly gate: SafetyGate,
    private readonly helper: Pick<HelperService, 'assertCanManage' | 'runChange'>,
    private readonly secrets: Secrets,
    readonly logger: Logger,
  ) {}

  onDidChange(l: (serverId: string) => void): { dispose(): void } {
    this.listeners.add(l);
    return { dispose: () => this.listeners.delete(l) };
  }

  private emit(id: string): void {
    for (const l of this.listeners) {
      try {
        l(id);
      } catch {
        /* a listener must not break the service */
      }
    }
  }

  vaultCached(id: string): VaultStatus | undefined {
    return this.statusCache.get(id);
  }

  offsiteCached(id: string): OffsiteStatus | undefined {
    return this.offsiteCache.get(id);
  }

  listCached(vaultId: string, siteServerId: string): VaultBackup[] | undefined {
    return this.listCache.get(`${vaultId}|${siteServerId}`);
  }

  /** Loads the list for the tree once (no parallel duplicates); the tree refreshes on the change event. */
  loadList(vaultId: string, siteServerId: string): void {
    const k = `${vaultId}|${siteServerId}`;
    if (this.listing.has(k)) {
      return;
    }
    this.listing.add(k);
    void this.list(vaultId, siteServerId)
      .catch((e) => {
        this.logger.warn(`offsite list of ${siteServerId} on ${vaultId}: ${e instanceof Error ? e.message : String(e)}`);
        this.listCache.set(k, []);
        this.emit(vaultId);
      })
      .finally(() => this.listing.delete(k));
  }

  forget(id: string): void {
    this.statusCache.delete(id);
    this.offsiteCache.delete(id);
    for (const k of [...this.listCache.keys()].filter((x) => x.startsWith(`${id}|`))) {
      this.listCache.delete(k);
    }
  }

  private async read(serverId: string, op: OpSpec, args: string[], what: string): Promise<Reply> {
    const r = await this.connections.run(serverId, op, args);
    const reply = helperReply(r.stdout) as Reply | undefined;
    if (!reply?.ok) {
      throw new BaronError('Remote', `${what}: ${reply?.message ?? `exit ${r.code}`}`);
    }
    return reply;
  }

  private async change(serverId: string, op: OpSpec, args: string[], approval: Approval, secretStdin?: string): Promise<Reply> {
    const r = await this.helper.runChange(serverId, op, args, approval, secretStdin ? { secretStdin } : {});
    const reply = helperReply(r.stdout) as Reply | undefined;
    if (r.code !== 0 || !reply?.ok) {
      throw new BaronError('Remote', `${op.title} failed: ${reply?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
    return reply;
  }

  private async approvedChange(server: ServerRecord, op: OpSpec, args: string[], target: string, effects: string[], typed = false, confirmName = server.name): Promise<Reply> {
    await this.helper.assertCanManage(server.id);
    const req = { server, op, args, target, confirmName, impact: { level: 'isolated' as const, blockers: [], effects, affectedGroups: [], requireTypedConfirmation: typed } };
    const approval = await this.gate.request(req);
    try {
      const reply = await this.change(server.id, op, args, approval);
      await this.gate.record(req, 'succeeded', String(reply.message ?? ''));
      return reply;
    } catch (e) {
      await this.gate.record(req, 'failed', e instanceof Error ? e.message : String(e));
      throw e;
    }
  }

  // ---------------------------------------------------------------- backup server

  async vaultStatus(vaultId: string): Promise<VaultStatus> {
    const r = await this.read(vaultId, OP_H_VAULT_STATUS, [], 'Backup server status unavailable');
    const st = r as unknown as VaultStatus;
    this.statusCache.set(vaultId, st);
    // the copies may have changed: the tree reloads an opened list
    for (const k of [...this.listCache.keys()].filter((x) => x.startsWith(`${vaultId}|`))) {
      this.listCache.delete(k);
    }
    this.emit(vaultId);
    return st;
  }

  /** vault-init + role "backup" + the encryption key (created once, kept in SecretStorage). Returns the key when NEW. */
  async prepareVault(vaultId: string): Promise<{ status: VaultStatus; newKey?: string }> {
    const server = this.store.require(vaultId);
    await this.approvedChange(server, OP_H_VAULT_INIT, [], `backup server ${server.name}`, [
      'Creates the system account "baron-vault" (key login only, no password) and /var/lib/baron/vault (root-only).',
      'Site servers you connect later get their own SSH key here, restricted by sshd to ONE command: hand over a new backup. They cannot read, delete or overwrite backups and get no shell.',
      'Docker is not needed on a backup server. Nothing else on the server is changed.',
    ]);
    await this.store.setRole(vaultId, 'backup');
    let newKey: string | undefined;
    if (!(await this.secrets.get(vaultId, 'vaultKey'))) {
      newKey = newVaultKey();
      await this.secrets.set(vaultId, 'vaultKey', newKey);
    }
    return { status: await this.vaultStatus(vaultId), newKey };
  }

  async vaultKey(vaultId: string): Promise<string | undefined> {
    return this.secrets.get(vaultId, 'vaultKey');
  }

  /** On another computer: store the key the user saved when the backup server was prepared. */
  async setVaultKey(vaultId: string, key: string): Promise<void> {
    if (!VAULT_KEY_RE.test(key)) {
      throw new BaronError('Validation', 'That is not a Baron backup key.');
    }
    await this.secrets.set(vaultId, 'vaultKey', key);
  }

  async list(vaultId: string, siteServerId: string): Promise<VaultBackup[]> {
    const r = await this.read(vaultId, OP_H_VAULT_LIST, [siteServerId], 'Offsite backups unavailable');
    const list = (r.backups as VaultBackup[] | undefined) ?? [];
    this.listCache.set(`${vaultId}|${siteServerId}`, list);
    this.emit(vaultId);
    return list;
  }

  async verify(vaultId: string, sid: string, site: string, backup: string): Promise<{ intact: boolean; problems: string[] }> {
    const r = await this.read(vaultId, OP_H_VAULT_VERIFY, [sid, site, backup], 'Verify failed');
    return { intact: !!r.intact, problems: (r.problems as string[] | undefined) ?? [] };
  }

  async deleteOffsite(vaultId: string, sid: string, site: string, backup: string): Promise<void> {
    await this.approvedChange(this.store.require(vaultId), OP_H_VAULT_DELETE, [sid, site, backup], backup, [
      `Deletes the offsite copy ${backup} of ${site} from the backup server. The backups on the site server are not touched.`,
    ], true, backup);
    await this.list(vaultId, sid).catch(() => undefined);
    await this.vaultStatus(vaultId).catch(() => undefined);
  }

  async setRetention(vaultId: string, daily: number, monthly: number): Promise<number> {
    const r = await this.approvedChange(this.store.require(vaultId), OP_H_VAULT_RETENTION, [String(daily), String(monthly)], 'offsite retention', [
      `Keeps, per site, the newest backup of each of the last ${daily} days and ${monthly} months that have backups, the newest backup, and everything younger than a day.`,
      'Older offsite copies are deleted NOW and after every new upload.',
    ], true, 'retention');
    await this.vaultStatus(vaultId).catch(() => undefined);
    return Number(r.deleted ?? 0);
  }

  // ---------------------------------------------------------------- site servers

  async offsiteStatus(serverId: string): Promise<OffsiteStatus> {
    const r = await this.read(serverId, OP_H_OFFSITE_STATUS, [], 'Offsite status unavailable');
    const st = r as unknown as OffsiteStatus;
    this.offsiteCache.set(serverId, st);
    this.emit(serverId);
    return st;
  }

  async testOffsite(serverId: string): Promise<{ ok: boolean; message?: string; free?: number; name?: string }> {
    const r = await this.read(serverId, OP_H_OFFSITE_TEST, [], 'Test failed');
    return r.ping as { ok: boolean; message?: string };
  }

  /**
   * One plan, one confirmation: the site server creates its key → the backup server authorizes it (receive only) → the
   * site server stores the pinned host key and the encryption key (stdin) and tests the connection.
   */
  async enable(siteServerId: string, vaultId: string, host: string, port: number): Promise<{ ok: boolean; message?: string; free?: number }> {
    const site = this.store.require(siteServerId);
    const vault = this.store.require(vaultId);
    if (vault.role !== 'backup') {
      throw new BaronError('Validation', `"${vault.name}" is not prepared as a backup server (Prepare Backup Server…).`);
    }
    const key = await this.vaultKey(vaultId);
    if (!key) {
      throw new BaronError('Validation', `The backup key of "${vault.name}" is not on this computer. Use "Enter Backup Key…" on it first.`);
    }
    const kh = knownHostsLine(vault, host, port);
    if (!kh) {
      throw new BaronError('Validation', `"${vault.name}" has no verified host key.`);
    }
    await this.helper.assertCanManage(siteServerId);
    await this.helper.assertCanManage(vaultId);
    const label = vaultLabel(site.name);
    const plan = await this.gate.requestPlan({
      title: `Enable offsite backups: ${site.name} → ${vault.name}`,
      summary: [
        `After every backup, ${site.name} sends it ENCRYPTED (gpg, AES-256) to ${vault.name} (${host}:${port}).`,
        `${vault.name} accepts ${site.name}'s key for one thing only: adding new backups — no read, no delete, no overwrite, no shell.`,
        `${site.name} trusts only the host key you verified for ${vault.name} (${vault.hostKey?.sha256}).`,
        `The encryption key is stored root-only on ${site.name}; ${vault.name} never has it.`,
      ],
      steps: [
        { server: site, op: OP_H_OFFSITE_KEY, args: [], target: `offsite key of ${site.name}` },
        { server: vault, op: OP_H_VAULT_AUTHORIZE, target: `${site.name} may send backups` },
        { server: site, op: OP_H_OFFSITE_CONFIG, args: [host, String(port), vaultLabel(vault.name)], target: `backup server ${host}:${port}` },
      ],
      confirmName: site.name,
    });
    const k = await this.change(siteServerId, OP_H_OFFSITE_KEY, [], plan.approve(OP_H_OFFSITE_KEY, siteServerId, []));
    const sid = String(k.serverId);
    const pub = String(k.pub);
    await this.change(vaultId, OP_H_VAULT_AUTHORIZE, [sid, label, pub], plan.approve(OP_H_VAULT_AUTHORIZE, vaultId, [sid, label, pub]));
    const cfgArgs = [host, String(port), vaultLabel(vault.name)];
    const r = await this.change(siteServerId, OP_H_OFFSITE_CONFIG, cfgArgs, plan.approve(OP_H_OFFSITE_CONFIG, siteServerId, cfgArgs), JSON.stringify({ knownHosts: kh, passphrase: key }));
    await this.gate.record({ server: site, op: OP_H_OFFSITE_CONFIG, args: cfgArgs, target: `backup server ${host}:${port}` }, 'succeeded', JSON.stringify(r.ping ?? {}));
    await this.offsiteStatus(siteServerId).catch(() => undefined);
    await this.vaultStatus(vaultId).catch(() => undefined);
    return r.ping as { ok: boolean; message?: string };
  }

  async push(serverId: string, scope: string, backup = ''): Promise<void> {
    await this.approvedChange(this.store.require(serverId), OP_H_OFFSITE_PUSH, [scope, backup], scope === 'all' ? 'all sites' : `${scope}${backup ? ` ${backup}` : ''}`, [
      backup ? `Encrypts backup ${backup} and sends it to the backup server.` : `Encrypts every backup ${scope === 'all' ? 'of every site ' : ''}that is not on the backup server yet and sends it (oldest first).`,
      'Runs on the server in the background (systemd); you can close VS Code. The backups on this server are not changed.',
    ]);
    await this.offsiteStatus(serverId).catch(() => undefined);
  }

  /** Stops sending from this server (and, when known, revokes its key on the backup server). Offsite copies are kept. */
  async disable(serverId: string, vaultId?: string): Promise<void> {
    const site = this.store.require(serverId);
    const st = this.offsiteCache.get(serverId) ?? (await this.offsiteStatus(serverId));
    const vault = vaultId ? this.store.require(vaultId) : undefined;
    const steps = [{ server: site, op: OP_H_OFFSITE_DISABLE, args: [] as string[], target: `offsite backups of ${site.name}` }];
    if (vault) {
      steps.push({ server: vault, op: OP_H_VAULT_REVOKE, args: [st.serverId], target: `key of ${site.name}` });
    }
    const plan = await this.gate.requestPlan({
      title: `Disable offsite backups of ${site.name}`,
      summary: [
        `${site.name} stops sending backups; its offsite key, the pinned host key and the encryption key are deleted from it.`,
        vault ? `${vault.name} no longer accepts ${site.name}'s key. The offsite copies already there are KEPT.` : 'The offsite copies already on the backup server are KEPT.',
      ],
      steps,
      confirmName: site.name,
    });
    await this.change(serverId, OP_H_OFFSITE_DISABLE, [], plan.approve(OP_H_OFFSITE_DISABLE, serverId, []));
    if (vault) {
      await this.change(vault.id, OP_H_VAULT_REVOKE, [st.serverId], plan.approve(OP_H_VAULT_REVOKE, vault.id, [st.serverId]));
      await this.vaultStatus(vault.id).catch(() => undefined);
    }
    await this.offsiteStatus(serverId).catch(() => undefined);
  }

  /** Download one offsite backup (still ENCRYPTED) and check every file against the vault's record (sha256). */
  async fetch(vaultId: string, sid: string, site: string, backup: string, destDir: string, progress?: (m: string) => void): Promise<string[]> {
    await fs.mkdir(destDir, { recursive: true, mode: 0o700 });
    const pull = (file: string) =>
      new Promise<void>((resolve, reject) => {
        const out = createWriteStream(path.join(destDir, file), { mode: 0o600 });
        let rest = '';
        this.connections
          .run(vaultId, OP_H_VAULT_READ, [sid, site, backup, file], {
            onStdout: (chunk) => {
              const lines = (rest + chunk).split('\n');
              rest = lines.pop() ?? '';
              for (const l of lines) {
                if (l) {
                  out.write(Buffer.from(l, 'base64'));
                }
              }
            },
          })
          .then(
            (r) => {
              if (rest) {
                out.write(Buffer.from(rest, 'base64'));
              }
              out.end(() => (r.code === 0 ? resolve() : reject(new BaronError('Remote', `Download of ${file} failed (exit ${r.code}).`))));
            },
            (e) => out.end(() => reject(e)),
          );
      });
    await pull('meta.json');
    const meta = JSON.parse(await fs.readFile(path.join(destDir, 'meta.json'), 'utf8')) as { files: Array<{ name: string; size: number; sha256: string }> };
    for (const f of meta.files) {
      if (!/^[A-Za-z0-9_.-]+\.gpg$/.test(f.name)) {
        throw new BaronError('Remote', `Unexpected file name in the offsite backup: ${f.name}`);
      }
      progress?.(`${f.name} (${Math.max(1, Math.round(f.size / 1024 / 1024))} MiB)`);
      await pull(f.name);
      const sha = await new Promise<string>((res, rej) => {
        const h = createHash('sha256');
        createReadStream(path.join(destDir, f.name)).on('data', (c) => h.update(c)).on('end', () => res(h.digest('hex'))).on('error', rej);
      });
      if (sha !== f.sha256) {
        throw new BaronError('Remote', `${f.name} does not match its checksum on the backup server.`);
      }
    }
    return meta.files.map((f) => f.name);
  }

  /** Only the vault's record of one offsite backup (meta.json: files, versions, profile). */
  async fetchMeta(vaultId: string, sid: string, site: string, backup: string, destDir: string): Promise<void> {
    let text = '';
    const r = await this.connections.run(vaultId, OP_H_VAULT_READ, [sid, site, backup, 'meta.json'], { onStdout: (c) => (text += c) });
    if (r.code !== 0) {
      throw new BaronError('Remote', `Reading the offsite record failed (exit ${r.code}).`);
    }
    await fs.mkdir(destDir, { recursive: true, mode: 0o700 });
    await fs.writeFile(path.join(destDir, 'meta.json'), Buffer.concat(text.split('\n').filter(Boolean).map((l) => Buffer.from(l, 'base64'))), { mode: 0o600 });
  }

  /** The vault(s) this site server sends to (matched by the host name stored on the site server). */
  vaultFor(st: OffsiteStatus): ServerRecord | undefined {
    const vaults = this.store.list().filter((s) => s.role === 'backup');
    return vaults.find((v) => v.host === st.host) ?? (vaults.length === 1 ? vaults[0] : undefined);
  }
}
