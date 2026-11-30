import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import type { HelperService } from '../helper/HelperService';
import { helperReply } from '../helper/protocol';
import { createHash, randomBytes } from 'node:crypto';
import { promises as fs, createReadStream, createWriteStream } from 'node:fs';
import * as path from 'node:path';
import {
  OP_H_BACKUP_DELETE,
  OP_H_BACKUP_IMPORT,
  OP_H_SITE_APP_INSTALL,
  OP_H_SITE_APP_UNINSTALL,
  OP_H_SITE_CHECK,
  OP_H_SITE_MAINT,
  OP_H_SITE_MIGRATE,
  OP_H_BACKUP_LIST,
  OP_H_SITE_APPLOGS,
  OP_H_SITE_TUNNEL,
  OP_H_TUNNEL_DOWN,
  OP_H_TUNNEL_UP,
  OP_H_BACKUP_NOW,
  OP_H_BACKUP_READ,
  OP_H_BACKUP_SCHEDULE,
  OP_H_BACKUP_UPLOAD,
  OP_H_BACKUP_UPLOAD_FINISH,
  OP_H_BACKUP_VERIFY,
  OP_H_SITE_RESTORE,
  OP_H_IMAGES_UNUSED,
  OP_H_PROXY_STATUS,
  OP_H_SITE_RESIZE,
  OP_H_SITE_ROLLBACK,
  OP_H_SITE_UPDATE,
  OP_H_SITE_CREATE,
  OP_H_SITE_DOMAIN,
  OP_H_SITE_DOMAIN_REMOVE,
  OP_H_SITE_LIST,
  OP_H_SITE_LOG,
  OP_H_SITE_REMOVE,
  OP_H_SITE_RESTART,
  OP_H_SITE_START,
  OP_H_SITE_STATUS,
  OP_H_SITE_STOP,
  OpSpec,
} from '../ops/catalog';
import type { Approval } from '../ops/approval';
import { SafetyGate } from '../ops/safety';
import { ConnectionManager } from '../transport/ConnectionManager';
import { CancelToken } from '../transport/ssh/process';
import { BackupInfo, BackupList, BackupManifest, BaronImage, ProxyStatus, SiteMode, SiteRecord, SiteTier, TIERS } from './model';

export interface NewSite {
  site: string;
  hash12: string;
  mode: SiteMode;
  tier: SiteTier;
  /** Apps to install besides frappe (from the image). */
  apps: string[];
  registry: string;
}

/**
 * Phase 4e: sites on a server, all through baron-helper (the helper renders the compose project; the extension only asks,
 * starts and observes). The Administrator password goes to the helper on stdin once and is never stored.
 */
export class SiteService {
  private readonly cache = new Map<string, SiteRecord[]>();
  private readonly listeners = new Set<(serverId: string) => void>();

  onDidChange(l: (serverId: string) => void): { dispose(): void } {
    this.listeners.add(l);
    return { dispose: () => this.listeners.delete(l) };
  }

  private emit(serverId: string): void {
    for (const l of this.listeners) {
      try {
        l(serverId);
      } catch {
        /* a listener must not break the service */
      }
    }
  }

  constructor(
    private readonly store: ServerStore,
    private readonly connections: ConnectionManager,
    private readonly gate: SafetyGate,
    private readonly helper: Pick<HelperService, 'assertCanManage' | 'runChange'>,
    private readonly logger: Logger,
  ) {}

  forget(serverId: string): void {
    if (this.cache.delete(serverId)) {
      this.emit(serverId);
    }
  }

  get(serverId: string): SiteRecord[] | undefined {
    return this.cache.get(serverId);
  }

  async list(serverId: string): Promise<SiteRecord[]> {
    const r = await this.connections.run(serverId, OP_H_SITE_LIST, []);
    const reply = helperReply(r.stdout) as { ok: boolean; sites?: SiteRecord[]; message?: string } | undefined;
    if (!reply?.ok) {
      throw new BaronError('Remote', `Sites unavailable: ${reply?.message ?? `exit ${r.code}`}`);
    }
    const sites = reply.sites ?? [];
    if (sites.some((x) => x.domain)) {
      // certificate state and expiry for the tree (what the proxy really serves)
      const ps = await this.proxyStatus(serverId).catch(() => undefined);
      for (const x of sites) {
        const c = ps?.domains.find((d) => d.site === x.site)?.certificate;
        if (x.domain && c) {
          x.certificate = c;
        }
      }
    }
    this.cache.set(serverId, sites);
    this.emit(serverId);
    return sites;
  }

  async status(serverId: string, site: string): Promise<SiteRecord | undefined> {
    const r = await this.connections.run(serverId, OP_H_SITE_STATUS, [site]);
    const reply = helperReply(r.stdout) as (SiteRecord & { ok: boolean; code?: string; message?: string }) | undefined;
    if (!reply || reply.ok === false) {
      if (reply?.code === 'not-found') {
        return undefined;
      }
      throw new BaronError('Remote', `Site status unavailable: ${reply?.message ?? `exit ${r.code}`}`);
    }
    return reply;
  }

  /** Follow the creation log until the creation ends (or the token is cancelled). */
  follow(serverId: string, site: string, onChunk: (s: string) => void, token?: CancelToken): Promise<unknown> {
    return this.connections.run(serverId, OP_H_SITE_LOG, [site, '1'], { onStdout: onChunk, ...(token ? { token } : {}) });
  }

  async log(serverId: string, site: string): Promise<string> {
    let text = '';
    await this.connections.run(serverId, OP_H_SITE_LOG, [site, '0'], { onStdout: (c) => (text += c) });
    return text;
  }

  planText(serverName: string, n: NewSite, imageLabel: string): string {
    const t = TIERS[n.tier];
    return [
      `# New site ${n.site} on ${serverName}`,
      '',
      `- **Name:** \`${n.site}\` — the final domain. It is also the Frappe site name and **cannot be changed later**.`,
      `- **Image:** \`baron/frappe:${n.hash12}\` (${imageLabel})`,
      `- **Applications:** frappe${n.apps.length ? `, ${n.apps.join(', ')}` : ''}`,
      `- **Mode:** ${n.mode === 'economy' ? 'Economy — database in the shared MariaDB of the server (own database and user)' : 'Isolated — own MariaDB container'}`,
      `- **Size:** ${n.tier} — ${t.workers} web workers, about ${t.estimate[n.mode]} MiB of memory`,
      '',
      '## What the server does (through Baron Helper)',
      '1. Checks the image, the applications and that enough memory and disk are free.',
      `2. Creates the Compose project \`baron-${n.site.replace(/\./g, '-')}\` from Baron Helper's own template: backend (gunicorn), frontend (nginx), websocket, worker, scheduler, redis-cache, redis-queue${n.mode === 'isolated' ? ', db (MariaDB)' : ''}; one private network; memory limits per container; restarts automatically.`,
      `3. ${n.mode === 'economy' ? 'Starts the shared MariaDB (once per server) and connects it to the site network only.' : 'Starts the site\'s own MariaDB.'}`,
      '4. Creates the Frappe site and installs the applications. The Administrator password is used once and not stored.',
      '5. Starts everything and checks that the site answers.',
      '',
      'The site is reachable only from the server itself (127.0.0.1). Open it with **Open Site** (SSH tunnel from this computer). Domain and HTTPS come in Phase 5.',
      'Typical duration: 3–5 minutes. It continues on the server if VS Code is closed.',
      '',
    ].join('\n');
  }

  async create(serverId: string, n: NewSite, adminPassword: string): Promise<{ state: string; port?: number }> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const args = [n.site, n.hash12, n.mode, n.tier, n.apps.length ? n.apps.join(',') : 'none', n.registry];
    this.logger.redactor.addSecret(adminPassword);
    const approval = await this.gate.request({
      server,
      op: OP_H_SITE_CREATE,
      args,
      target: `site ${n.site} (${n.mode}, ${n.tier}) from baron/frappe:${n.hash12}`,
      confirmName: server.name,
      impact: {
        level: 'isolated',
        blockers: [],
        effects: [
          `Creates the site ${n.site}: 7–8 containers, one network and its volumes (about ${TIERS[n.tier].estimate[n.mode]} MiB of memory).`,
          n.mode === 'economy' ? 'Uses the shared MariaDB (created once if missing); other sites are not changed.' : 'Creates a MariaDB container for this site only.',
        ],
        affectedGroups: [],
        requireTypedConfirmation: false,
      },
      details: ['The full plan is open in the editor.'],
    });
    const r = await this.helper.runChange(serverId, OP_H_SITE_CREATE, args, approval, { secretStdin: JSON.stringify({ adminPassword }) });
    const reply = helperReply(r.stdout);
    await this.gate.record({ server, op: OP_H_SITE_CREATE, args, target: n.site }, r.code === 0 && reply?.ok ? 'succeeded' : 'failed', `state ${String(reply?.state)}`);
    if (r.code !== 0 || !reply?.ok) {
      throw new BaronError('Remote', `The site could not be created: ${reply?.message ?? (r.stdout + r.stderr).trim().split('\n').pop() ?? `exit ${r.code}`}`);
    }
    this.logger.info(`site ${n.site} on "${server.name}": ${String(reply.state)}`);
    return { state: String(reply.state), port: typeof reply.port === 'number' ? reply.port : undefined };
  }

  async action(serverId: string, site: string, action: 'start' | 'stop' | 'restart'): Promise<void> {
    const op: OpSpec = { start: OP_H_SITE_START, stop: OP_H_SITE_STOP, restart: OP_H_SITE_RESTART }[action];
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const req = {
      server, op, args: [site], target: `site ${site}`, confirmName: site,
      impact: {
        level: 'isolated' as const,
        blockers: [],
        effects: [action === 'start' ? `Starts all containers of ${site}.` : `${action === 'stop' ? 'Stops' : 'Restarts'} all containers of ${site}: users are disconnected${action === 'stop' ? ' until it is started again' : ' for a few seconds'}.`],
        affectedGroups: [],
        requireTypedConfirmation: false,
      },
    };
    const approval = await this.gate.request(req);
    const r = await this.helper.runChange(serverId, op, [site], approval);
    await this.gate.record(req, r.code === 0 ? 'succeeded' : 'failed', `rc ${r.code}`);
    if (r.code !== 0) {
      throw new BaronError('Remote', `${op.title} failed: ${helperReply(r.stdout)?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
  }

  /** Backup first, then remove. deleteData also deletes the volumes and the database (asked separately by the caller). */
  async remove(serverId: string, site: string, deleteData: boolean): Promise<{ backup: string | null }> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const args = [site, deleteData ? '1' : '0'];
    const req = {
      server, op: OP_H_SITE_REMOVE, args, target: `site ${site}`, confirmName: site,
      impact: {
        level: 'isolated' as const,
        blockers: [],
        effects: [
          'A full backup (database + files) is taken first and kept on the server in /var/lib/baron/backups/. If it fails, nothing is removed.',
          'Removes the containers and the network of the site.',
          deleteData ? 'DELETES the site data: its volumes, its database and its database user. This cannot be undone.' : 'Keeps the data volumes (they can be deleted later with "Remove Site… → delete data").',
        ],
        affectedGroups: [],
        requireTypedConfirmation: true,
      },
    };
    const approval = await this.gate.request(req);
    const r = await this.helper.runChange(serverId, OP_H_SITE_REMOVE, args, approval);
    const reply = helperReply(r.stdout);
    await this.gate.record(req, r.code === 0 && reply?.ok ? 'succeeded' : 'failed', `backup ${String(reply?.backup)}; data deleted ${String(reply?.dataDeleted)}`);
    if (r.code !== 0 || !reply?.ok) {
      throw new BaronError('Remote', `The site was not removed: ${reply?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
    return { backup: (reply.backup as string | null) ?? null };
  }

  async proxyStatus(serverId: string): Promise<ProxyStatus> {
    const r = await this.connections.run(serverId, OP_H_PROXY_STATUS, []);
    const reply = helperReply(r.stdout) as (ProxyStatus & { ok: boolean; message?: string }) | undefined;
    if (!reply?.ok) {
      throw new BaronError('Remote', `Proxy status unavailable: ${reply?.message ?? `exit ${r.code}`}`);
    }
    return reply;
  }

  /** Serve the site on its domain with HTTPS through the server's Caddy proxy (created on first use). */
  async setDomain(serverId: string, site: string, o: { www: boolean; tls: 'auto' | 'internal'; email: string; registry: string }): Promise<string> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const args = [site, o.tls, o.registry, o.www ? '1' : '0', o.email];
    const req = {
      server, op: OP_H_SITE_DOMAIN, args, target: `domain ${site}${o.www ? ` + www.${site}` : ''}`, confirmName: site,
      impact: {
        level: 'isolated' as const,
        blockers: [],
        effects: [
          `https://${site} serves this site${o.www ? ` (www.${site} redirects to it)` : ''}; certificate: ${o.tls === 'auto' ? "Let's Encrypt (automatic renewal)" : 'Caddy internal CA (testing / private networks — browsers will warn)'}.`,
          'The server\'s proxy (Caddy) publishes ports 80 and 443; it is created the first time and shared by all site domains.',
          'The proxy joins this site\'s network only; other sites are not changed. Frappe host_name becomes the https URL.',
        ],
        affectedGroups: [],
        requireTypedConfirmation: false,
      },
    };
    const approval = await this.gate.request(req);
    const r = await this.helper.runChange(serverId, OP_H_SITE_DOMAIN, args, approval);
    const reply = helperReply(r.stdout);
    await this.gate.record(req, r.code === 0 && reply?.ok ? 'succeeded' : 'failed', String(reply?.url ?? reply?.message ?? ''));
    if (r.code !== 0 || !reply?.ok) {
      throw new BaronError('Remote', `The domain was not set: ${reply?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
    return String(reply.url);
  }

  /** Cloudflare Tunnel connector up (token on stdin; nothing restarts when the token is unchanged). */
  async tunnelUp(serverId: string, token: string, registry: string): Promise<void> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const req = {
      server, op: OP_H_TUNNEL_UP, args: [registry], target: 'Cloudflare Tunnel connector', confirmName: server.name,
      impact: {
        level: 'isolated' as const,
        blockers: [],
        effects: [
          'Starts (or keeps) the container baron-tunnel (cloudflared, pinned image). It connects OUT to Cloudflare; no port is opened on the server.',
          'The tunnel token is stored root-only on the server (needed to reconnect after a reboot). It is never shown or logged.',
        ],
        affectedGroups: [],
        requireTypedConfirmation: false,
      },
    };
    const approval = await this.gate.request(req);
    const r = await this.helper.runChange(serverId, OP_H_TUNNEL_UP, [registry], approval, { secretStdin: JSON.stringify({ token }) });
    const reply = helperReply(r.stdout);
    await this.gate.record(req, r.code === 0 && reply?.ok ? 'succeeded' : 'failed', String(reply?.message ?? reply?.tunnel ?? ''));
    if (r.code !== 0 || !reply?.ok) {
      throw new BaronError('Remote', `The tunnel connector did not start: ${reply?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
  }

  /** The tunnel connector joins the site network; returns the upstream for the ingress rule. */
  async siteTunnel(serverId: string, site: string): Promise<string> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const req = {
      server, op: OP_H_SITE_TUNNEL, args: [site], target: `domain ${site} (Cloudflare Tunnel)`, confirmName: site,
      impact: {
        level: 'isolated' as const,
        blockers: [],
        effects: [`https://${site} is served through Cloudflare Tunnel (HTTPS by Cloudflare).`, 'The tunnel connector joins this site\'s network only. Frappe host_name becomes the https URL.'],
        affectedGroups: [],
        requireTypedConfirmation: false,
      },
    };
    const approval = await this.gate.request(req);
    const r = await this.helper.runChange(serverId, OP_H_SITE_TUNNEL, [site], approval);
    const reply = helperReply(r.stdout);
    await this.gate.record(req, r.code === 0 && reply?.ok ? 'succeeded' : 'failed', String(reply?.upstream ?? reply?.message ?? ''));
    if (r.code !== 0 || !reply?.ok) {
      throw new BaronError('Remote', `The site was not published through the tunnel: ${reply?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
    return String(reply.upstream);
  }

  async tunnelDown(serverId: string): Promise<void> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const req = {
      server, op: OP_H_TUNNEL_DOWN, args: [], target: 'Cloudflare Tunnel connector', confirmName: server.name,
      impact: { level: 'isolated' as const, blockers: [], effects: ['Stops and removes baron-tunnel and deletes its token from the server. Refused while a site still uses it.'], affectedGroups: [], requireTypedConfirmation: false },
    };
    const approval = await this.gate.request(req);
    const r = await this.helper.runChange(serverId, OP_H_TUNNEL_DOWN, [], approval);
    await this.gate.record(req, r.code === 0 ? 'succeeded' : 'failed', `rc ${r.code}`);
    if (r.code !== 0) {
      throw new BaronError('Remote', `The tunnel connector was not removed: ${helperReply(r.stdout)?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
  }

  async removeDomain(serverId: string, site: string): Promise<void> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const req = {
      server, op: OP_H_SITE_DOMAIN_REMOVE, args: [site], target: `domain of ${site}`, confirmName: site,
      impact: {
        level: 'isolated' as const,
        blockers: [],
        effects: [`https://${site} stops serving this site; it stays reachable through Open Site (SSH tunnel). Certificates are kept by the proxy.`],
        affectedGroups: [],
        requireTypedConfirmation: false,
      },
    };
    const approval = await this.gate.request(req);
    const r = await this.helper.runChange(serverId, OP_H_SITE_DOMAIN_REMOVE, [site], approval);
    await this.gate.record(req, r.code === 0 ? 'succeeded' : 'failed', `rc ${r.code}`);
    if (r.code !== 0) {
      throw new BaronError('Remote', `The domain was not removed: ${helperReply(r.stdout)?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
  }

  /** Update a site to a newer image (server-side job: backup → stop → migrate → assets → start → health). */
  async update(serverId: string, site: string, hash12: string, summary: string[], allowVersionLabel = false): Promise<string> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const args = [site, hash12, allowVersionLabel ? '1' : '0'];
    const req = {
      server, op: OP_H_SITE_UPDATE, args, target: `site ${site} → baron/frappe:${hash12}`, confirmName: site,
      impact: {
        level: 'isolated' as const,
        blockers: [],
        effects: [
          'A full pre-update backup (database + files) is taken first; if it fails, nothing changes.',
          `The site is STOPPED during the update (users get no response) — usually a few minutes; migrate runs with the new image.`,
          'If migrate fails, the site stays stopped with the error: then use "Rollback Update…" or update again with a fixed image.',
          ...(allowVersionLabel ? ['VERSION-LABEL OVERRIDE: frappe\'s version number is lower in the new image; allowed only because you confirmed it is a version-number correction of the same code.'] : []),
          ...summary,
        ],
        affectedGroups: [],
        requireTypedConfirmation: allowVersionLabel,
      },
    };
    const approval = await this.gate.request(req);
    const r = await this.helper.runChange(serverId, OP_H_SITE_UPDATE, args, approval);
    const reply = helperReply(r.stdout);
    await this.gate.record(req, r.code === 0 && reply?.ok ? 'succeeded' : 'failed', String(reply?.state ?? reply?.message ?? ''));
    if (r.code !== 0 || !reply?.ok) {
      throw new BaronError('Remote', `The update was not started: ${reply?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
    return String(reply.state);
  }

  /** Restore the pre-update backup and the previous image (explicit, typed confirmation). */
  async rollback(serverId: string, s: SiteRecord): Promise<string> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const req = {
      server, op: OP_H_SITE_ROLLBACK, args: [s.site], target: `site ${s.site} → baron/frappe:${s.previous?.hash12}`, confirmName: s.site,
      impact: {
        level: 'isolated' as const,
        blockers: [],
        effects: [
          `Restores the database and files of ${s.site} from the pre-update backup (${s.previous?.backup}) and runs the previous image baron/frappe:${s.previous?.hash12}.`,
          'EVERYTHING written to the site since that backup is lost. The site is stopped during the restore.',
          'The database is recreated by Baron Helper and the dump imported with the site\'s own credentials.',
        ],
        affectedGroups: [],
        requireTypedConfirmation: true,
      },
    };
    const approval = await this.gate.request(req);
    const r = await this.helper.runChange(serverId, OP_H_SITE_ROLLBACK, [s.site], approval);
    const reply = helperReply(r.stdout);
    await this.gate.record(req, r.code === 0 && reply?.ok ? 'succeeded' : 'failed', String(reply?.state ?? reply?.message ?? ''));
    if (r.code !== 0 || !reply?.ok) {
      throw new BaronError('Remote', `The rollback was not started: ${reply?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
    return String(reply.state);
  }

  async resize(serverId: string, site: string, tier: SiteTier, mode: SiteMode): Promise<void> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const req = {
      server, op: OP_H_SITE_RESIZE, args: [site, tier], target: `site ${site} → ${tier}`, confirmName: site,
      impact: {
        level: 'isolated' as const,
        blockers: [],
        effects: [`${site} becomes ${tier}: ${TIERS[tier].workers} web workers, about ${TIERS[tier].estimate[mode]} MiB. Its containers restart (a few seconds without response).`],
        affectedGroups: [],
        requireTypedConfirmation: false,
      },
    };
    const approval = await this.gate.request(req);
    const r = await this.helper.runChange(serverId, OP_H_SITE_RESIZE, [site, tier], approval);
    await this.gate.record(req, r.code === 0 ? 'succeeded' : 'failed', `rc ${r.code}`);
    if (r.code !== 0) {
      throw new BaronError('Remote', `The size was not changed: ${helperReply(r.stdout)?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
  }

  async images(serverId: string): Promise<BaronImage[]> {
    const r = await this.connections.run(serverId, OP_H_IMAGES_UNUSED, []);
    const reply = helperReply(r.stdout) as { ok: boolean; images?: BaronImage[]; message?: string } | undefined;
    if (!reply?.ok) {
      throw new BaronError('Remote', `Images unavailable: ${reply?.message ?? `exit ${r.code}`}`);
    }
    return reply.images ?? [];
  }

  // ---------------------------------------------------------------- Phase 7: backups
  private readonly backupCache = new Map<string, BackupList>();

  backupsCached(serverId: string, site: string): BackupList | undefined {
    return this.backupCache.get(`${serverId}:${site}`);
  }

  /** Phase 8: the Frappe log files of a site (bench logs + the site's own logs folder). */
  async appLogFiles(serverId: string, site: string): Promise<Array<{ file: string; size: number; modified: string }>> {
    const r = await this.connections.run(serverId, OP_H_SITE_APPLOGS, [site]);
    const reply = helperReply(r.stdout) as { ok: boolean; message?: string; files?: Array<{ file: string; size: number; modified: string }> } | undefined;
    if (!reply?.ok) {
      throw new BaronError('Remote', `Framework logs unavailable: ${reply?.message ?? `exit ${r.code}`}`);
    }
    return reply.files ?? [];
  }

  async backups(serverId: string, site: string): Promise<BackupList> {
    const r = await this.connections.run(serverId, OP_H_BACKUP_LIST, [site]);
    const reply = helperReply(r.stdout) as (BackupList & { ok: boolean; message?: string }) | undefined;
    if (!reply?.ok) {
      throw new BaronError('Remote', `Backups unavailable: ${reply?.message ?? `exit ${r.code}`}`);
    }
    const v: BackupList = { schedule: reply.schedule ?? null, backups: reply.backups ?? [], last: reply.last ?? null, lastError: reply.lastError ?? null };
    this.backupCache.set(`${serverId}:${site}`, v);
    this.emit(serverId);
    return v;
  }

  /** One confirmed helper change (the confirmation shows `effects`); throws with the helper's message on failure. */
  approvedChange(serverId: string, op: OpSpec, args: string[], target: string, effects: string[], typed = false, confirmName = ''): Promise<Record<string, unknown>> {
    return this.approved(serverId, op, args, target, effects, typed, confirmName);
  }

  private async approved(serverId: string, op: OpSpec, args: string[], target: string, effects: string[], typed = false, confirmName = '') {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const req = { server, op, args, target, confirmName: confirmName || target, impact: { level: 'isolated' as const, blockers: [], effects, affectedGroups: [], requireTypedConfirmation: typed } };
    const approval = await this.gate.request(req);
    const r = await this.helper.runChange(serverId, op, args, approval);
    const reply = helperReply(r.stdout);
    await this.gate.record(req, r.code === 0 && reply?.ok ? 'succeeded' : 'failed', String(reply?.message ?? reply?.backup ?? reply?.state ?? ''));
    if (r.code !== 0 || !reply?.ok) {
      throw new BaronError('Remote', `${op.title} failed: ${reply?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
    return reply;
  }

  async backupNow(serverId: string, site: string): Promise<BackupInfo> {
    const reply = await this.approved(serverId, OP_H_BACKUP_NOW, [site], `backup of ${site}`, [
      `Full backup of ${site} (database + public and private files) to /var/lib/baron/backups/ on the server, with a manifest (sha256 of every file).`,
      'The site keeps running. Manual backups are never deleted automatically.',
    ]);
    await this.backups(serverId, site).catch(() => undefined);
    return reply.backup as BackupInfo;
  }

  async schedule(serverId: string, site: string, hour: string, keepDaily: number, keepWeekly: number): Promise<void> {
    await this.approved(serverId, OP_H_BACKUP_SCHEDULE, [site, hour, String(keepDaily), String(keepWeekly)], `backup schedule of ${site}`,
      hour === 'off'
        ? ['Removes the daily backup timer of this site. Existing backups are kept.']
        : [`A systemd timer on the server backs up ${site} every day at ${hour}:00 (server time), even when VS Code is closed.`,
          `Keeps the newest ${keepDaily} scheduled backups plus one per week for ${keepWeekly} weeks; older SCHEDULED backups are deleted. Manual, pre-update, pre-remove and pre-restore backups are never deleted automatically.`]);
    await this.backups(serverId, site).catch(() => undefined);
  }

  async verify(serverId: string, site: string, id: string): Promise<{ intact: boolean; problems: string[] }> {
    const r = await this.connections.run(serverId, OP_H_BACKUP_VERIFY, [site, id]);
    const reply = helperReply(r.stdout) as { ok: boolean; intact?: boolean; problems?: string[]; message?: string } | undefined;
    if (!reply?.ok) {
      throw new BaronError('Remote', `Verify failed: ${reply?.message ?? `exit ${r.code}`}`);
    }
    return { intact: !!reply.intact, problems: reply.problems ?? [] };
  }

  /** Download every file of a backup (base64 stream, decoded line by line) and check it against the manifest locally. */
  async download(serverId: string, site: string, b: BackupInfo, destDir: string, progress?: (msg: string) => void): Promise<string> {
    await fs.mkdir(destDir, { recursive: true, mode: 0o700 });
    const pull = (file: string) => new Promise<void>((resolve, reject) => {
      const out = createWriteStream(path.join(destDir, file), { mode: 0o600 });
      let rest = '';
      this.connections.run(serverId, OP_H_BACKUP_READ, [site, b.id, file], {
        onStdout: (chunk) => {
          const lines = (rest + chunk).split('\n');
          rest = lines.pop() ?? '';
          for (const l of lines) {
            if (l) {
              out.write(Buffer.from(l, 'base64'));
            }
          }
        },
      }).then((r) => {
        if (rest) {
          out.write(Buffer.from(rest, 'base64'));
        }
        out.end(() => (r.code === 0 ? resolve() : reject(new BaronError('Remote', `Download of ${file} failed (exit ${r.code}).`))));
      }, (e) => out.end(() => reject(e)));
    });
    await pull('manifest.json');
    const man = JSON.parse(await fs.readFile(path.join(destDir, 'manifest.json'), 'utf8')) as BackupManifest;
    for (const f of man.files) {
      progress?.(`${f.name} (${Math.round(f.size / 1024 / 1024)} MiB)`);
      await pull(f.name);
      const sha = await new Promise<string>((res, rej) => {
        const h = createHash('sha256');
        createReadStream(path.join(destDir, f.name)).on('data', (c) => h.update(c)).on('end', () => res(h.digest('hex'))).on('error', rej);
      });
      if (sha !== f.sha256) {
        throw new BaronError('Remote', `Downloaded ${f.name} does not match its checksum; the download was not kept complete.`);
      }
    }
    return destDir;
  }

  /** Upload a backup folder (with its manifest) in 8 MiB chunks to the server's staging area, then accept it there. */
  /** `manifest` (1.1.2): built for a plain Frappe backup folder; it is sent from memory, the folder is only read. */
  async upload(serverId: string, site: string, srcDir: string, progress?: (msg: string) => void, manifest?: BackupManifest): Promise<string> {
    const man = manifest ?? (JSON.parse(await fs.readFile(path.join(srcDir, 'manifest.json'), 'utf8')) as BackupManifest);
    const manBuf = manifest ? Buffer.from(JSON.stringify(manifest, null, 1)) : undefined;
    for (const f of man.files) {
      const st = await fs.stat(path.join(srcDir, f.name));
      if (st.size !== f.size) {
        throw new BaronError('Validation', `${f.name} in ${srcDir} does not match its manifest (size).`);
      }
    }
    const id = randomBytes(8).toString('hex');
    const CHUNK = 8 * 1024 * 1024;
    for (const name of ['manifest.json', ...man.files.map((f) => f.name)]) {
      if (name === 'manifest.json' && manBuf) {
        progress?.('manifest.json');
        const r = await this.connections.run(serverId, OP_H_BACKUP_UPLOAD, [site, id, name, '0'], { stdinData: manBuf.toString('base64') });
        if (r.code !== 0) {
          throw new BaronError('Remote', `Upload of ${name} failed: ${helperReply(r.stdout)?.message ?? `exit ${r.code}`}`);
        }
        continue;
      }
      const fh = await fs.open(path.join(srcDir, name), 'r');
      try {
        const buf = Buffer.alloc(CHUNK);
        for (let i = 0; ; i++) {
          const { bytesRead } = await fh.read(buf, 0, CHUNK, null);
          if (!bytesRead && i > 0) {
            break;
          }
          progress?.(`${name} part ${i + 1}`);
          const r = await this.connections.run(serverId, OP_H_BACKUP_UPLOAD, [site, id, name, String(i)], { stdinData: buf.subarray(0, bytesRead).toString('base64') });
          if (r.code !== 0) {
            throw new BaronError('Remote', `Upload of ${name} failed: ${helperReply(r.stdout)?.message ?? `exit ${r.code}`}`);
          }
          if (bytesRead < CHUNK) {
            break;
          }
        }
      } finally {
        await fh.close();
      }
    }
    const reply = await this.approved(serverId, OP_H_BACKUP_UPLOAD_FINISH, [site, id], `uploaded backup for ${site}`, [
      `Verifies the uploaded files against their manifest (sha256), then keeps them as a backup of ${site} ("uploaded"). Nothing is restored yet.`,
    ]);
    await this.backups(serverId, site).catch(() => undefined);
    return String(reply.backup);
  }

  async deleteBackup(serverId: string, site: string, b: BackupInfo): Promise<void> {
    await this.approved(serverId, OP_H_BACKUP_DELETE, [site, b.id], b.id, [
      `Deletes backup ${b.id} of ${site} (${b.kind}) from the server. This cannot be undone — download it first if you may need it.`,
    ], true, b.id);
    await this.backups(serverId, site).catch(() => undefined);
  }

  async restore(serverId: string, s: SiteRecord, b: BackupInfo, allowVersionLabel: boolean): Promise<string> {
    const reply = await this.approved(serverId, OP_H_SITE_RESTORE, [s.site, b.id, allowVersionLabel ? '1' : '0'], s.site, [
      `Replaces the database and the files of ${s.site} with backup ${b.id}${b.createdAt ? ` (${b.createdAt})` : ''}.`,
      'A full pre-restore backup of the current state is taken first (if it fails, nothing changes). The site is stopped during the restore, then migrate runs with its current image.',
      'Everything written to the site since that backup is lost (it remains in the pre-restore backup).',
      ...(allowVersionLabel ? ['VERSION-LABEL OVERRIDE: the backup reports a higher frappe version than the site runs; allowed only as a version-number correction of the same code.'] : []),
    ], true, s.site);
    return String(reply.state);
  }

  // ---------------------------------------------------------------- Phase 9: maintenance, applications, plans

  /** Run a helper change with an approval minted elsewhere (a plan); throws with the helper's message on failure. */
  async runApproved(serverId: string, op: OpSpec, args: string[], approval: Approval, secretStdin?: string): Promise<Record<string, unknown>> {
    const r = await this.helper.runChange(serverId, op, args, approval, secretStdin ? { secretStdin } : {});
    const reply = helperReply(r.stdout);
    if (r.code !== 0 || !reply?.ok) {
      throw new BaronError('Remote', `${op.title} failed: ${reply?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
    this.emit(serverId);
    return reply;
  }

  /** Poll the site until no job runs on it (creation, update, restore, maintenance). */
  async waitIdle(serverId: string, site: string, timeoutMs = 3 * 3600_000, everyMs = 4000, onStep?: (step: string) => void): Promise<SiteRecord> {
    const busy = new Set(['creating', 'updating', 'rolling-back', 'restoring', 'maintaining']);
    const end = Date.now() + timeoutMs;
    let last = '';
    for (;;) {
      const s = await this.status(serverId, site);
      if (!s) {
        throw new BaronError('NotFound', `Site ${site} no longer exists.`);
      }
      const step = `${s.state}${s.step ? ` · ${s.step}` : ''}`;
      if (step !== last) {
        onStep?.(step);
        last = step;
      }
      if (!busy.has(s.state)) {
        return s;
      }
      if (Date.now() > end) {
        throw new BaronError('Remote', `${site} is still ${s.state} after ${Math.round(timeoutMs / 60000)} min.`);
      }
      await new Promise((r) => setTimeout(r, everyMs));
    }
  }

  async check(serverId: string, site: string): Promise<{ ping: boolean; users: number; doctypes: number; tables: number; installedApps: string[]; maintenance: boolean; scheduler: boolean | null }> {
    const r = await this.connections.run(serverId, OP_H_SITE_CHECK, [site]);
    const reply = helperReply(r.stdout) as (Record<string, unknown> & { ok?: boolean; message?: string }) | undefined;
    if (!reply?.ok) {
      throw new BaronError('Remote', `Site check failed: ${reply?.message ?? `exit ${r.code}`}`);
    }
    return reply as never;
  }

  private static readonly MAINT_TEXT: Record<string, string[]> = {
    'clear-cache': ['Clears the cache of the site (frappe clear-cache and clear-website-cache). Pages are slower for a moment while it refills.'],
    'maintenance-on': ['Visitors see "under maintenance"; Administrator can still log in. Turn it off with Maintenance Mode Off.'],
    'maintenance-off': ['The site is open to visitors again.'],
    'scheduler-on': ['Scheduled jobs (e-mails, reports, auto-repeat, …) run again.'],
    'scheduler-off': ['Scheduled jobs stop until you turn the scheduler on again. The site itself keeps working.'],
  };

  async maint(serverId: string, site: string, action: 'clear-cache' | 'maintenance-on' | 'maintenance-off' | 'scheduler-on' | 'scheduler-off'): Promise<string> {
    const reply = await this.approved(serverId, OP_H_SITE_MAINT, [site, action], `${site}: ${action}`, SiteService.MAINT_TEXT[action]);
    await this.list(serverId).catch(() => undefined);
    return String(reply.output ?? '');
  }

  async migrate(serverId: string, site: string): Promise<string> {
    const reply = await this.approved(serverId, OP_H_SITE_MIGRATE, [site], `migrate ${site}`, [
      'A full backup is taken first ("pre-maint"); if it fails, nothing changes.',
      'Background jobs stop while frappe migrate runs; the site stays reachable.',
      'If migrate fails, the site is STOPPED with the error and the backup to restore is named.',
    ]);
    return String(reply.state);
  }

  async installApp(serverId: string, site: string, app: string): Promise<string> {
    const reply = await this.approved(serverId, OP_H_SITE_APP_INSTALL, [site, app], `${app} on ${site}`, [
      `Installs ${app} (already in the site's image) on ${site}: frappe install-app creates its tables and runs its setup.`,
      'A full backup is taken first; if the installation fails, the site is stopped and the backup to restore is named.',
    ]);
    return String(reply.state);
  }

  async uninstallApp(serverId: string, site: string, app: string): Promise<string> {
    const reply = await this.approved(serverId, OP_H_SITE_APP_UNINSTALL, [site, app], `${app} on ${site}`, [
      `REMOVES ${app} from ${site}: frappe uninstall-app DELETES its DocTypes, tables and every record in them.`,
      'A full backup is taken first ("pre-maint"). The application stays in the image (it can be installed again).',
      'Note: that backup contains the application, so restoring it needs the application installed again first.',
    ], true, app);
    return String(reply.state);
  }

  /** Upload already-ENCRYPTED backup files (from the backup server) to the staging area; returns the upload id. */
  async uploadFiles(serverId: string, site: string, srcDir: string, names: string[], progress?: (msg: string) => void): Promise<string> {
    const id = randomBytes(8).toString('hex');
    const CHUNK = 8 * 1024 * 1024;
    for (const name of names) {
      const fh = await fs.open(path.join(srcDir, name), 'r');
      try {
        const buf = Buffer.alloc(CHUNK);
        for (let i = 0; ; i++) {
          const { bytesRead } = await fh.read(buf, 0, CHUNK, null);
          if (!bytesRead && i > 0) {
            break;
          }
          progress?.(`${name} part ${i + 1}`);
          const r = await this.connections.run(serverId, OP_H_BACKUP_UPLOAD, [site, id, name, String(i)], { stdinData: buf.subarray(0, bytesRead).toString('base64') });
          if (r.code !== 0) {
            throw new BaronError('Remote', `Upload of ${name} failed: ${helperReply(r.stdout)?.message ?? `exit ${r.code}`}`);
          }
          if (bytesRead < CHUNK) {
            break;
          }
        }
      } finally {
        await fh.close();
      }
    }
    return id;
  }

  /** Decrypt an uploaded offsite backup on the server (key on stdin) and keep it as an "uploaded" backup of the site. */
  async importEncrypted(serverId: string, site: string, uploadId: string, key: string, approval?: Approval): Promise<string> {
    if (approval) {
      const reply = await this.runApproved(serverId, OP_H_BACKUP_IMPORT, [site, uploadId], approval, JSON.stringify({ passphrase: key }));
      await this.backups(serverId, site).catch(() => undefined);
      return String(reply.backup);
    }
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const req = {
      server, op: OP_H_BACKUP_IMPORT, args: [site, uploadId], target: `offsite backup for ${site}`, confirmName: site,
      impact: { level: 'isolated' as const, blockers: [], effects: [`Decrypts the uploaded files on ${server.name}, verifies them against their manifest and keeps them as a backup of ${site} ("uploaded"). Nothing is restored yet.`], affectedGroups: [], requireTypedConfirmation: false },
    };
    const a = await this.gate.request(req);
    try {
      const reply = await this.runApproved(serverId, OP_H_BACKUP_IMPORT, [site, uploadId], a, JSON.stringify({ passphrase: key }));
      await this.gate.record(req, 'succeeded', String(reply.backup ?? ''));
      await this.backups(serverId, site).catch(() => undefined);
      return String(reply.backup);
    } catch (e) {
      await this.gate.record(req, 'failed', e instanceof Error ? e.message : String(e));
      throw e;
    }
  }
}
