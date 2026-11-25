import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import type { HelperService } from '../helper/HelperService';
import { helperReply } from '../helper/protocol';
import {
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
import { SafetyGate } from '../ops/safety';
import { ConnectionManager } from '../transport/ConnectionManager';
import { CancelToken } from '../transport/ssh/process';
import { BaronImage, ProxyStatus, SiteMode, SiteRecord, SiteTier, TIERS } from './model';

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
  async update(serverId: string, site: string, hash12: string, summary: string[]): Promise<string> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const args = [site, hash12];
    const req = {
      server, op: OP_H_SITE_UPDATE, args, target: `site ${site} → baron/frappe:${hash12}`, confirmName: site,
      impact: {
        level: 'isolated' as const,
        blockers: [],
        effects: [
          'A full pre-update backup (database + files) is taken first; if it fails, nothing changes.',
          `The site is STOPPED during the update (users get no response) — usually a few minutes; migrate runs with the new image.`,
          'If migrate fails, the site stays stopped with the error: then use "Rollback Update…" or update again with a fixed image.',
          ...summary,
        ],
        affectedGroups: [],
        requireTypedConfirmation: false,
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
}
