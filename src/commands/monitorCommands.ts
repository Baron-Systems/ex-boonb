import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { required } from '../core/required';
import { LogManager } from '../logs/LogManager';
import { MonitorService } from '../monitor/MonitorService';
import { Alert } from '../monitor/model';
import { OP_H_SITE_APPLOG, OP_H_SITE_LOGS } from '../ops/catalog';
import { SiteRecord } from '../sites/model';
import { SiteService } from '../sites/SiteService';
import type { Prompter } from '../ui/prompter';

/** Phase 8 commands: monitoring panel, alerts list, site logs (all services) and Frappe log files. All read-only. */
export interface MonitorCommandDeps {
  servers: ServerStore;
  sites: SiteService;
  monitor: MonitorService;
  logs: LogManager;
  prompter: () => Prompter;
  openPanel: (serverId: string) => void;
}

interface MonitorArgs {
  serverId?: string;
  site?: string;
  /** tests / callers: skip the pickers */
  service?: string;
  lines?: string;
  since?: string;
  follow?: boolean;
  file?: string;
}

const SERVICES = ['backend', 'worker', 'scheduler', 'websocket', 'frontend', 'redis-queue', 'redis-cache', 'db'];

function args(a: unknown): MonitorArgs {
  const o = (a && typeof a === 'object' ? a : {}) as MonitorArgs & { s?: SiteRecord; server?: { id: string } };
  return { ...o, ...(o.s?.site ? { site: o.s.site } : {}), ...(!o.serverId && o.server?.id ? { serverId: o.server.id } : {}) };
}

async function serverOf(d: MonitorCommandDeps, a: MonitorArgs, title: string): Promise<string> {
  if (a.serverId) {
    d.servers.require(a.serverId);
    return a.serverId;
  }
  const list = d.servers.list().filter((s) => s.status === 'verified');
  if (!list.length) {
    throw new BaronError('NotFound', 'No server with a verified host key.');
  }
  return required(await d.prompter().pick(list.map((s) => ({ label: s.name, description: s.host, value: s.id })), { title }));
}

async function siteOf(d: MonitorCommandDeps, serverId: string, a: MonitorArgs, title: string): Promise<string> {
  if (a.site) {
    return a.site;
  }
  const list = (await d.sites.list(serverId)).filter((s) => s.state !== 'removed');
  return required(await d.prompter().pick(list.map((s) => ({ label: s.site, description: `${s.state} · ${s.mode} · ${s.tier}`, value: s.site })), { title }));
}

export async function openMonitor(d: MonitorCommandDeps, arg: unknown): Promise<string> {
  const serverId = await serverOf(d, args(arg), 'Monitor — server');
  d.openPanel(serverId);
  return serverId;
}

/** Every current alert of every monitored server; picking one opens that server's monitor. */
export async function showAlerts(d: MonitorCommandDeps): Promise<Array<Alert & { serverId: string }>> {
  const all = d.monitor.allAlerts();
  if (!all.length) {
    d.prompter().info('No alerts. (Servers are checked every minute while connected.)');
    return all;
  }
  const pick = await d.prompter().pick(
    all.map((a) => ({ label: `${a.level === 'error' ? '$(error)' : '$(warning)'} ${a.message}`, description: d.servers.get(a.serverId)?.name, value: a.serverId })),
    { title: `Baron alerts (${all.length})` },
  );
  if (pick) {
    d.openPanel(pick);
  }
  return all;
}

export async function siteLogs(d: MonitorCommandDeps, arg: unknown): Promise<string> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Site Logs — server');
  const server = d.servers.require(serverId);
  const site = await siteOf(d, serverId, a, 'Site Logs — site');
  const service =
    a.service ??
    required(
      await d.prompter().pick([{ label: 'All services', value: '' }, ...SERVICES.map((s) => ({ label: s, value: s }))], { title: `Site Logs — ${site}: service` }),
    );
  let lines = a.lines;
  let since = a.since;
  let follow = a.follow;
  if (lines === undefined) {
    const range = required(
      await d.prompter().pick(
        [
          { label: 'Follow live', description: 'last 200 lines, then new lines as they come', value: { lines: '200', since: '', follow: true } },
          { label: 'Last 1000 lines', value: { lines: '1000', since: '', follow: false } },
          { label: 'Last hour', description: 'up to 20000 lines', value: { lines: '20000', since: '1h', follow: false } },
          { label: 'Last 24 hours', description: 'up to 20000 lines', value: { lines: '20000', since: '24h', follow: false } },
        ],
        { title: `Site Logs — ${site}: range` },
      ),
    );
    ({ lines, since, follow } = range);
  }
  const doc = await d.logs.openStream(serverId, server.name, `${site} — ${service || 'all services'}`, `${site}${service ? '-' + service : ''}`, OP_H_SITE_LOGS, [
    site,
    lines,
    service,
    since ?? '',
    follow ? '1' : '0',
  ]);
  return doc.uri.toString();
}

export async function frappeLogs(d: MonitorCommandDeps, arg: unknown): Promise<string> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Framework Logs — server');
  const server = d.servers.require(serverId);
  const site = await siteOf(d, serverId, a, 'Framework Logs — site');
  let file = a.file;
  if (!file) {
    const files = await d.sites.appLogFiles(serverId, site);
    if (!files.length) {
      throw new BaronError('NotFound', `${site} has no Framework log files yet.`);
    }
    file = required(
      await d.prompter().pick(
        files.map((f) => ({ label: f.file, description: `${(f.size / 1024).toFixed(0)} KiB · ${new Date(f.modified).toLocaleString()}`, value: f.file })),
        { title: `Framework Logs — ${site}` },
      ),
    );
  }
  const doc = await d.logs.openStream(serverId, server.name, `${site} — ${file}`, `${site}-${file.replace('/', '-')}`, OP_H_SITE_APPLOG, [site, file, a.lines ?? '2000']);
  return doc.uri.toString();
}
