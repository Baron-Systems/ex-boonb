/**
 * Phase 8: monitoring. One snapshot per call of `baron-helper monitor` (read-only). Alerts are evaluated here, in the
 * extension, while it is connected — nothing runs permanently on the server for monitoring.
 */
import type { BackupSchedule, SiteMode, SiteState, SiteTier } from '../sites/model';

export interface DiskUsage {
  path: string;
  total: number;
  used: number;
  avail: number;
  percent: number;
}

export interface HostStats {
  cpuPercent: number;
  cpus: number;
  load: [number, number, number] | number[];
  uptime: number;
  memTotal: number;
  memAvailable: number;
  swapTotal: number;
  swapFree: number;
  disks: DiskUsage[];
}

export interface ContainerStats {
  id: string;
  name: string;
  site: string | null;
  service: string | null;
  role: string | null;
  state: string;
  running: boolean;
  restarting: boolean;
  oomKilled: boolean;
  exitCode: number | null;
  health: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  restartCount: number;
  memLimit: number;
  cpuPercent: number | null;
  mem: number | null;
}

export interface SiteMonitor {
  site: string;
  state: SiteState | string;
  mode: SiteMode;
  tier: SiteTier;
  message?: string | null;
  domain: string | null;
  /** 'proxy' (Caddy) or 'tunnel' (Cloudflare Tunnel) */
  domainVia?: 'proxy' | 'tunnel' | null;
  certificate?: { issuer: string | null; notAfter: string | null };
  lastBackup: { id: string; at: string; kind: string } | null;
  lastBackupError: { at: string; message: string; kind: string } | null;
  backupSchedule: BackupSchedule | null;
  newestBackup: { id: string; at: string } | null;
  createdAt?: string | null;
  estimate?: number;
  /** Phase 9: present when the server sends offsite backups */
  offsite?: { lastSent: { id: string; at: string } | null; lastError: { at: string; message: string; backup?: string } | null; pending: number };
}

export interface MonitorSnapshot {
  at: string;
  host: HostStats;
  containers: ContainerStats[];
  sites: SiteMonitor[];
}

export interface SiteUsage {
  site: string;
  cpuPercent: number;
  mem: number;
  memLimit: number;
  running: number;
  total: number;
  restarts: number;
  oomKilled: string[];
  down: string[];
}

/** Containers of each site summed (CPU, memory, limits); `down` lists services that are not running. */
export function siteUsage(s: MonitorSnapshot): Map<string, SiteUsage> {
  const m = new Map<string, SiteUsage>();
  for (const c of s.containers) {
    if (!c.site) {
      continue;
    }
    const u = m.get(c.site) ?? { site: c.site, cpuPercent: 0, mem: 0, memLimit: 0, running: 0, total: 0, restarts: 0, oomKilled: [], down: [] };
    u.total++;
    u.running += c.running && !c.restarting ? 1 : 0;
    u.cpuPercent += c.cpuPercent ?? 0;
    u.mem += c.mem ?? 0;
    u.memLimit += c.memLimit;
    u.restarts += c.restartCount;
    if (c.oomKilled) {
      u.oomKilled.push(c.service ?? c.name);
    }
    if (!c.running || c.restarting) {
      u.down.push(c.service ?? c.name);
    }
    m.set(c.site, u);
  }
  return m;
}

export function memUsedPercent(h: HostStats): number {
  return h.memTotal ? Math.round((1000 * (h.memTotal - h.memAvailable)) / h.memTotal) / 10 : 0;
}

export interface AlertThresholds {
  enabled: boolean;
  diskPercent: number;
  memPercent: number;
  certDays: number;
  backupHours: number;
}

export const DEFAULT_ALERTS: AlertThresholds = { enabled: true, diskPercent: 85, memPercent: 90, certDays: 14, backupHours: 48 };

export type AlertLevel = 'error' | 'warning';

export interface Alert {
  /** Stable identity: a notification is shown once when a key appears, not on every check. */
  key: string;
  level: AlertLevel;
  site?: string;
  message: string;
}

const HOUR = 3_600_000;

function ageHours(iso: string | null | undefined, now: number): number | undefined {
  const t = iso ? Date.parse(iso) : NaN;
  return Number.isNaN(t) ? undefined : (now - t) / HOUR;
}

/**
 * The alerts of one snapshot. `previous` (the last snapshot of the same server) turns restart counters into
 * "restarted since the last check".
 */
export function evaluateAlerts(s: MonitorSnapshot, t: AlertThresholds, now = Date.now(), previous?: MonitorSnapshot): Alert[] {
  if (!t.enabled) {
    return [];
  }
  const out: Alert[] = [];
  for (const d of s.host.disks) {
    if (d.percent > t.diskPercent) {
      out.push({ key: `disk:${d.path}`, level: d.percent >= 95 ? 'error' : 'warning', message: `Disk ${d.path} is ${d.percent}% full (${gib(d.avail)} free)` });
    }
  }
  const mem = memUsedPercent(s.host);
  if (mem > t.memPercent) {
    out.push({ key: 'memory', level: mem >= 97 ? 'error' : 'warning', message: `Memory ${mem}% used (${gib(s.host.memAvailable)} available)` });
  }
  const usage = siteUsage(s);
  const prevRestarts = new Map((previous?.containers ?? []).map((c) => [c.name, c.restartCount]));
  for (const site of s.sites) {
    const u = usage.get(site.site);
    if (site.state === 'update-failed' || site.state === 'failed') {
      out.push({ key: `state:${site.site}`, level: 'error', site: site.site, message: `${site.site}: ${site.state}${site.message ? ` — ${site.message}` : ''}` });
    }
    if (site.state === 'ready' && u && u.running > 0 && u.down.length) {
      // some services run, others do not: a crash, not a deliberate stop (a stopped site has every service down)
      out.push({ key: `down:${site.site}:${[...u.down].sort().join(',')}`, level: 'error', site: site.site, message: `${site.site}: ${u.down.join(', ')} not running` });
    }
    if (u?.oomKilled.length) {
      out.push({ key: `oom:${site.site}:${[...u.oomKilled].sort().join(',')}`, level: 'error', site: site.site, message: `${site.site}: ${u.oomKilled.join(', ')} killed for lack of memory (tier ${site.tier})` });
    }
    for (const c of s.containers) {
      const before = prevRestarts.get(c.name);
      if (c.site === site.site && before !== undefined && c.restartCount > before) {
        out.push({ key: `restart:${c.name}:${c.restartCount}`, level: 'warning', site: site.site, message: `${site.site}: ${c.service ?? c.name} restarted ${c.restartCount - before}× since the last check` });
      }
    }
    if (site.domain && site.certificate?.notAfter) {
      const left = -(ageHours(site.certificate.notAfter, now) ?? -Infinity) / 24;
      if (left < t.certDays) {
        out.push({
          key: `cert:${site.site}`,
          level: left < 0 ? 'error' : left < 3 ? 'error' : 'warning',
          site: site.site,
          message: left < 0 ? `${site.domain}: HTTPS certificate EXPIRED` : `${site.domain}: HTTPS certificate expires in ${Math.floor(left)} days`,
        });
      }
    }
    const err = site.lastBackupError;
    if (err && (!site.lastBackup || Date.parse(err.at) > Date.parse(site.lastBackup.at))) {
      out.push({ key: `backup-failed:${site.site}:${err.at}`, level: 'warning', site: site.site, message: `${site.site}: last ${err.kind} backup FAILED — ${err.message}` });
    }
    const off = site.offsite;
    if (off?.lastError && (!off.lastSent || Date.parse(off.lastError.at) > Date.parse(off.lastSent.at))) {
      out.push({ key: `offsite-failed:${site.site}:${off.lastError.at}`, level: 'warning', site: site.site, message: `${site.site}: offsite upload FAILED — ${off.lastError.message}` });
    } else if (off && off.pending > 0 && site.state === 'ready') {
      const age = ageHours(off.lastSent?.at ?? site.createdAt, now);
      if (age !== undefined && age > t.backupHours) {
        out.push({ key: `offsite-old:${site.site}`, level: 'warning', site: site.site, message: off.lastSent ? `${site.site}: newest offsite copy is ${Math.floor(age)} h old (${off.pending} not sent)` : `${site.site}: no offsite copy yet (${off.pending} not sent)` });
      }
    }
    if (site.backupSchedule && site.state === 'ready') {
      const age = ageHours(site.newestBackup?.at ?? site.createdAt, now);
      if (age !== undefined && age > t.backupHours) {
        out.push({
          key: `backup-old:${site.site}`,
          level: 'warning',
          site: site.site,
          message: site.newestBackup ? `${site.site}: newest backup is ${Math.floor(age)} h old (scheduled daily)` : `${site.site}: no backup yet (scheduled daily)`,
        });
      }
    }
  }
  const hasEconomy = s.sites.some((x) => x.mode === 'economy' && x.state === 'ready');
  const sharedDb = s.containers.find((c) => c.role === 'shared-mariadb' || c.name === 'baron-mariadb');
  if (hasEconomy && sharedDb && !sharedDb.running) {
    out.push({ key: 'shared-db', level: 'error', message: 'Shared MariaDB (baron-mariadb) is not running — every Economy site is affected' });
  }
  const tunnel = s.containers.find((c) => c.name === 'baron-tunnel');
  if (s.sites.some((x) => x.domainVia === 'tunnel') && (!tunnel || !tunnel.running || tunnel.restarting)) {
    out.push({ key: 'tunnel', level: 'error', message: 'Cloudflare Tunnel connector (baron-tunnel) is not running — sites published through it are unreachable' });
  }
  const proxy = s.containers.find((c) => c.name === 'baron-proxy');
  if (s.sites.some((x) => x.domain && x.domainVia !== 'tunnel') && proxy && !proxy.running) {
    out.push({ key: 'proxy', level: 'error', message: 'Reverse proxy (baron-proxy) is not running — no domain is reachable' });
  }
  return out;
}

/** Alerts that are new compared with the previous set (notify once per transition). */
export function newAlerts(current: Alert[], before: Alert[]): Alert[] {
  const known = new Set(before.map((a) => a.key));
  return current.filter((a) => !known.has(a.key));
}

export function gib(bytes: number): string {
  return bytes >= 1024 ** 3 ? `${(bytes / 1024 ** 3).toFixed(1)} GiB` : `${Math.round(bytes / 1024 ** 2)} MiB`;
}

export function duration(sec: number): string {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}

/** Ring of recent points per series (memory only, never stored). */
export class History {
  private readonly points: Array<{ t: number; cpu: number; mem: number; sites: Record<string, { cpu: number; mem: number }> }> = [];
  constructor(private readonly windowMs = 30 * 60_000) {}

  add(s: MonitorSnapshot, t = Date.parse(s.at) || Date.now()): void {
    const sites: Record<string, { cpu: number; mem: number }> = {};
    for (const [k, u] of siteUsage(s)) {
      sites[k] = { cpu: u.cpuPercent, mem: u.mem };
    }
    this.points.push({ t, cpu: s.host.cpuPercent, mem: memUsedPercent(s.host), sites });
    while (this.points.length && this.points[0].t < t - this.windowMs) {
      this.points.shift();
    }
  }

  host(kind: 'cpu' | 'mem'): number[] {
    return this.points.map((p) => p[kind]);
  }

  site(site: string, kind: 'cpu' | 'mem'): number[] {
    return this.points.map((p) => p.sites[site]?.[kind] ?? 0);
  }

  get size(): number {
    return this.points.length;
  }
}

/** Phase 9: alerts of a backup server (no Docker there: from vault-status). */
export function vaultAlerts(v: { free?: number; total?: number } | undefined, t: AlertThresholds): Alert[] {
  if (!t.enabled || !v?.total) {
    return [];
  }
  const pct = Math.round((1000 * (v.total - (v.free ?? 0))) / v.total) / 10;
  return pct > t.diskPercent
    ? [{ key: 'vault-disk', level: pct >= 95 ? 'error' : 'warning', message: `Backup server disk ${pct}% full (${gib(v.free ?? 0)} free) — new offsite copies will be refused when it is full` }]
    : [];
}
