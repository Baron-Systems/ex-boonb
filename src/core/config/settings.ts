import * as os from 'node:os';
import * as path from 'node:path';
import { LogLevel } from '../logger';
import type { PreflightThresholds } from '../../preflight/types';
import { AlertThresholds, DEFAULT_ALERTS } from '../../monitor/model';

/** Typed view of the `baron.*` settings with validated defaults. Pure: takes a getter so it is testable. */
export interface BaronSettings {
  localBackupDir: string;
  monitorIntervalSec: number;
  subnetPool: string;
  logLevel: LogLevel;
  sshPath: string;
  connectTimeoutSec: number;
  controlPersistSec: number;
  thresholds: PreflightThresholds;
  /** Phase 8: refresh of an open monitoring panel (seconds). */
  dashboardSec: number;
  alerts: AlertThresholds;
}

export const DEFAULTS: BaronSettings = {
  localBackupDir: path.join(os.homedir(), 'BaronBackups'),
  monitorIntervalSec: 30,
  subnetPool: '10.210.0.0/16',
  logLevel: 'info',
  sshPath: 'ssh',
  connectTimeoutSec: 10,
  controlPersistSec: 600,
  thresholds: { minRamGB: 4, recommendedRamGB: 8, minDiskGB: 20, recommendedDiskGB: 40, minCpuCores: 2 },
  dashboardSec: 10,
  alerts: DEFAULT_ALERTS,
};

function numIn(v: unknown, min: number, max: number, dflt: number): number {
  return typeof v === 'number' && Number.isFinite(v) && v >= min && v <= max ? v : dflt;
}

export type SettingGetter = <T>(key: string) => T | undefined;

export function readSettings(get: SettingGetter): BaronSettings {
  const backup = get<string>('localBackupDir');
  const interval = get<number>('monitor.intervalSec');
  const pool = get<string>('network.subnetPool');
  const level = get<string>('log.level');

  return {
    localBackupDir: backup && backup.trim() ? expandHome(backup.trim()) : DEFAULTS.localBackupDir,
    monitorIntervalSec:
      typeof interval === 'number' && Number.isFinite(interval) && interval >= 5 && interval <= 3600
        ? Math.round(interval)
        : DEFAULTS.monitorIntervalSec,
    subnetPool: pool && isPrivateIPv4Cidr(pool) ? pool : DEFAULTS.subnetPool,
    logLevel: level === 'debug' || level === 'info' || level === 'warn' || level === 'error' ? level : DEFAULTS.logLevel,
    sshPath: sanitizeExecutable(get<string>('ssh.path')) ?? DEFAULTS.sshPath,
    connectTimeoutSec: Math.round(numIn(get('ssh.connectTimeoutSec'), 3, 120, DEFAULTS.connectTimeoutSec)),
    controlPersistSec: Math.round(numIn(get('ssh.controlPersistSec'), 0, 86400, DEFAULTS.controlPersistSec)),
    thresholds: {
      minRamGB: numIn(get('preflight.minRamGB'), 0.5, 1024, DEFAULTS.thresholds.minRamGB),
      recommendedRamGB: numIn(get('preflight.recommendedRamGB'), 0.5, 1024, DEFAULTS.thresholds.recommendedRamGB),
      minDiskGB: numIn(get('preflight.minDiskGB'), 1, 100000, DEFAULTS.thresholds.minDiskGB),
      recommendedDiskGB: numIn(get('preflight.recommendedDiskGB'), 1, 100000, DEFAULTS.thresholds.recommendedDiskGB),
      minCpuCores: Math.round(numIn(get('preflight.minCpuCores'), 1, 1024, DEFAULTS.thresholds.minCpuCores)),
    },
    dashboardSec: Math.round(numIn(get('monitor.dashboardSec'), 5, 3600, DEFAULTS.dashboardSec)),
    alerts: {
      enabled: get<boolean>('alerts.enabled') !== false,
      diskPercent: numIn(get('alerts.diskPercent'), 50, 99, DEFAULT_ALERTS.diskPercent),
      memPercent: numIn(get('alerts.memPercent'), 50, 99, DEFAULT_ALERTS.memPercent),
      certDays: Math.round(numIn(get('alerts.certDays'), 1, 60, DEFAULT_ALERTS.certDays)),
      backupHours: Math.round(numIn(get('alerts.backupHours'), 25, 720, DEFAULT_ALERTS.backupHours)),
    },
  };
}

export function expandHome(p: string): string {
  return p === '~' ? os.homedir() : p.startsWith('~/') ? path.join(os.homedir(), p.slice(2)) : p;
}

/** Accepts RFC1918 IPv4 CIDRs with prefix /8–/24 (big enough to carve /27 site networks from). */
export function isPrivateIPv4Cidr(cidr: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(cidr.trim());
  if (!m) {
    return false;
  }
  const o = m.slice(1, 5).map(Number);
  const prefix = Number(m[5]);
  if (o.some((x) => x > 255) || prefix < 8 || prefix > 24) {
    return false;
  }
  const isPrivate = o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168);
  if (!isPrivate) {
    return false;
  }
  // Network address must be aligned to the prefix.
  const ip = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ip & mask) >>> 0 === ip;
}

/** "ssh" or an absolute path to an executable named ssh; anything else (arguments, relative paths) is ignored. */
export function sanitizeExecutable(v: string | undefined): string | undefined {
  const t = v?.trim();
  if (!t) {
    return undefined;
  }
  if (t === 'ssh' || (path.isAbsolute(expandHome(t)) && /(^|\/)ssh(\.exe)?$/.test(t) && !/\s/.test(t))) {
    return expandHome(t);
  }
  return undefined;
}
