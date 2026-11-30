/**
 * Phase 4e: a site is one Docker Compose project ("baron-<slug>") on a server, created by baron-helper from a Baron image.
 * The site name is the final domain: it is also the Frappe site name and cannot be changed later.
 */
export const SITE_NAME_RE = /^(?=.{4,63}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** Optional e-mail for Let's Encrypt (expiry notices). Empty = none. Same rule as the helper. */
export const ACME_EMAIL_RE = /^$|^(?=.{3,254}$)[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

export type SiteMode = 'economy' | 'isolated';
export type SiteTier = 'small' | 'medium' | 'large';
export type SiteState = 'creating' | 'ready' | 'failed' | 'removed' | 'updating' | 'rolling-back' | 'update-failed' | 'restoring' | 'maintaining';

export interface SiteService {
  Service: string;
  Name: string;
  ID: string;
  State: string;
  Status: string;
  Health?: string;
  ExitCode?: number;
}

export interface SiteRecord {
  site: string;
  slug: string;
  project: string;
  image: string;
  hash12: string;
  mode: SiteMode;
  tier: SiteTier;
  apps: string[];
  subnet: string;
  port: number;
  state: SiteState;
  step?: string;
  message?: string;
  createdAt?: string;
  createdIn?: number;
  unitActive?: boolean;
  services?: SiteService[];
  /** Phase 5: public domain served by the Baron proxy (Caddy). */
  domain?: { name: string; www: boolean; tls: 'auto' | 'internal' | 'cloudflare'; since: string; via?: 'tunnel' } | null;
  /** Phase 6: image being updated to; what a rollback would return to; app versions of the last update. */
  target?: string | null;
  previous?: { hash12: string; backup: string; at: string } | null;
  fromVersions?: Record<string, string>;
  toVersions?: Record<string, string>;
  updatedIn?: number;
  /** The certificate the proxy actually serves for the domain (filled from proxy-status). */
  certificate?: { issuer: string | null; notAfter: string | null };
  /** Phase 9: set by the maintenance buttons */
  maintenanceMode?: boolean;
  schedulerPaused?: boolean;
  /** Phase 9: the running maintenance job */
  maint?: { action: string; app?: string } | null;
}

export interface ProxyStatus {
  proxy: { exists: boolean; running: boolean };
  tunnel?: { exists: boolean; running: boolean };
  portsBusy: Array<{ port: number; by: string[] }>;
  ufw: { active: boolean; allows80: boolean; allows443: boolean } | null;
  /** The server's own (global) addresses. */
  addresses: string[];
  domains: Array<{ site: string; name: string; www: boolean; tls: 'auto' | 'internal' | 'cloudflare'; via?: 'tunnel'; certificate?: { issuer: string | null; notAfter: string | null } }>;
}

/** gunicorn workers and the memory estimate per size (MiB), the same values the helper checks against. */
export const TIERS: Record<SiteTier, { workers: number; estimate: Record<SiteMode, number> }> = {
  small: { workers: 2, estimate: { economy: 1100, isolated: 1500 } },
  medium: { workers: 4, estimate: { economy: 1600, isolated: 2100 } },
  large: { workers: 8, estimate: { economy: 2800, isolated: 3300 } },
};

export function checkSiteName(v: string): string | undefined {
  if (SITE_NAME_RE.test(v)) {
    return undefined;
  }
  return 'Use the final domain in lowercase, e.g. erp.example.com (letters, digits, "-" and ".", at least one dot, 4–63 characters).';
}

/** "until 2027-02-23 · Let's Encrypt R11" / "not issued yet" — the certificate as shown in the tree. */
export function certificateLabel(c: SiteRecord['certificate']): string {
  if (!c?.notAfter) {
    return 'certificate not issued yet';
  }
  const d = new Date(c.notAfter);
  const when = Number.isNaN(d.getTime()) ? c.notAfter : d.toISOString().slice(0, 10);
  const days = Number.isNaN(d.getTime()) ? undefined : Math.floor((d.getTime() - Date.now()) / 86_400_000);
  const who = /Let's Encrypt|R1\d|E\d/.test(c.issuer ?? '') ? "Let's Encrypt" : /Caddy Local Authority/.test(c.issuer ?? '') ? 'internal CA' : (c.issuer ?? '?');
  return `certificate until ${when}${days !== undefined && days < 14 ? ` (${days < 0 ? 'EXPIRED' : `${days} days left`})` : ''} · ${who}`;
}

export interface BaronImage {
  id: string;
  tag: string;
  size: string;
  created: string;
  usedBySite: boolean;
  latestBuild: boolean;
  removable: boolean;
}

export interface BackupInfo {
  id: string;
  kind: 'manual' | 'scheduled' | 'pre-update' | 'pre-remove' | 'pre-restore' | 'uploaded';
  createdAt: string | null;
  image: string | null;
  versions: Record<string, string> | null;
  size: number;
  files: string[];
  manifest: boolean;
}

export interface BackupManifest {
  schema: 1;
  site: string;
  kind: string;
  createdAt: string;
  image: string;
  versions: Record<string, string>;
  installedApps?: string[];
  files: Array<{ name: string; size: number; sha256: string }>;
}

export interface BackupSchedule {
  hour: string;
  keepDaily: number;
  keepWeekly: number;
  timer: string;
}

export interface BackupList {
  schedule: BackupSchedule | null;
  backups: BackupInfo[];
  last?: { id: string; at: string; kind: string } | null;
  lastError?: { at: string; message: string; kind: string } | null;
}

/** A failed backup that is newer than the last successful one (shown in the tree until a backup succeeds). */
export function backupProblem(v: BackupList | undefined): string | undefined {
  if (!v?.lastError) {
    return undefined;
  }
  return !v.last || v.lastError.at > v.last.at ? `last ${v.lastError.kind} backup FAILED (${v.lastError.at.slice(0, 16).replace('T', ' ')}): ${v.lastError.message}` : undefined;
}
