/**
 * Phase 4e: a site is one Docker Compose project ("baron-<slug>") on a server, created by baron-helper from a Baron image.
 * The site name is the final domain: it is also the Frappe site name and cannot be changed later.
 */
export const SITE_NAME_RE = /^(?=.{4,63}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** Optional e-mail for Let's Encrypt (expiry notices). Empty = none. Same rule as the helper. */
export const ACME_EMAIL_RE = /^$|^(?=.{3,254}$)[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

export type SiteMode = 'economy' | 'isolated';
export type SiteTier = 'small' | 'medium' | 'large';
export type SiteState = 'creating' | 'ready' | 'failed' | 'removed';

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
  domain?: { name: string; www: boolean; tls: 'auto' | 'internal'; since: string } | null;
}

export interface ProxyStatus {
  proxy: { exists: boolean; running: boolean };
  portsBusy: Array<{ port: number; by: string[] }>;
  ufw: { active: boolean; allows80: boolean; allows443: boolean } | null;
  /** The server's own (global) addresses. */
  addresses: string[];
  domains: Array<{ site: string; name: string; www: boolean; tls: 'auto' | 'internal'; certificate?: { issuer: string | null; notAfter: string | null } }>;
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
