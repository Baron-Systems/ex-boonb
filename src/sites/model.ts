/**
 * Phase 4e: a site is one Docker Compose project ("baron-<slug>") on a server, created by baron-helper from a Baron image.
 * The site name is the final domain: it is also the Frappe site name and cannot be changed later.
 */
export const SITE_NAME_RE = /^(?=.{4,63}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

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
