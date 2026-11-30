/**
 * Phase 9: offsite backups. A backup server ("vault") keeps ENCRYPTED copies of the backups of the site servers. Site
 * servers push them over SSH with their own key, which the vault accepts for one thing only: adding new backups.
 */
import { randomBytes } from 'node:crypto';
import type { ServerRecord } from '../core/model/server';

export interface VaultServerRow {
  serverId: string;
  name: string | null;
  authorized: boolean;
  authorizedAt?: string | null;
  sites: string[];
  backups: number;
  bytes: number;
  newest: string | null;
}

export interface VaultStatus {
  prepared: boolean;
  version?: string;
  free?: number;
  total?: number;
  retention?: { daily: number; monthly: number };
  servers?: VaultServerRow[];
}

export interface VaultBackup {
  site: string;
  backup: string;
  kind: string;
  createdAt: string | null;
  receivedAt: string | null;
  size: number;
  files: string[];
  versions?: Record<string, string> | null;
  installedApps?: string[] | null;
  mode?: string | null;
  image?: string | null;
  profile?: { id: string; revision: number | string; hash: string } | null;
  hasProfile: boolean;
}

export interface OffsiteSite {
  site: string;
  lastSent: { id: string; at: string } | null;
  lastError: { at: string; backup?: string; message: string } | null;
  pending: string[];
  sent: string[];
}

export interface OffsiteStatus {
  serverId: string;
  configured: boolean;
  host?: string | null;
  port?: number | null;
  vault?: string | null;
  configuredAt?: string | null;
  pub?: string | null;
  running?: boolean;
  lastRun?: { at: string; scope: string; sent: string[]; errors: Array<{ site: string; message: string }> } | null;
  sites: OffsiteSite[];
}

/** 32 random bytes, base64url (43 characters): the passphrase gpg derives the AES-256 key from. */
export function newVaultKey(): string {
  return randomBytes(32).toString('base64url');
}

export const VAULT_KEY_RE = /^[A-Za-z0-9_-]{43}$/;

/** What the user saves (and pastes back to restore on another computer). */
export function vaultKeyText(vault: ServerRecord, key: string): string {
  return `BARON-BACKUP-KEY-1:${vault.name.replace(/[^A-Za-z0-9._-]/g, '_')}:${key}`;
}

/** Accepts the saved form or the bare key. */
export function parseVaultKey(text: string): string | undefined {
  const t = text.trim();
  const k = t.startsWith('BARON-BACKUP-KEY-1:') ? t.split(':').pop() ?? '' : t;
  return VAULT_KEY_RE.test(k) ? k : undefined;
}

/** Name of a server for the vault's records (helper grammar: [A-Za-z0-9][A-Za-z0-9._-]{0,63}). */
export function vaultLabel(name: string): string {
  const s = name.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[^A-Za-z0-9]+/, '').slice(0, 64);
  return s || 'server';
}

/**
 * known_hosts line of the backup server for a site server, built from the host key the user verified in this
 * extension (the fingerprint check of Phase 2) — the site server never trusts a key on first use.
 */
export function knownHostsLine(vault: ServerRecord, host: string, port: number): string | undefined {
  if (!vault.hostKey) {
    return undefined;
  }
  return `${port === 22 ? host : `[${host}]:${port}`} ${vault.hostKey.algorithm} ${vault.hostKey.publicKey}`;
}

/** Offsite state of one site, for the tree, the Backup Center and alerts. */
export function offsiteProblem(s: OffsiteSite | undefined, now = Date.now(), maxHours = 48): string | undefined {
  if (!s) {
    return undefined;
  }
  if (s.lastError && (!s.lastSent || Date.parse(s.lastError.at) > Date.parse(s.lastSent.at))) {
    return `offsite upload FAILED: ${s.lastError.message}`;
  }
  if (s.pending.length && !s.lastSent) {
    return `no offsite copy yet (${s.pending.length} waiting: Send Offsite, or it goes with the next backup)`; // 1.1.3: was shown as protected
  }
  if (s.pending.length && s.lastSent && (now - Date.parse(s.lastSent.at)) / 3_600_000 > maxHours) {
    return `newest offsite copy is ${Math.floor((now - Date.parse(s.lastSent.at)) / 3_600_000)} h old (${s.pending.length} not sent)`;
  }
  return undefined;
}

export function bytes(n: number): string {
  return n >= 1024 ** 3 ? `${(n / 1024 ** 3).toFixed(1)} GiB` : `${Math.max(1, Math.round(n / 1024 ** 2))} MiB`;
}
