/**
 * Applications registry model (local, `apps.json`). Contains NO secrets: private repositories are accessed with
 * deploy keys that live only on each server (/opt/baron/secrets/deploy/<appId>).
 *
 * The Frappe framework is deliberately NOT an application: it is chosen per Framework Profile (4c).
 */
export type AppVisibility = 'public' | 'private';
export type AppAuth = 'none' | 'deployKey';

export interface AppDefinition {
  /** Stable id; also the deploy-key file name on servers. */
  id: string;
  /** Python package / Frappe app name (verified against the repository structure by git.check). */
  name: string;
  title: string;
  repoUrl: string;
  defaultBranch: string;
  /** Optional full 40-hex commit pinned in the registry (profiles still resolve and store their own commit). */
  pinnedCommit?: string;
  visibility: AppVisibility;
  auth: AppAuth;
  notes?: string;
  createdAt: string;
  updatedAt: string;
}

export type AppInput = Omit<AppDefinition, 'id' | 'createdAt' | 'updatedAt'>;

export const APP_KEYS: readonly (keyof AppDefinition)[] = [
  'id', 'name', 'title', 'repoUrl', 'defaultBranch', 'pinnedCommit', 'visibility', 'auth', 'notes', 'createdAt', 'updatedAt',
];

export const APP_ID_RE = /^[a-z0-9][a-z0-9-]{7,63}$/;
const APP_NAME_RE = /^[a-z][a-z0-9_]{1,62}$/;
const COMMIT_RE = /^[0-9a-f]{40}$/;
/** Names reserved for the framework or Baron itself. */
export const RESERVED_APP_NAMES = new Set(['frappe', 'bench', 'baron']);

// ---------- Git URLs ----------

export interface ParsedGitUrl {
  transport: 'https' | 'ssh';
  host: string;
  port: number;
  user?: string;
  path: string;
  /** Canonical form used for comparisons. */
  canonical: string;
}

const HOST_RE = /^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const PATH_RE = /^[A-Za-z0-9._~/-]{1,300}$/;

/**
 * Accepts https://host[:port]/path, ssh://[user@]host[:port]/path, and scp-like user@host:path.
 * Rejects credentials in URLs, plain http, git://, file://, local paths, and option-injection tricks (leading '-').
 */
export function parseGitUrl(raw: string): ParsedGitUrl | { error: string } {
  const s = raw.trim();
  if (!s) {
    return { error: 'Repository URL is required.' };
  }
  if (/\s/.test(s) || s.startsWith('-')) {
    return { error: 'Repository URL must not contain spaces or start with "-".' };
  }
  if (/^(http|git|file|ftp|rsync):\/\//i.test(s) || s.startsWith('/') || s.startsWith('.') || /^[A-Za-z]:[\\/]/.test(s)) {
    return { error: 'Use an https:// or SSH (git@host:org/repo.git / ssh://…) URL. http, git://, file:// and local paths are not allowed.' };
  }
  const hostOk = (h: string) => (IPV4_RE.test(h) ? h.split('.').every((o) => Number(o) <= 255) : HOST_RE.test(h));

  let m = /^https:\/\/([^/@]+@)?([^/:]+)(?::(\d{1,5}))?\/(.+)$/i.exec(s);
  if (m) {
    if (m[1]) {
      return { error: 'Do not put usernames, passwords or tokens in the URL. Private repositories use SSH deploy keys.' };
    }
    const [, , host, port, p] = m;
    if (!hostOk(host) || !PATH_RE.test(p) || p.includes('..')) {
      return { error: 'Invalid host or path in https URL.' };
    }
    const path = p.replace(/\/+$/, '');
    const prt = port ? Number(port) : 443;
    return { transport: 'https', host: host.toLowerCase(), port: prt, path, canonical: `https://${host.toLowerCase()}${prt === 443 ? '' : `:${prt}`}/${path.replace(/\.git$/, '')}` };
  }

  m = /^ssh:\/\/(?:([A-Za-z0-9._-]{1,32})@)?([^/:]+)(?::(\d{1,5}))?\/(.+)$/i.exec(s);
  if (m) {
    const [, user, host, port, p] = m;
    if (!hostOk(host) || !PATH_RE.test(p) || p.includes('..')) {
      return { error: 'Invalid host or path in ssh URL.' };
    }
    const prt = port ? Number(port) : 22;
    if (prt < 1 || prt > 65535) {
      return { error: 'Invalid port.' };
    }
    return { transport: 'ssh', host: host.toLowerCase(), port: prt, user, path: p, canonical: `ssh://${user ? `${user}@` : ''}${host.toLowerCase()}:${prt}/${p.replace(/^\//, '').replace(/\.git$/, '')}` };
  }

  m = /^([A-Za-z0-9._-]{1,32})@([^:/]+):(.+)$/.exec(s);
  if (m) {
    const [, user, host, p] = m;
    if (!hostOk(host) || !PATH_RE.test(p) || p.includes('..') || p.startsWith('-')) {
      return { error: 'Invalid host or path in SSH URL.' };
    }
    return { transport: 'ssh', host: host.toLowerCase(), port: 22, user, path: p, canonical: `ssh://${user}@${host.toLowerCase()}:22/${p.replace(/^\//, '').replace(/\.git$/, '')}` };
  }
  return { error: 'Unrecognised repository URL. Examples: https://github.com/org/app or git@github.com:org/app.git' };
}

/** Branch names per git-check-ref-format, conservative subset. */
export function checkBranch(b: string): string | undefined {
  const v = b.trim();
  if (!v) {
    return 'Branch is required.';
  }
  if (!/^[A-Za-z0-9._/+-]{1,200}$/.test(v) || v.startsWith('-') || v.startsWith('/') || v.endsWith('/') || v.endsWith('.') || v.includes('..') || v.includes('//') || v.endsWith('.lock')) {
    return 'Invalid branch name.';
  }
  return undefined;
}

export function checkCommit(c: string): string | undefined {
  const v = c.trim();
  return !v || COMMIT_RE.test(v) ? undefined : 'Pinned commit must be the full 40-character hexadecimal SHA (or empty).';
}

export function checkAppName(n: string, existing: readonly string[] = []): string | undefined {
  const v = n.trim();
  if (!APP_NAME_RE.test(v)) {
    return 'App name must be the Python package name: lowercase letters, digits and "_" (e.g. baron_hr).';
  }
  if (RESERVED_APP_NAMES.has(v)) {
    return v === 'frappe' ? 'The Frappe framework is chosen in a Framework Profile, not in Applications.' : `"${v}" is reserved.`;
  }
  if (existing.includes(v)) {
    return `An application named "${v}" is already registered.`;
  }
  return undefined;
}

export class AppValidationError extends Error {}

/** Full validation + normalisation. Throws AppValidationError listing all problems. */
export function validateAppInput(input: AppInput, existingNames: readonly string[] = []): AppInput {
  const problems: string[] = [];
  const push = (m: string | undefined) => m && problems.push(m);
  push(checkAppName(input.name ?? '', existingNames));
  const url = parseGitUrl(input.repoUrl ?? '');
  if ('error' in url) {
    problems.push(url.error);
  }
  push(checkBranch(input.defaultBranch ?? ''));
  push(checkCommit(input.pinnedCommit ?? ''));
  if (input.visibility !== 'public' && input.visibility !== 'private') {
    problems.push('Visibility must be public or private.');
  }
  if (input.auth !== 'none' && input.auth !== 'deployKey') {
    problems.push('Access must be none or deployKey.');
  }
  if (!('error' in url)) {
    if (input.visibility === 'private' && input.auth !== 'deployKey') {
      problems.push('Private repositories require a deploy key.');
    }
    if (input.visibility === 'private' && url.transport === 'https') {
      problems.push('Private repositories must use an SSH URL (git@host:org/repo.git) so a deploy key can be used. Tokens are not stored by Baron.');
    }
    if (url.transport === 'ssh' && input.auth !== 'deployKey') {
      problems.push('SSH URLs need a deploy key (Git hosts require authentication over SSH). Use the https URL for public repositories.');
    }
  }
  const title = (input.title ?? '').trim() || input.name;
  if (title.length > 80 || [...title].some((ch) => ch.charCodeAt(0) < 0x20)) {
    problems.push('Title must be at most 80 printable characters.');
  }
  if ((input.notes ?? '').length > 2000) {
    problems.push('Notes are limited to 2000 characters.');
  }
  if (problems.length) {
    throw new AppValidationError(problems.join(' '));
  }
  const pinned = input.pinnedCommit?.trim();
  const notes = input.notes?.trim();
  return {
    name: input.name.trim(),
    title,
    repoUrl: input.repoUrl.trim(),
    defaultBranch: input.defaultBranch.trim(),
    ...(pinned ? { pinnedCommit: pinned } : {}),
    visibility: input.visibility,
    auth: input.auth,
    ...(notes ? { notes } : {}),
  };
}

/** Optional templates offered in "Add Application". Only well-known public apps — never invented Baron repositories. */
export const APP_TEMPLATES: readonly (AppInput & { label: string })[] = [
  {
    label: 'ERPNext (official, version-16)',
    name: 'erpnext',
    title: 'ERPNext',
    repoUrl: 'https://github.com/frappe/erpnext',
    defaultBranch: 'version-16',
    visibility: 'public',
    auth: 'none',
  },
];
