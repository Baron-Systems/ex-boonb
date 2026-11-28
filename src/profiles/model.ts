import { createHash } from 'node:crypto';
import { parseGitUrl } from '../apps/model';

/**
 * Framework Profile revision: an IMMUTABLE snapshot stored on the server as
 * /opt/baron/profiles/<profileId>/rev-<n>.json (0440, created once, never rewritten).
 * Contains no credentials: private apps are only marked `auth: "deployKey"` (the key lives in /opt/baron/secrets).
 */
export const PROFILE_SCHEMA = 1;
/** Bump whenever the Dockerfile / build procedure of 4d changes: it is part of the hash. */
export const BUILDER_VERSION = 'baron-builder/3';
export const DEFAULT_FRAMEWORK = { repoUrl: 'https://github.com/Baron-Systems/frappe', branch: 'version-16+' } as const;
export const DEFAULT_PYTHON = '3.14';
export const DEFAULT_NODE_MAJOR = '24';

export interface ProfileApp {
  /** Registry id of the exact VARIANT that was selected (stable; also the deploy-key id on servers). */
  appId: string;
  name: string;
  /** Variant label at selection time (display only; identity is appId + repoUrl + commit). Absent in older revisions. */
  variant?: string;
  repoUrl: string;
  branch: string;
  commit: string;
  auth: 'none' | 'deployKey';
  version?: string;
  requiresPython?: string;
  frappeDependencies: Record<string, string>;
  requiredApps: string[];
}

export interface ProfileFramework {
  repoUrl: string;
  branch: string;
  commit: string;
  version?: string;
  requiresPython?: string;
  nodeEngine?: string;
}

export interface ProfileBuilder {
  version: string;
  arch: string;
  baseImage: string;
  baseImageDigest: string;
  nodeTarball: { file: string; sha256: string };
  /**
   * Where the pins were resolved from (provenance only). NOT hashed: identity is content-addressed (digest, sha256), so
   * switching to a faithful mirror or private registry keeps the same hash. Absent in revisions created before 0.4.1.
   */
  resolvedFrom?: { imageRegistry: string; nodeDistUrl: string };
}

export interface ProfileRevision {
  schema: 1;
  profileId: string;
  name: string;
  revision: number;
  createdAt: string;
  createdBy: string;
  framework: ProfileFramework;
  apps: ProfileApp[];
  runtime: { python: string; node: string };
  builder: ProfileBuilder;
  validation: { checkedAt: string; warnings: string[] };
  /** Exactly what is hashed (stored so the server can verify without re-deriving URL canonical forms). */
  hashInput: unknown;
  hash: string;
}

export const PROFILE_ID_RE = /^p-[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$/;
export const PROFILE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{2,59}$/;
const SHA_RE = /^[0-9a-f]{40}$/;
const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

export function profileIdFor(name: string): string {
  const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 38);
  return `p-${slug.length >= 2 ? slug : `${slug}xx`.slice(0, 3)}`;
}

/** Deterministic JSON: object keys sorted, no whitespace. Matches Python json.dumps(sort_keys=True, separators=(',',':'), ensure_ascii=False). */
export function canonicalJson(v: unknown): string {
  if (v === null || typeof v !== 'object') {
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) {
    return `[${v.map(canonicalJson).join(',')}]`;
  }
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`).join(',')}}`;
}

const canonUrl = (u: string) => {
  const p = parseGitUrl(u);
  return 'error' in p ? u : p.canonical;
};

/**
 * Everything that changes the resulting image — and nothing else (no names, timestamps or revision numbers), so two
 * profiles with identical content share one image. Mirrored exactly by the server-side verifier (profileScripts.ts).
 */
export function hashInput(r: Pick<ProfileRevision, 'framework' | 'apps' | 'runtime' | 'builder'>): unknown {
  return {
    builder: {
      arch: r.builder.arch,
      baseImage: r.builder.baseImage,
      baseImageDigest: r.builder.baseImageDigest,
      nodeTarballSha256: r.builder.nodeTarball.sha256,
      version: r.builder.version,
    },
    framework: { commit: r.framework.commit, repo: canonUrl(r.framework.repoUrl) },
    apps: r.apps.map((a) => ({ commit: a.commit, name: a.name, repo: canonUrl(a.repoUrl) })),
    runtime: { node: r.runtime.node, python: r.runtime.python },
  };
}

export function profileHash(r: Pick<ProfileRevision, 'framework' | 'apps' | 'runtime' | 'builder'>): string {
  return createHash('sha256').update(canonicalJson(hashInput(r)), 'utf8').digest('hex');
}

const SECRETISH = /-----BEGIN|PRIVATE KEY|\bpassword\b|\btoken\b|\bsecret\b|ghp_[A-Za-z0-9]{10,}|:\/\/[^/\s:@]+:[^/\s@]+@/i;

/** Structural validation + hash verification + secret scan. Returns problems (empty = valid). */
export function validateRevision(v: unknown): string[] {
  const e: string[] = [];
  if (!v || typeof v !== 'object') {
    return ['not an object'];
  }
  const r = v as ProfileRevision;
  if (r.schema !== PROFILE_SCHEMA) {
    e.push('unsupported schema');
  }
  if (!PROFILE_ID_RE.test(r.profileId ?? '')) {
    e.push('invalid profileId');
  }
  if (!PROFILE_NAME_RE.test(r.name ?? '')) {
    e.push('invalid name');
  }
  if (!Number.isInteger(r.revision) || r.revision < 1) {
    e.push('invalid revision');
  }
  if (!r.framework || !SHA_RE.test(r.framework.commit ?? '') || 'error' in parseGitUrl(r.framework.repoUrl ?? '')) {
    e.push('framework must have a valid repository and a full commit');
  }
  if (!Array.isArray(r.apps) || r.apps.some((a) => !SHA_RE.test(a?.commit ?? '') || 'error' in parseGitUrl(a?.repoUrl ?? '') || (a.auth !== 'none' && a.auth !== 'deployKey'))) {
    e.push('every app must have a valid repository, a full commit and an auth mode');
  }
  if (!r.builder || !DIGEST_RE.test(r.builder.baseImageDigest ?? '') || !/^[0-9a-f]{64}$/.test(r.builder.nodeTarball?.sha256 ?? '') || !r.builder.version) {
    e.push('builder must pin the base image digest, node tarball sha256 and builder version');
  }
  if (!r.runtime || !/^\d+\.\d+$/.test(r.runtime.python ?? '') || !/^\d+\.\d+\.\d+$/.test(r.runtime.node ?? '')) {
    e.push('runtime must pin python major.minor and an exact node version');
  }
  if (!e.length) {
    const expected = canonicalJson(hashInput(r));
    if (canonicalJson(r.hashInput) !== expected || profileHash(r) !== r.hash) {
      e.push('hash does not match the content (modified or corrupted)');
    }
  }
  if (SECRETISH.test(JSON.stringify(v))) {
    e.push('profile contains something that looks like a credential');
  }
  return e;
}
