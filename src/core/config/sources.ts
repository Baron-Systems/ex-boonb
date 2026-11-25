/**
 * Build / runtime sources (decision "C"): every external source the builder uses is a setting, so public defaults
 * (Docker Hub official images, nodejs.org, PyPI, npm) can later be replaced by mirrors or a private registry that
 * Baron Systems controls — without code changes and without making the architecture depend on one provider.
 *
 * Security:
 *  - The settings are APPLICATION-scoped (package.json): a workspace/repository cannot redirect build sources.
 *  - Only https URLs, no credentials, no query strings. Registry credentials are never stored by Baron.
 *  - An invalid value is an ERROR at use time — never a silent fallback to a public default (that would quietly
 *    bypass a private registry the user configured).
 *  - Sources say WHERE content is fetched from, not WHAT it is: profile identity stays content-addressed
 *    (image index digest, Node tarball sha256), so a faithful mirror yields the same profile hash.
 */
export interface BuildSources {
  /** Repository prefix for base images: `<prefix>/python:3.14-slim-trixie`. Docker Hub official images: docker.io/library */
  imageRegistry: string;
  /** Node.js distribution base (same layout as nodejs.org/dist: latest-vNN.x/SHASUMS256.txt). */
  nodeDistUrl: string;
  /** Python package index (PEP 503 simple API) used when building images. */
  pypiIndexUrl: string;
  /** npm-compatible registry used for JavaScript dependencies when building images. */
  npmRegistry: string;
  /** Debian archive mirror (same layout as deb.debian.org/debian; security updates from `<mirror>-security`). */
  debianMirror: string;
  /** BuildKit image for Baron's dedicated builder (`<registry>/<name>:<tag>`; Baron pins its digest when creating the builder). */
  buildkitImage: string;
}

export const DEFAULT_SOURCES: Readonly<BuildSources> = {
  imageRegistry: 'docker.io/library',
  nodeDistUrl: 'https://nodejs.org/dist',
  pypiIndexUrl: 'https://pypi.org/simple',
  npmRegistry: 'https://registry.npmjs.org',
  debianMirror: 'https://deb.debian.org/debian',
  buildkitImage: 'docker.io/moby/buildkit:buildx-stable-1',
};

export const SOURCE_KEYS = ['imageRegistry', 'nodeDistUrl', 'pypiIndexUrl', 'npmRegistry', 'debianMirror', 'buildkitImage'] as const;

/** `<registry>/<path>:<tag>` (Docker reference subset; no digest, no credentials). */
export const IMAGE_REF_RE = /^(?=.{1,250}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;

/** host[:port][/path...] — lowercase, Docker reference grammar subset. No scheme, no tag, no credentials. */
export const IMAGE_REGISTRY_RE = /^(?=.{1,200}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$/;
/** https://host[:port][/path] — no userinfo, query or fragment. */
export const HTTPS_SOURCE_RE = /^(?=.{1,300}$)https:\/\/[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d{1,5})?(?:\/[A-Za-z0-9._~%+-]+)*$/;

export function checkImageRegistry(v: string): string | undefined {
  return IMAGE_REGISTRY_RE.test(v)
    ? undefined
    : 'Image registry: host[:port][/path] in lowercase, without scheme, tag or credentials (e.g. docker.io/library or registry.example.com:5000/mirror).';
}

export function checkHttpsSource(label: string, v: string): string | undefined {
  if (/@/.test(v)) {
    return `${label}: credentials in URLs are not allowed.`;
  }
  return HTTPS_SOURCE_RE.test(v) ? undefined : `${label}: must be an https:// URL without credentials, query or fragment.`;
}

const LABELS: Record<keyof BuildSources, string> = {
  imageRegistry: 'baron.sources.imageRegistry',
  nodeDistUrl: 'baron.sources.nodeDistUrl',
  pypiIndexUrl: 'baron.sources.pypiIndexUrl',
  npmRegistry: 'baron.sources.npmRegistry',
  debianMirror: 'baron.sources.debianMirror',
  buildkitImage: 'baron.sources.buildkitImage',
};

/** Reads `baron.sources.*`. Unset/empty → default. Set but invalid → reported in `errors` (and the default is NOT used). */
export function readSources(get: <T>(key: string) => T | undefined): { sources: BuildSources; errors: string[] } {
  const sources = { ...DEFAULT_SOURCES };
  const errors: string[] = [];
  for (const k of SOURCE_KEYS) {
    const raw = get<string>(`sources.${k}`);
    if (typeof raw !== 'string' || !raw.trim()) {
      continue;
    }
    const v = raw.trim().replace(/\/+$/, '');
    const err =
      k === 'imageRegistry'
        ? checkImageRegistry(v)
        : k === 'buildkitImage'
          ? IMAGE_REF_RE.test(v) ? undefined : 'BuildKit image: <registry>/<name>:<tag>, lowercase, without digest or credentials.'
          : checkHttpsSource(LABELS[k], v);
    if (err) {
      errors.push(k === 'imageRegistry' || k === 'buildkitImage' ? `${LABELS[k]}: ${err}` : err);
    } else {
      sources[k] = v;
    }
  }
  return { sources, errors };
}

export function isDockerHub(registry: string): boolean {
  return /^(docker\.io|index\.docker\.io|registry-1\.docker\.io)(\/|$)/.test(registry);
}

/** Full reference used to resolve/pull a logical base image (e.g. python:3.14-slim-trixie) from the configured registry. */
export function imageRef(registry: string, image: string): string {
  return `${registry}/${image}`;
}
