import { BuildSources, DEFAULT_SOURCES, imageRef, isDockerHub } from '../core/config/sources';
import { DEFAULT_NODE_MAJOR, DEFAULT_PYTHON } from './model';

/**
 * LOGICAL base image used by the 4d builder for a Python series (the official python image, pinned by index digest).
 * Where it is fetched from is a separate, configurable source (baron.sources.imageRegistry).
 */
export function baseImageFor(python: string = DEFAULT_PYTHON): string {
  return `python:${python}-slim-trixie`;
}

export interface BuilderResolution {
  arch?: string;
  baseImage: string;
  baseImageDigest?: string;
  nodeVersion?: string;
  nodeFile?: string;
  nodeSha256?: string;
  /** Where the pins were resolved from (provenance; not part of the profile hash). */
  resolvedFrom: { imageRegistry: string; nodeDistUrl: string };
  errors: string[];
}

/** Parse BUILDER_RESOLVE_SCRIPT output. */
export function parseBuilderResolve(
  out: string,
  baseImage: string,
  nodeMajor: string = DEFAULT_NODE_MAJOR,
  sources: Pick<BuildSources, 'imageRegistry' | 'nodeDistUrl'> = DEFAULT_SOURCES,
): BuilderResolution {
  const ref = imageRef(sources.imageRegistry, baseImage);
  const r: BuilderResolution = { baseImage, resolvedFrom: { imageRegistry: sources.imageRegistry, nodeDistUrl: sources.nodeDistUrl }, errors: [] };
  const arch = /^@@BARON@@ arch (\S+)$/m.exec(out)?.[1];
  if (arch) {
    r.arch = arch;
  }
  const img = /^@@BARON@@ image (.*)$/m.exec(out)?.[1]?.trim() ?? '';
  const dig = /^(sha256:[0-9a-f]{64})$/.exec(img)?.[1];
  if (dig) {
    r.baseImageDigest = dig;
  } else {
    r.errors.push(
      img === 'no-docker'
        ? 'Docker is not installed on the server (needed to resolve the base image digest).'
        : /429|toomanyrequests|Too Many Requests/i.test(img)
          ? isDockerHub(sources.imageRegistry)
            ? `Docker Hub rate limit reached while resolving ${ref} (HTTP 429). Anonymous requests from the server's public IP are limited per hour. Retry later, or point baron.sources.imageRegistry to a mirror / private registry you control.`
            : `The registry ${sources.imageRegistry} is rate-limiting requests (HTTP 429) while resolving ${ref}. Retry later.`
          : /unauthorized|authentication required|\b401\b|denied: requested access/i.test(img)
            ? `The registry ${sources.imageRegistry} refused anonymous access to ${ref}. Baron does not store registry credentials: allow anonymous pulls for your servers, or authenticate the server to the registry yourself.`
            : /not found|manifest unknown|\b404\b/i.test(img)
              ? `${ref} was not found in the registry ${sources.imageRegistry}. A mirror must contain the same image and tag.`
              : `Could not resolve the digest of ${ref}: ${img.slice(0, 200) || 'no output'}`,
    );
  }
  const node = /^@@BARON@@ node ([0-9a-f]{64})\s+(node-v(\d+\.\d+\.\d+)-linux-(x64|arm64)\.tar\.xz)$/m.exec(out);
  if (node && node[3].split('.')[0] === nodeMajor) {
    r.nodeSha256 = node[1];
    r.nodeFile = node[2];
    r.nodeVersion = node[3];
  } else {
    r.errors.push(`Could not resolve the Node ${nodeMajor} tarball checksum from ${sources.nodeDistUrl}/latest-v${nodeMajor}.x/SHASUMS256.txt.`);
  }
  if (r.arch && !['amd64', 'arm64', 'x86_64', 'aarch64'].includes(r.arch)) {
    r.errors.push(`Unsupported CPU architecture ${r.arch}.`);
  }
  return r;
}
