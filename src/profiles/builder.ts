import { DEFAULT_NODE_MAJOR, DEFAULT_PYTHON } from './model';

/** Base image used by the 4d builder for a Python series (Docker Official Image, pinned by index digest). */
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
  errors: string[];
}

/** Parse BUILDER_RESOLVE_SCRIPT output. */
export function parseBuilderResolve(out: string, baseImage: string, nodeMajor: string = DEFAULT_NODE_MAJOR): BuilderResolution {
  const r: BuilderResolution = { baseImage, errors: [] };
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
          ? `Docker Hub rate limit reached while resolving ${baseImage} (HTTP 429). Anonymous requests from the server's public IP are limited per hour. Retry later, or log the server in to Docker Hub (docker login) to raise the limit.`
          : `Could not resolve the digest of ${baseImage}: ${img.slice(0, 200) || 'no output'}`,
    );
  }
  const node = /^@@BARON@@ node ([0-9a-f]{64})\s+(node-v(\d+\.\d+\.\d+)-linux-(x64|arm64)\.tar\.xz)$/m.exec(out);
  if (node && node[3].split('.')[0] === nodeMajor) {
    r.nodeSha256 = node[1];
    r.nodeFile = node[2];
    r.nodeVersion = node[3];
  } else {
    r.errors.push(`Could not resolve the Node ${nodeMajor} tarball checksum from nodejs.org.`);
  }
  if (r.arch && !['amd64', 'arm64', 'x86_64', 'aarch64'].includes(r.arch)) {
    r.errors.push(`Unsupported CPU architecture ${r.arch}.`);
  }
  return r;
}
