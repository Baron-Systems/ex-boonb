import { createHash } from 'node:crypto';

/**
 * Pure helpers for SSH host keys: fingerprints, parsing captured keys, rendering Baron's own known_hosts,
 * and mapping a pinned key type to the HostKeyAlgorithms ssh must negotiate.
 */

export const SUPPORTED_KEY_TYPES = ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa'] as const;
export type HostKeyType = (typeof SUPPORTED_KEY_TYPES)[number];

/** Algorithms to request from the server when capturing / using a key of a given type. */
export function hostKeyAlgorithmsFor(type: HostKeyType): string {
  // RSA keys are negotiated with SHA-2 signatures; legacy ssh-rsa (SHA-1) is never requested.
  return type === 'ssh-rsa' ? 'rsa-sha2-512,rsa-sha2-256' : type;
}

export function isHostKeyType(v: string): v is HostKeyType {
  return (SUPPORTED_KEY_TYPES as readonly string[]).includes(v);
}

const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

/** OpenSSH-style SHA256 fingerprint ("SHA256:" + unpadded base64 of sha256(key blob)). */
export function fingerprintSha256(publicKeyBase64: string): string {
  if (!BASE64.test(publicKeyBase64)) {
    throw new Error('Public key is not valid base64.');
  }
  const digest = createHash('sha256').update(Buffer.from(publicKeyBase64, 'base64')).digest('base64');
  return `SHA256:${digest.replace(/=+$/, '')}`;
}

/** The key type embedded in an SSH public key blob (first length-prefixed string). */
export function blobKeyType(publicKeyBase64: string): string | undefined {
  try {
    const buf = Buffer.from(publicKeyBase64, 'base64');
    if (buf.length < 4) {
      return undefined;
    }
    const len = buf.readUInt32BE(0);
    if (len <= 0 || len > 64 || 4 + len > buf.length) {
      return undefined;
    }
    return buf.subarray(4, 4 + len).toString('ascii');
  } catch {
    return undefined;
  }
}

export interface CapturedHostKey {
  type: HostKeyType;
  publicKey: string;
  sha256: string;
}

/**
 * Parse known_hosts-format lines ("<host> <type> <base64> [comment]") as written by ssh -o StrictHostKeyChecking=accept-new
 * or printed by ssh-keyscan. Lines whose blob type does not match the declared type are rejected.
 */
export function parseKnownHostsLines(text: string): CapturedHostKey[] {
  const out: CapturedHostKey[] = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const parts = line.split(/\s+/);
    if (parts.length < 3) {
      continue;
    }
    const [, type, key] = parts;
    if (!isHostKeyType(type) || !BASE64.test(key) || blobKeyType(key) !== type) {
      continue;
    }
    if (!out.some((k) => k.publicKey === key)) {
      out.push({ type, publicKey: key, sha256: fingerprintSha256(key) });
    }
  }
  return out;
}

/** Normalise user-entered fingerprints ("SHA256:abc", "abc", with whitespace or trailing '='). */
export function normaliseFingerprint(input: string): string | undefined {
  let v = input.trim().replace(/\s+/g, '');
  if (/^sha256:/i.test(v)) {
    v = v.slice(7);
  }
  v = v.replace(/=+$/, '');
  return /^[A-Za-z0-9+/]{43}$/.test(v) ? `SHA256:${v}` : undefined;
}

/** HostKeyAlias used for every Baron connection, so pins are bound to the server record, not to a hostname. */
export function hostKeyAlias(serverId: string): string {
  return `baron-${serverId}`;
}

/** Render Baron's private known_hosts file from pinned keys. */
export function renderKnownHosts(pins: { serverId: string; type: string; publicKey: string }[]): string {
  const lines = pins
    .filter((p) => isHostKeyType(p.type) && BASE64.test(p.publicKey))
    .map((p) => `${hostKeyAlias(p.serverId)} ${p.type} ${p.publicKey}`);
  return `# Managed by Baron Server Manager. Do not edit; re-verify host keys from the extension instead.\n${lines.join('\n')}\n`;
}

/**
 * Parse `ssh -v` output from a VerifyHostKeyDNS=yes connection. Only a DNSSEC-secure, matching SSHFP record counts.
 * Returns the negotiated server key fingerprint when it was verified by DNS.
 */
export function parseSshfpDebug(stderr: string): { secureMatch: boolean; serverKey?: { type: string; sha256: string } } {
  const secure = /found \d+ secure fingerprints? in DNS/i.test(stderr);
  const match = /matching host key fingerprint found in DNS/i.test(stderr);
  const m = /Server host key: (\S+) (SHA256:[A-Za-z0-9+/]{43})/.exec(stderr);
  return {
    secureMatch: secure && match,
    ...(m ? { serverKey: { type: m[1], sha256: m[2] } } : {}),
  };
}
