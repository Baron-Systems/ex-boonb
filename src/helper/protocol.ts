import { createPrivateKey, createPublicKey, generateKeyPairSync, KeyObject, randomBytes, randomUUID, sign as edSign } from 'node:crypto';
import { canonicalJson } from '../profiles/model';

/**
 * Client side of the baron-helper approval protocol v2 (must stay byte-identical to helper/baron-helper.py; shared test
 * vectors in test/unit/phase4d0.test.ts and test/helper/test_baron_helper.py).
 *
 * - One Ed25519 key pair per server. The PRIVATE key lives ONLY in VS Code SecretStorage and never leaves this computer.
 * - The server stores only the PUBLIC key (/etc/baron/approval.json); nothing secret is ever sent to the server.
 * - A token binds: key id, the helper's serverId, verb, exact validated args and flags, request id, a server nonce
 *   (single use, 120 s) and the expiry from the server's own clock. The helper verifies it with the system OpenSSL.
 */
export const HELPER_PATH = '/opt/baron/bin/baron-helper';
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

export interface ApprovalKey {
  kid: string; // 8 hex
  /** base64 of the 32-byte Ed25519 seed (private key). SecretStorage only. */
  seed: string;
  /** base64url (43 chars) of the 32-byte raw public key. */
  pub: string;
}

function privateKeyFromSeed(seedB64: string): KeyObject {
  const seed = Buffer.from(seedB64, 'base64');
  if (seed.length !== 32) {
    throw new Error('invalid approval key');
  }
  return createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: 'der', type: 'pkcs8' });
}

/** Raw public key (base64url) for a seed. */
export function publicKeyFor(seedB64: string): string {
  const der = createPublicKey(privateKeyFromSeed(seedB64)).export({ format: 'der', type: 'spki' });
  return der.subarray(der.length - 32).toString('base64url');
}

export function newApprovalKey(): ApprovalKey {
  const { privateKey } = generateKeyPairSync('ed25519');
  const der = privateKey.export({ format: 'der', type: 'pkcs8' });
  const seed = der.subarray(der.length - 32).toString('base64');
  return { kid: randomBytes(4).toString('hex'), seed, pub: publicKeyFor(seed) };
}

export interface SignInput {
  key: ApprovalKey;
  serverId: string;
  verb: string;
  args: readonly string[];
  flags: Readonly<Record<string, string | true>>;
  req: string;
  nonce: string;
  exp: number;
}

export function signToken(i: SignInput): string {
  const msg = canonicalJson({ v: 2, kid: i.key.kid, server: i.serverId, verb: i.verb, args: [...i.args], flags: { ...i.flags }, req: i.req, nonce: i.nonce, exp: i.exp });
  const sig = edSign(null, Buffer.from(msg, 'utf8'), privateKeyFromSeed(i.key.seed)).toString('base64url');
  return `v2.${i.key.kid}.${i.nonce}.${i.exp}.${sig}`;
}

/** The single stdin line a signed helper verb reads. Contains no secret (token = public signature). */
export function authLine(i: SignInput): string {
  return `${JSON.stringify({ req: i.req, token: signToken(i) })}\n`;
}

export function newRequestId(): string {
  return randomUUID();
}

export interface Challenge {
  nonce: string;
  issued: number;
  exp: number;
}

export function parseChallenge(stdout: string): Challenge {
  const line = stdout.trim().split('\n').pop() ?? '';
  const c = JSON.parse(line) as { ok?: boolean; nonce?: string; issued?: number; exp?: number; message?: string };
  if (!c.ok || typeof c.nonce !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(c.nonce) || !Number.isInteger(c.exp)) {
    throw new Error(c.message ?? 'invalid challenge');
  }
  return { nonce: c.nonce, issued: c.issued ?? 0, exp: c.exp! };
}

/** Last JSON line of a helper reply ({"ok":false,"code","message"} on refusal). */
export function helperReply(stdout: string): { ok: boolean; code?: string; message?: string; [k: string]: unknown } | undefined {
  const lines = stdout.trim().split('\n').filter((l) => l.startsWith('{'));
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      const o = JSON.parse(lines[i]) as { ok?: unknown };
      if (typeof o.ok === 'boolean') {
        return o as { ok: boolean };
      }
    } catch {
      /* not JSON */
    }
  }
  return undefined;
}

export const HELPER_EXIT: Record<number, string> = {
  64: 'invalid request (refused by baron-helper)',
  65: 'refused by Baron policy',
  66: 'approval missing, invalid, expired or already used',
  69: 'Docker unavailable',
  70: 'helper internal or integrity error',
  75: 'helper busy',
};
