import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { canonicalJson } from '../profiles/model';

/**
 * Client side of the baron-helper approval protocol (must stay byte-identical to helper/baron-helper.py; shared test
 * vectors in test/unit/phase4d0.test.ts and test/helper/test_baron_helper.py).
 *
 * - The approval key (32 random bytes, one per server) lives ONLY in VS Code SecretStorage.
 * - The server stores only a one-way verifier: sha256("baron-approval-verifier/v1\0" + serverId + "\0" + key). The
 *   key cannot be derived from it; it proves possession when the key is presented on stdin.
 * - A token binds: key id, the helper's serverId, verb, exact validated args and flags, request id, a server nonce
 *   (single use, 120 s) and the expiry from the server's own clock.
 */
export const HELPER_PATH = '/opt/baron/bin/baron-helper';
export const VERIFIER_CONTEXT = 'baron-approval-verifier/v1\u0000';

export interface ApprovalKey {
  kid: string; // 8 hex
  key: string; // base64 of 32 bytes
}

export function newApprovalKey(): ApprovalKey {
  return { kid: randomBytes(4).toString('hex'), key: randomBytes(32).toString('base64') };
}

export function keyVerifier(serverId: string, keyB64: string): string {
  return createHash('sha256')
    .update(Buffer.concat([Buffer.from(VERIFIER_CONTEXT, 'utf8'), Buffer.from(serverId, 'utf8'), Buffer.from([0]), Buffer.from(keyB64, 'base64')]))
    .digest('hex');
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
  const msg = canonicalJson({ v: 1, kid: i.key.kid, server: i.serverId, verb: i.verb, args: [...i.args], flags: { ...i.flags }, req: i.req, nonce: i.nonce, exp: i.exp });
  const mac = createHmac('sha256', Buffer.from(i.key.key, 'base64')).update(msg, 'utf8').digest('base64url');
  return `v1.${i.key.kid}.${i.nonce}.${i.exp}.${mac}`;
}

/** The single stdin line a signed helper verb reads. Never logged. */
export function authLine(i: SignInput): string {
  return `${JSON.stringify({ req: i.req, token: signToken(i), key: i.key.key })}\n`;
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
