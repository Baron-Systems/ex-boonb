import { promises as dns } from 'node:dns';
import * as net from 'node:net';

export interface DnsResult {
  name: string;
  addresses: string[];
  /** true when the name resolves and EVERY address (A and AAAA) is the server's */
  ok: boolean;
  /** addresses that are not this server (Let's Encrypt may use any of them — it prefers IPv6) */
  foreign: string[];
  error?: string;
}

export type Resolver = (name: string) => Promise<string[]>;

/** A + AAAA through the resolver of this computer (what the rest of the internet will see, modulo caching). */
export const systemResolver: Resolver = async (name) => {
  const [a, aaaa] = await Promise.all([dns.resolve4(name).catch(() => [] as string[]), dns.resolve6(name).catch(() => [] as string[])]);
  return [...a, ...aaaa];
};

/** Public resolvers (1.1.1.1, 8.8.8.8): right after records were created the local resolver may still cache "no record". */
export const publicResolver: Resolver = async (name) => {
  const r = new dns.Resolver({ timeout: 5000, tries: 2 });
  r.setServers(['1.1.1.1', '8.8.8.8']);
  const [a, aaaa] = await Promise.all([r.resolve4(name).catch(() => [] as string[]), r.resolve6(name).catch(() => [] as string[])]);
  return [...a, ...aaaa];
};

/**
 * Before asking Let's Encrypt for a certificate: every name must resolve, and ONLY to this server — a stray AAAA record
 * (Let's Encrypt prefers IPv6) or an old A record makes validation fail. "This server" = its own
 * global addresses (reported by the helper) plus the address Baron connects to over SSH (covers 1:1 NAT / floating IPs).
 */
export async function checkDns(names: string[], serverAddresses: string[], resolve: Resolver = systemResolver): Promise<DnsResult[]> {
  const mine = new Set(serverAddresses.map(normalize));
  const out: DnsResult[] = [];
  for (const name of names) {
    let addresses: string[] = [];
    let error: string | undefined;
    try {
      addresses = (await resolve(name)).map(normalize);
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    }
    if (!addresses.length && !error) {
      error = 'no A/AAAA record';
    }
    const foreign = addresses.filter((a) => !mine.has(a));
    out.push({ name, addresses, ok: addresses.length > 0 && foreign.length === 0, foreign, ...(error ? { error } : {}) });
  }
  return out;
}

function normalize(a: string): string {
  return net.isIPv6(a) ? a.toLowerCase().replace(/^::ffff:/, '') : a;
}

export function explainDns(results: DnsResult[], serverAddresses: string[]): string {
  return [
    '# DNS is not ready for HTTPS',
    '',
    "Let's Encrypt only issues a certificate when the name points to this server. Create these records at your DNS provider, wait until they are visible, then try again:",
    '',
    ...results.map((r) => `- \`${r.name}\`: ${r.ok ? 'OK' : `points to ${r.addresses.join(', ') || 'nothing'}${r.error ? ` (${r.error})` : ''} — needs an A record → ${serverAddresses.filter((a) => net.isIPv4(a)).join(' or ') || serverAddresses.join(' or ')}${r.foreign.length && r.addresses.length > r.foreign.length ? `; remove the records that point elsewhere (${r.foreign.join(', ')})` : ''}`}`),
    '',
    'For a private network or tests without public DNS, choose "Internal certificate" instead.',
    '',
  ].join('\n');
}
