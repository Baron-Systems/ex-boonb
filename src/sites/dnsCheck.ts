import { promises as dns } from 'node:dns';
import * as net from 'node:net';

export interface DnsResult {
  name: string;
  addresses: string[];
  /** true when at least one address is the server's */
  ok: boolean;
  error?: string;
}

export type Resolver = (name: string) => Promise<string[]>;

/** A + AAAA through the resolver of this computer (what the rest of the internet will see, modulo caching). */
export const systemResolver: Resolver = async (name) => {
  const [a, aaaa] = await Promise.all([dns.resolve4(name).catch(() => [] as string[]), dns.resolve6(name).catch(() => [] as string[])]);
  return [...a, ...aaaa];
};

/**
 * Before asking Let's Encrypt for a certificate: every name must resolve, and to this server. "This server" = its own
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
    out.push({ name, addresses, ok: addresses.some((a) => mine.has(a)), ...(error ? { error } : {}) });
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
    ...results.map((r) => `- \`${r.name}\`: ${r.ok ? 'OK' : `points to ${r.addresses.join(', ') || 'nothing'}${r.error ? ` (${r.error})` : ''} — needs an A record → ${serverAddresses.filter((a) => net.isIPv4(a)).join(' or ') || serverAddresses.join(' or ')}`}`),
    '',
    'For a private network or tests without public DNS, choose "Internal certificate" instead.',
    '',
  ].join('\n');
}
