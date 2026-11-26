import * as net from 'node:net';
import { BaronError } from '../core/errors';

/**
 * Cloudflare DNS for site domains (optional). The API token stays on this computer (SecretStorage) and is used only
 * from here — it never reaches a server. Needed permissions: Zone → DNS → Edit, Zone → Zone → Read, Zone → Zone
 * Settings → Read (the SSL mode is only read, never changed).
 */
export const CF_API = 'https://api.cloudflare.com/client/v4';
/** Marks the records Baron created (Cloudflare's per-record comment); only these are offered for deletion. */
export const CF_COMMENT_PREFIX = 'baron-server-manager:';

export interface CfZone {
  id: string;
  name: string;
  /** the Cloudflare account that owns the zone (tunnels live in the account) */
  accountId?: string;
}

export interface CfTunnel {
  id: string;
  name: string;
}

export interface CfIngressRule {
  hostname?: string;
  service: string;
}

export interface CfRecord {
  id: string;
  type: string;
  name: string;
  content: string;
  proxied: boolean;
  comment?: string | null;
}

export type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal }) => Promise<{
  status: number;
  json(): Promise<unknown>;
}>;

interface CfEnvelope<T> {
  success: boolean;
  errors?: Array<{ code?: number; message?: string }>;
  result: T;
}

export class CloudflareClient {
  constructor(
    private readonly token: string,
    private readonly base = CF_API,
    private readonly fetchImpl: FetchLike = (u, i) => fetch(u, i) as never,
    private readonly timeoutMs = 20_000,
  ) {}

  private async call<T>(method: string, path: string, body?: unknown): Promise<T> {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), this.timeoutMs);
    let res: { status: number; json(): Promise<unknown> };
    try {
      res = await this.fetchImpl(`${this.base}${path}`, {
        method,
        headers: { Authorization: `Bearer ${this.token}`, 'Content-Type': 'application/json' },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        signal: ctl.signal,
      });
    } catch (e) {
      throw new BaronError('Connection', `Cloudflare API unreachable: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      clearTimeout(t);
    }
    let env: CfEnvelope<T>;
    try {
      env = (await res.json()) as CfEnvelope<T>;
    } catch {
      throw new BaronError('Remote', `Cloudflare API answered HTTP ${res.status} without JSON.`);
    }
    if (!env?.success) {
      const msg = (env?.errors ?? []).map((e) => `${e.message ?? 'error'}${e.code ? ` (${e.code})` : ''}`).join('; ') || `HTTP ${res.status}`;
      throw new BaronError(res.status === 401 || res.status === 403 ? 'Auth' : 'Remote', `Cloudflare: ${msg}`);
    }
    return env.result;
  }

  /** The token is valid and active. */
  async verify(): Promise<void> {
    const r = await this.call<{ status: string }>('GET', '/user/tokens/verify');
    if (r.status !== 'active') {
      throw new BaronError('Auth', `Cloudflare token is ${r.status}.`);
    }
  }

  async zones(): Promise<CfZone[]> {
    const r = await this.call<Array<CfZone & { account?: { id: string } }>>('GET', '/zones?per_page=50&status=active');
    return r.map((z) => ({ id: z.id, name: z.name, ...(z.account?.id ? { accountId: z.account.id } : {}) }));
  }

  /** The zone a name belongs to (longest matching suffix), or undefined when this token has no such zone. */
  async findZone(name: string): Promise<CfZone | undefined> {
    const labels = name.split('.');
    for (let i = 0; i < labels.length - 1; i++) {
      const candidate = labels.slice(i).join('.');
      const r = await this.call<Array<CfZone & { account?: { id: string } }>>('GET', `/zones?name=${encodeURIComponent(candidate)}&status=active`);
      if (r.length) {
        return { id: r[0].id, name: r[0].name, ...(r[0].account?.id ? { accountId: r[0].account.id } : {}) };
      }
    }
    return undefined;
  }

  /** A, AAAA and CNAME records of exactly this name. */
  async records(zoneId: string, name: string): Promise<CfRecord[]> {
    const r = await this.call<CfRecord[]>('GET', `/zones/${encodeURIComponent(zoneId)}/dns_records?name=${encodeURIComponent(name)}&per_page=100`);
    return r.filter((x) => ['A', 'AAAA', 'CNAME'].includes(x.type)).map((x) => ({ id: x.id, type: x.type, name: x.name, content: x.content, proxied: !!x.proxied, comment: x.comment ?? null }));
  }

  async create(zoneId: string, rec: { type: string; name: string; content: string; proxied: boolean; comment: string }): Promise<CfRecord> {
    return this.call<CfRecord>('POST', `/zones/${encodeURIComponent(zoneId)}/dns_records`, { ...rec, ttl: 1 });
  }

  async update(zoneId: string, id: string, rec: { type: string; name: string; content: string; proxied: boolean; comment: string }): Promise<CfRecord> {
    return this.call<CfRecord>('PUT', `/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(id)}`, { ...rec, ttl: 1 });
  }

  async remove(zoneId: string, id: string): Promise<void> {
    await this.call<unknown>('DELETE', `/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(id)}`);
  }

  // ---- Cloudflare Tunnel (needs Account → Cloudflare Tunnel → Edit)

  private acct(accountId: string, rest = ''): string {
    return `/accounts/${encodeURIComponent(accountId)}/cfd_tunnel${rest}`;
  }

  async findTunnel(accountId: string, name: string): Promise<CfTunnel | undefined> {
    const r = await this.call<CfTunnel[]>('GET', this.acct(accountId, `?name=${encodeURIComponent(name)}&is_deleted=false`));
    return r.length ? { id: r[0].id, name: r[0].name } : undefined;
  }

  /** A remotely-managed tunnel (its ingress rules are kept by Cloudflare and set through the API). */
  async createTunnel(accountId: string, name: string): Promise<CfTunnel> {
    const r = await this.call<CfTunnel>('POST', this.acct(accountId), { name, config_src: 'cloudflare' });
    return { id: r.id, name: r.name };
  }

  /** The connector token (secret): sent to the server on stdin only. */
  async tunnelToken(accountId: string, tunnelId: string): Promise<string> {
    return this.call<string>('GET', this.acct(accountId, `/${encodeURIComponent(tunnelId)}/token`));
  }

  async ingress(accountId: string, tunnelId: string): Promise<CfIngressRule[]> {
    const r = await this.call<{ config?: { ingress?: CfIngressRule[] } | null }>('GET', this.acct(accountId, `/${encodeURIComponent(tunnelId)}/configurations`));
    return (r?.config?.ingress ?? []).filter((x) => x.hostname);
  }

  /** Replaces the rule set (hostname rules + the mandatory catch-all). */
  async setIngress(accountId: string, tunnelId: string, rules: CfIngressRule[]): Promise<void> {
    await this.call<unknown>('PUT', this.acct(accountId, `/${encodeURIComponent(tunnelId)}/configurations`), {
      config: { ingress: [...rules.filter((x) => x.hostname), { service: 'http_status:404' }] },
    });
  }

  /** Delete a tunnel whose connector is already stopped (stale connections are cleaned first). */
  async deleteTunnel(accountId: string, tunnelId: string): Promise<void> {
    await this.call<unknown>('DELETE', this.acct(accountId, `/${encodeURIComponent(tunnelId)}/connections`)).catch(() => undefined);
    await this.call<unknown>('DELETE', this.acct(accountId, `/${encodeURIComponent(tunnelId)}`));
  }

  /** off | flexible | full | strict */
  async sslMode(zoneId: string): Promise<string> {
    return (await this.call<{ value: string }>('GET', `/zones/${encodeURIComponent(zoneId)}/settings/ssl`)).value;
  }
}

export interface DnsPlan {
  /** records to create */
  create: Array<{ type: 'A' | 'AAAA'; name: string; content: string }>;
  /** records already right (same type and address) — kept, never touched */
  keep: CfRecord[];
  /** records on these names that would break HTTPS (another address, a CNAME): replaced only after a typed confirmation */
  conflicts: CfRecord[];
}

/** Public addresses only: Cloudflare records must not point to private / loopback / link-local / documentation ranges. */
export function isPublicIp(a: string): boolean {
  if (net.isIPv4(a)) {
    const [x, y] = a.split('.').map(Number);
    return !(x === 10 || x === 127 || x === 0 || (x === 169 && y === 254) || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) || (x === 100 && y >= 64 && y <= 127) || x >= 224);
  }
  if (net.isIPv6(a)) {
    return /^[23][0-9a-f]{3}:/i.test(a) && !/^2001:db8:/i.test(a);
  }
  return false;
}

/**
 * What to change so that every name points ONLY to this server: an A record per public IPv4 and an AAAA record per
 * public IPv6 of the server. Any other A/AAAA/CNAME on these names is a conflict (Let's Encrypt may use any of them).
 */
export function planRecords(names: string[], existing: CfRecord[], targets: string[]): DnsPlan {
  const plan: DnsPlan = { create: [], keep: [], conflicts: [] };
  const want = targets.filter(isPublicIp);
  for (const name of names) {
    const mine = existing.filter((r) => r.name === name);
    for (const ip of want) {
      const type = net.isIPv6(ip) ? 'AAAA' : 'A';
      const hit = mine.find((r) => r.type === type && sameIp(r.content, ip));
      if (hit) {
        plan.keep.push(hit);
      } else {
        plan.create.push({ type, name, content: ip });
      }
    }
    for (const r of mine) {
      if (!want.some((ip) => (net.isIPv6(ip) ? 'AAAA' : 'A') === r.type && sameIp(r.content, ip))) {
        plan.conflicts.push(r);
      }
    }
  }
  return plan;
}

function sameIp(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

export function describePlan(zone: CfZone, p: DnsPlan, proxied: boolean): string {
  const line = (r: { type: string; name: string; content: string }) => `- \`${r.type} ${r.name} → ${r.content}\``;
  return [
    `# Cloudflare DNS — zone ${zone.name}`,
    '',
    proxied
      ? 'Mode: **Proxied (orange cloud)**. Records are created as DNS only first; after the certificate is issued they are switched to Proxied.'
      : 'Mode: **DNS only (grey cloud)**: visitors connect to the server directly.',
    '',
    '## Create',
    ...(p.create.length ? p.create.map(line) : ['- nothing']),
    '',
    '## Already correct (kept)',
    ...(p.keep.length ? p.keep.map(line) : ['- nothing']),
    '',
    '## Conflicting records (would break HTTPS) — replaced only if you type the site name',
    ...(p.conflicts.length ? p.conflicts.map((r) => `${line(r)}${r.proxied ? ' (proxied)' : ''}`) : ['- none']),
    '',
    'No other record in the zone is touched. Records Baron creates carry the comment `' + CF_COMMENT_PREFIX + '<site>`.',
    '',
  ].join('\n');
}
