import { randomUUID } from 'node:crypto';

/**
 * Server-side Baron state (/opt/baron/state/state.json). The server is the source of truth for what Baron manages
 * there; the extension only caches it. Every write is a compare-and-swap on `revision` under an flock on the server.
 */
export const STATE_SCHEMA_VERSION = 1;
export const SUBNET_PREFIX = 27;
export const PORT_RANGE: readonly [number, number] = [18000, 18999];

export interface SubnetAllocation {
  cidr: string;
  owner: string; // e.g. "site:shop" or "infra:mariadb"
  purpose: string; // e.g. "internal", "db", "edge"
}

export interface PortAllocation {
  port: number;
  owner: string;
}

export interface BaronServerState {
  schemaVersion: 1;
  revision: number;
  serverUuid: string;
  createdAt: string;
  updatedAt: string;
  writer: string;
  network: { subnetPool: string; prefix: number };
  infra: { mariadb: { targetVersion: string } };
  allocations: { subnets: SubnetAllocation[]; ports: PortAllocation[] };
  /** Filled by later phases (4c profiles, 4f sites). Opaque here. */
  profiles: Record<string, unknown>;
  sites: Record<string, unknown>;
}

export function initialState(opts: { subnetPool: string; mariadbVersion: string; writer: string; now?: Date; uuid?: string }): BaronServerState {
  const ts = (opts.now ?? new Date()).toISOString();
  return {
    schemaVersion: STATE_SCHEMA_VERSION,
    revision: 0,
    serverUuid: opts.uuid ?? randomUUID(),
    createdAt: ts,
    updatedAt: ts,
    writer: opts.writer,
    network: { subnetPool: opts.subnetPool, prefix: SUBNET_PREFIX },
    infra: { mariadb: { targetVersion: opts.mariadbVersion } },
    allocations: { subnets: [], ports: [] },
    profiles: {},
    sites: {},
  };
}

// ---------- validation ----------

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const VERSION = /^\d{1,2}\.\d{1,2}(\.\d{1,3})?$/;

export function validateState(v: unknown): string[] {
  const e: string[] = [];
  if (!v || typeof v !== 'object' || Array.isArray(v)) {
    return ['state is not a JSON object'];
  }
  const s = v as Record<string, unknown>;
  if (s.schemaVersion !== STATE_SCHEMA_VERSION) {
    e.push(`unsupported schemaVersion ${String(s.schemaVersion)}`);
  }
  if (!Number.isInteger(s.revision) || (s.revision as number) < 0) {
    e.push('revision must be a non-negative integer');
  }
  if (typeof s.serverUuid !== 'string' || !UUID.test(s.serverUuid)) {
    e.push('serverUuid is missing or invalid');
  }
  const net = s.network as Record<string, unknown> | undefined;
  if (!net || typeof net.subnetPool !== 'string' || parseCidr(net.subnetPool) === undefined || net.prefix !== SUBNET_PREFIX) {
    e.push('network.subnetPool / prefix invalid');
  }
  const maria = (s.infra as { mariadb?: { targetVersion?: unknown } } | undefined)?.mariadb?.targetVersion;
  if (typeof maria !== 'string' || !VERSION.test(maria)) {
    e.push('infra.mariadb.targetVersion invalid');
  }
  const alloc = s.allocations as { subnets?: unknown; ports?: unknown } | undefined;
  if (!alloc || !Array.isArray(alloc.subnets) || !Array.isArray(alloc.ports)) {
    e.push('allocations must contain subnets[] and ports[]');
  } else {
    const cidrs = (alloc.subnets as SubnetAllocation[]).map((a) => a?.cidr);
    if (cidrs.some((c) => typeof c !== 'string' || !parseCidr(c))) {
      e.push('allocations.subnets contains an invalid CIDR');
    } else {
      for (let i = 0; i < cidrs.length; i++) {
        for (let j = i + 1; j < cidrs.length; j++) {
          if (overlaps(cidrs[i], cidrs[j])) {
            e.push(`overlapping subnet allocations ${cidrs[i]} / ${cidrs[j]}`);
          }
        }
      }
    }
    const ports = (alloc.ports as PortAllocation[]).map((p) => p?.port);
    if (ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535) || new Set(ports).size !== ports.length) {
      e.push('allocations.ports contains invalid or duplicate ports');
    }
  }
  for (const k of ['profiles', 'sites']) {
    if (!s[k] || typeof s[k] !== 'object' || Array.isArray(s[k])) {
      e.push(`${k} must be an object`);
    }
  }
  return e;
}

// ---------- IPv4 / CIDR ----------

export interface Cidr {
  base: number; // network address as uint32
  prefix: number;
}

export function parseCidr(s: string): Cidr | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(s.trim());
  if (!m) {
    return undefined;
  }
  const o = m.slice(1, 5).map(Number);
  const prefix = Number(m[5]);
  if (o.some((x) => x > 255) || prefix > 32) {
    return undefined;
  }
  const ip = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  if ((ip & mask) >>> 0 !== ip) {
    return undefined; // not aligned
  }
  return { base: ip, prefix };
}

const size = (c: Cidr) => 2 ** (32 - c.prefix);

export function formatCidr(c: Cidr): string {
  const b = c.base;
  return `${b >>> 24}.${(b >>> 16) & 255}.${(b >>> 8) & 255}.${b & 255}/${c.prefix}`;
}

export function overlaps(a: string, b: string): boolean {
  const x = parseCidr(a);
  const y = parseCidr(b);
  if (!x || !y) {
    return false;
  }
  return x.base < y.base + size(y) && y.base < x.base + size(x);
}

/**
 * First free /prefix block inside the pool that overlaps neither existing allocations nor `taken`
 * (e.g. subnets of Docker networks already present on the server).
 */
export function allocateSubnet(state: BaronServerState, taken: readonly string[] = []): string {
  const pool = parseCidr(state.network.subnetPool);
  if (!pool) {
    throw new Error('invalid subnet pool');
  }
  const prefix = state.network.prefix;
  if (prefix < pool.prefix) {
    throw new Error('subnet prefix is larger than the pool');
  }
  const used = [...state.allocations.subnets.map((a) => a.cidr), ...taken];
  const step = 2 ** (32 - prefix);
  for (let base = pool.base; base < pool.base + size(pool); base += step) {
    const cand = formatCidr({ base: base >>> 0, prefix });
    if (!used.some((u) => overlaps(u, cand))) {
      return cand;
    }
  }
  throw new Error(`subnet pool ${state.network.subnetPool} is exhausted`);
}

export function allocatePort(state: BaronServerState, taken: readonly number[] = []): number {
  const used = new Set([...state.allocations.ports.map((p) => p.port), ...taken]);
  for (let p = PORT_RANGE[0]; p <= PORT_RANGE[1]; p++) {
    if (!used.has(p)) {
      return p;
    }
  }
  throw new Error('no free port in the Baron port range');
}

/** Next revision of a state after a mutation (pure; does not touch revision semantics elsewhere). */
export function nextState(cur: BaronServerState, mutate: (draft: BaronServerState) => void, writer: string, now = new Date()): BaronServerState {
  const draft = JSON.parse(JSON.stringify(cur)) as BaronServerState;
  mutate(draft);
  draft.schemaVersion = cur.schemaVersion;
  draft.serverUuid = cur.serverUuid;
  draft.createdAt = cur.createdAt;
  draft.revision = cur.revision + 1;
  draft.updatedAt = now.toISOString();
  draft.writer = writer;
  const errors = validateState(draft);
  if (errors.length) {
    throw new Error(`refusing to write invalid state: ${errors.join('; ')}`);
  }
  return draft;
}
