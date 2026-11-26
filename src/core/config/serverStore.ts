import { randomUUID } from 'node:crypto';
import { promises as fs } from 'node:fs';
import * as path from 'node:path';
import { BaronError } from '../errors';
import {
  PinnedHostKey,
  SERVER_RECORD_KEYS,
  ServerInput,
  ServerRecord,
} from '../model/server';
import { blobKeyType, fingerprintSha256, isHostKeyType } from '../../transport/ssh/hostKeys';
import { isEnvironment, validateServerInput } from '../validation';

export const SERVERS_FILE = 'servers.json';
export const CURRENT_SCHEMA_VERSION = 2;

interface ServersFile {
  schemaVersion: 2;
  servers: ServerRecord[];
}

type Listener = () => void;

export interface StoreLoadReport {
  /** Set when the file was unreadable and was moved aside. */
  recoveredFrom?: string;
  /** Set when an older schema was migrated. */
  migratedFrom?: number;
  /** Entries dropped because they were invalid. */
  droppedEntries: number;
}

/**
 * Local registry of servers, persisted as JSON in the extension's global storage folder.
 *
 * - Writes are atomic (temp file + rename) and serialised.
 * - File mode is 0600.
 * - Unknown fields are dropped on load (whitelist), so a secret can never be smuggled in through the file.
 * - A corrupt file is moved to `servers.json.corrupt-<ts>` and the store starts empty (no data is deleted).
 */
export class ServerStore {
  private servers: ServerRecord[] = [];
  private loaded = false;
  private writeChain: Promise<void> = Promise.resolve();
  private readonly listeners = new Set<Listener>();

  constructor(
    private readonly dir: string,
    private readonly now: () => Date = () => new Date(),
    private readonly newId: () => string = randomUUID,
  ) {}

  get filePath(): string {
    return path.join(this.dir, SERVERS_FILE);
  }

  onDidChange(listener: Listener): { dispose(): void } {
    this.listeners.add(listener);
    return { dispose: () => this.listeners.delete(listener) };
  }

  async load(): Promise<StoreLoadReport> {
    const report: StoreLoadReport = { droppedEntries: 0 };
    await fs.mkdir(this.dir, { recursive: true });
    let raw: string;
    try {
      raw = await fs.readFile(this.filePath, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        this.servers = [];
        this.loaded = true;
        return report;
      }
      throw new BaronError('Storage', 'Cannot read the server registry.', String(err), { cause: err });
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      report.recoveredFrom = await this.moveAside();
      this.servers = [];
      this.loaded = true;
      return report;
    }

    const migrated = migrate(parsed);
    if (!migrated) {
      report.recoveredFrom = await this.moveAside();
      this.servers = [];
      this.loaded = true;
      return report;
    }
    if (migrated.fromVersion !== CURRENT_SCHEMA_VERSION) {
      report.migratedFrom = migrated.fromVersion;
    }

    const clean: ServerRecord[] = [];
    for (const entry of migrated.file.servers) {
      const rec = sanitizeRecord(entry);
      if (rec && !clean.some((c) => c.id === rec.id)) {
        clean.push(rec);
      } else {
        report.droppedEntries++;
      }
    }
    this.servers = clean;
    this.loaded = true;
    if (report.migratedFrom !== undefined || report.droppedEntries > 0) {
      await this.persist();
    }
    return report;
  }

  list(): ServerRecord[] {
    this.assertLoaded();
    return this.servers.map(clone);
  }

  get(id: string): ServerRecord | undefined {
    this.assertLoaded();
    const s = this.servers.find((x) => x.id === id);
    return s ? clone(s) : undefined;
  }

  require(id: string): ServerRecord {
    const s = this.get(id);
    if (!s) {
      throw new BaronError('NotFound', 'Server not found. It may have been removed.');
    }
    return s;
  }

  async add(input: ServerInput): Promise<ServerRecord> {
    this.assertLoaded();
    const valid = validateServerInput(input, this.servers.map((s) => s.name));
    const ts = this.now().toISOString();
    const rec: ServerRecord = {
      id: this.newId(),
      ...valid,
      status: 'unverified',
      createdAt: ts,
      updatedAt: ts,
    };
    this.servers.push(rec);
    await this.commit();
    return clone(rec);
  }

  async update(id: string, input: ServerInput): Promise<ServerRecord> {
    this.assertLoaded();
    const idx = this.indexOf(id);
    const current = this.servers[idx];
    const others = this.servers.filter((s) => s.id !== id).map((s) => s.name);
    const valid = validateServerInput(input, others);

    const connectionChanged =
      valid.host !== current.host || valid.port !== current.port || valid.sshConfigAlias !== current.sshConfigAlias;

    const next: ServerRecord = {
      id: current.id,
      ...valid,
      // A pinned host key belongs to a specific endpoint; changing the endpoint invalidates it.
      ...(current.hostKey && !connectionChanged ? { hostKey: current.hostKey } : {}),
      ...(current.role ? { role: current.role } : {}),
      status: connectionChanged ? 'unverified' : current.status,
      createdAt: current.createdAt,
      updatedAt: this.now().toISOString(),
    };
    this.servers[idx] = next;
    await this.commit();
    return clone(next);
  }

  /** Pin a verified host key. The fingerprint is recomputed from the public key; a mismatch is refused. */
  async pinHostKey(id: string, key: Omit<PinnedHostKey, 'verifiedAt'>): Promise<ServerRecord> {
    this.assertLoaded();
    const idx = this.indexOf(id);
    const pinned = sanitizeHostKey({ ...key, verifiedAt: this.now().toISOString() });
    if (!pinned) {
      throw new BaronError('HostKey', 'Refusing to pin an invalid host key (fingerprint does not match the key).');
    }
    this.servers[idx] = { ...this.servers[idx], hostKey: pinned, status: 'verified', updatedAt: this.now().toISOString() };
    await this.commit();
    return clone(this.servers[idx]);
  }

  /** Phase 9: mark a server as a backup server (or back to a server for sites). */
  async setRole(id: string, role: 'backup' | undefined): Promise<ServerRecord> {
    this.assertLoaded();
    const idx = this.indexOf(id);
    const { role: _old, ...rest } = this.servers[idx];
    this.servers[idx] = { ...rest, ...(role ? { role } : {}), updatedAt: this.now().toISOString() };
    await this.commit();
    return clone(this.servers[idx]);
  }

  async clearHostKey(id: string): Promise<ServerRecord> {
    this.assertLoaded();
    const idx = this.indexOf(id);
    const { hostKey: _drop, ...rest } = this.servers[idx];
    this.servers[idx] = { ...rest, status: 'unverified', updatedAt: this.now().toISOString() };
    await this.commit();
    return clone(this.servers[idx]);
  }

  async remove(id: string): Promise<ServerRecord> {
    this.assertLoaded();
    const idx = this.indexOf(id);
    const [removed] = this.servers.splice(idx, 1);
    await this.commit();
    return removed;
  }

  private indexOf(id: string): number {
    const idx = this.servers.findIndex((s) => s.id === id);
    if (idx < 0) {
      throw new BaronError('NotFound', 'Server not found. It may have been removed.');
    }
    return idx;
  }

  private async commit(): Promise<void> {
    await this.persist();
    for (const l of this.listeners) {
      try {
        l();
      } catch {
        /* listener errors must not break persistence */
      }
    }
  }

  private persist(): Promise<void> {
    const snapshot: ServersFile = { schemaVersion: 2, servers: this.servers.map(clone) };
    const run = async () => {
      await fs.mkdir(this.dir, { recursive: true });
      const tmp = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
      await fs.writeFile(tmp, JSON.stringify(snapshot, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
      await fs.rename(tmp, this.filePath);
      await fs.chmod(this.filePath, 0o600).catch(() => undefined);
    };
    this.writeChain = this.writeChain.then(run, run);
    return this.writeChain.catch((err) => {
      throw new BaronError('Storage', 'Cannot save the server registry.', String(err), { cause: err });
    });
  }

  private async moveAside(): Promise<string> {
    const target = `${this.filePath}.corrupt-${this.now().toISOString().replace(/[:.]/g, '-')}`;
    await fs.rename(this.filePath, target);
    return target;
  }

  private assertLoaded(): void {
    if (!this.loaded) {
      throw new BaronError('Internal', 'Server store used before load().');
    }
  }
}

function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

/**
 * Migrations. Returns undefined for unrecognised shapes.
 *  v0 = bare array of servers (pre-release format)
 *  v1 = Phase 1 (pinned host keys had no public key blob)
 *  v2 = current; pinned keys carry the public key. v0/v1 pins are dropped by sanitizeRecord (re-verification needed).
 */
export function migrate(data: unknown): { file: ServersFile; fromVersion: number } | undefined {
  if (Array.isArray(data)) {
    return { file: { schemaVersion: 2, servers: data as ServerRecord[] }, fromVersion: 0 };
  }
  if (data && typeof data === 'object') {
    const obj = data as { schemaVersion?: unknown; servers?: unknown };
    if ((obj.schemaVersion === 1 || obj.schemaVersion === 2) && Array.isArray(obj.servers)) {
      return { file: { schemaVersion: 2, servers: obj.servers as ServerRecord[] }, fromVersion: obj.schemaVersion };
    }
  }
  return undefined;
}

/** Validate and whitelist a persisted record. Returns undefined if unusable. */
export function sanitizeRecord(entry: unknown): ServerRecord | undefined {
  if (!entry || typeof entry !== 'object') {
    return undefined;
  }
  const e = entry as Record<string, unknown>;
  if (typeof e.id !== 'string' || !e.id) {
    return undefined;
  }
  try {
    const valid = validateServerInput({
      name: String(e.name ?? ''),
      host: String(e.host ?? ''),
      port: Number(e.port ?? 22),
      username: String(e.username ?? ''),
      identityFile: typeof e.identityFile === 'string' ? e.identityFile : undefined,
      useAgent: typeof e.useAgent === 'boolean' ? e.useAgent : true,
      sshConfigAlias: typeof e.sshConfigAlias === 'string' ? e.sshConfigAlias : undefined,
      environment: isEnvironment(e.environment) ? e.environment : 'production',
      testTarget: e.testTarget === true,
      tags: Array.isArray(e.tags) ? e.tags.filter((t): t is string => typeof t === 'string') : [],
    });
    const hostKey = sanitizeHostKey(e.hostKey);
    const rec: ServerRecord = {
      id: e.id,
      ...valid,
      ...(hostKey ? { hostKey } : {}),
      ...(e.role === 'backup' ? { role: 'backup' as const } : {}),
      status: hostKey && e.status === 'verified' ? 'verified' : 'unverified',
      createdAt: typeof e.createdAt === 'string' ? e.createdAt : new Date(0).toISOString(),
      updatedAt: typeof e.updatedAt === 'string' ? e.updatedAt : new Date(0).toISOString(),
    };
    // Final whitelist guard.
    for (const k of Object.keys(rec)) {
      if (!(SERVER_RECORD_KEYS as readonly string[]).includes(k)) {
        delete (rec as unknown as Record<string, unknown>)[k];
      }
    }
    return rec;
  } catch {
    return undefined;
  }
}

/** A pin is only accepted if the stored fingerprint matches the public key it claims to describe. */
export function sanitizeHostKey(v: unknown): PinnedHostKey | undefined {
  if (!v || typeof v !== 'object') {
    return undefined;
  }
  const h = v as Record<string, unknown>;
  if (
    typeof h.algorithm !== 'string' ||
    !isHostKeyType(h.algorithm) ||
    typeof h.publicKey !== 'string' ||
    typeof h.sha256 !== 'string' ||
    !(h.method === 'manual' || h.method === 'sshfp' || h.method === 'tofu') ||
    typeof h.verifiedAt !== 'string'
  ) {
    return undefined;
  }
  try {
    if (blobKeyType(h.publicKey) !== h.algorithm || fingerprintSha256(h.publicKey) !== h.sha256) {
      return undefined;
    }
  } catch {
    return undefined;
  }
  return { algorithm: h.algorithm, publicKey: h.publicKey, sha256: h.sha256, method: h.method, verifiedAt: h.verifiedAt };
}
