import { randomBytes } from 'node:crypto';
import { promises as fs } from 'node:fs';
import * as path from 'node:path';
import { BaronError } from '../core/errors';
import { APP_ID_RE, APP_KEYS, AppDefinition, AppInput, AppKey, AppValidationError, DEFAULT_VARIANT, validateAppInput } from './model';

export const APPS_FILE = 'apps.json';
export const EXPORT_FORMAT = 'baron-applications';

/** v1: one entry per package name. v2: adds `variant`; (name, variant) unique. v1 files migrate with variant "Default". */
interface AppsFile {
  schemaVersion: 2;
  apps: AppDefinition[];
}
export const APPS_SCHEMA = 2;

export interface ImportReport {
  added: string[];
  skipped: { name: string; reason: string }[];
}

/** Ids double as deploy-key file names on servers, so they are lowercase, filesystem-safe and random. */
export function newAppId(): string {
  return `app-${randomBytes(8).toString('hex')}`;
}

/**
 * Local Applications registry (globalStorage/apps.json). Same guarantees as the server registry: atomic writes, 0600,
 * whitelisted fields, corrupt file moved aside (never deleted), serialised writes. Never holds secrets.
 */
export class AppStore {
  private apps: AppDefinition[] = [];
  private loaded = false;
  private chain: Promise<void> = Promise.resolve();
  private readonly listeners = new Set<() => void>();

  constructor(
    private readonly dir: string,
    private readonly now: () => Date = () => new Date(),
    private readonly newId: () => string = newAppId,
  ) {}

  get filePath(): string {
    return path.join(this.dir, APPS_FILE);
  }

  onDidChange(l: () => void): { dispose(): void } {
    this.listeners.add(l);
    return { dispose: () => this.listeners.delete(l) };
  }

  async load(): Promise<{ recoveredFrom?: string; dropped: number; migratedFrom?: number }> {
    await fs.mkdir(this.dir, { recursive: true });
    let raw: string;
    try {
      raw = await fs.readFile(this.filePath, 'utf8');
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') {
        this.apps = [];
        this.loaded = true;
        return { dropped: 0 };
      }
      throw new BaronError('Storage', 'Cannot read the applications registry.', String(e));
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = undefined;
    }
    const file = parsed as { schemaVersion?: number; apps?: unknown[] } | undefined;
    if (!file || (file.schemaVersion !== 1 && file.schemaVersion !== 2) || !Array.isArray(file.apps)) {
      const target = `${this.filePath}.corrupt-${this.now().toISOString().replace(/[:.]/g, '-')}`;
      await fs.rename(this.filePath, target);
      this.apps = [];
      this.loaded = true;
      return { recoveredFrom: target, dropped: 0 };
    }
    const clean: AppDefinition[] = [];
    let dropped = 0;
    const migratedFrom = file.schemaVersion === 1 ? 1 : undefined;
    for (const raw of file.apps) {
      const a = migratedFrom && raw && typeof raw === 'object' ? { variant: DEFAULT_VARIANT, ...(raw as object) } : raw;
      const s = sanitize(a, clean);
      if (s && !clean.some((c) => c.id === s.id)) {
        clean.push(s);
      } else {
        dropped++;
      }
    }
    this.apps = clean;
    this.loaded = true;
    if (dropped || migratedFrom) {
      await this.persist();
    }
    return { dropped, ...(migratedFrom ? { migratedFrom } : {}) };
  }

  list(): AppDefinition[] {
    this.assertLoaded();
    return this.apps.map((a) => ({ ...a })).sort((a, b) => a.name.localeCompare(b.name) || a.variant.localeCompare(b.variant));
  }

  get(id: string): AppDefinition | undefined {
    this.assertLoaded();
    const a = this.apps.find((x) => x.id === id);
    return a ? { ...a } : undefined;
  }

  require(id: string): AppDefinition {
    const a = this.get(id);
    if (!a) {
      throw new BaronError('NotFound', 'Application not found in the registry.');
    }
    return a;
  }

  async add(input: AppInput): Promise<AppDefinition> {
    this.assertLoaded();
    const v = this.validate(input, this.keys());
    const ts = this.now().toISOString();
    const rec: AppDefinition = { id: this.newId(), ...v, createdAt: ts, updatedAt: ts };
    this.apps.push(rec);
    await this.commit();
    return { ...rec };
  }

  /** Editing the registry never touches Framework Profiles saved on servers (they keep their own snapshot). */
  async update(id: string, input: AppInput): Promise<AppDefinition> {
    this.assertLoaded();
    const i = this.apps.findIndex((a) => a.id === id);
    if (i < 0) {
      throw new BaronError('NotFound', 'Application not found in the registry.');
    }
    const v = this.validate(input, this.keys(id));
    this.apps[i] = { id, ...v, createdAt: this.apps[i].createdAt, updatedAt: this.now().toISOString() };
    await this.commit();
    return { ...this.apps[i] };
  }

  /** Removes only the local registry entry. Deploy keys on servers and saved profiles are not touched. */
  async remove(id: string): Promise<AppDefinition> {
    this.assertLoaded();
    const i = this.apps.findIndex((a) => a.id === id);
    if (i < 0) {
      throw new BaronError('NotFound', 'Application not found in the registry.');
    }
    const [removed] = this.apps.splice(i, 1);
    await this.commit();
    return removed;
  }

  exportJson(): string {
    this.assertLoaded();
    return JSON.stringify({ format: EXPORT_FORMAT, version: 2, exportedAt: this.now().toISOString(), apps: this.list() }, null, 2) + '\n';
  }

  /** Validates every entry; never overwrites an existing app with the same name; keeps ids when they do not clash. */
  async importJson(text: string): Promise<ImportReport> {
    this.assertLoaded();
    let doc: { format?: unknown; version?: unknown; apps?: unknown };
    try {
      doc = JSON.parse(text) as typeof doc;
    } catch {
      throw new BaronError('Validation', 'The file is not valid JSON.');
    }
    if (doc.format !== EXPORT_FORMAT || (doc.version !== 1 && doc.version !== 2) || !Array.isArray(doc.apps)) {
      throw new BaronError('Validation', 'Not a Baron applications export (format/version).');
    }
    const report: ImportReport = { added: [], skipped: [] };
    for (const r0 of doc.apps as Record<string, unknown>[]) {
      const raw = doc.version === 1 ? { variant: DEFAULT_VARIANT, ...r0 } : r0;
      const name = typeof raw?.name === 'string' ? raw.name : '?';
      const variant = typeof raw?.variant === 'string' ? raw.variant : '?';
      if (this.apps.some((a) => a.name === name && a.variant.toLowerCase() === variant.toLowerCase())) {
        report.skipped.push({ name: `${name} — ${variant}`, reason: 'this application variant already exists (not overwritten)' });
        continue;
      }
      try {
        const v = validateAppInput(raw as unknown as AppInput, this.keys());
        const id = typeof raw.id === 'string' && APP_ID_RE.test(raw.id) && !this.apps.some((a) => a.id === raw.id) ? raw.id : this.newId();
        const ts = this.now().toISOString();
        this.apps.push({ id, ...v, createdAt: ts, updatedAt: ts });
        report.added.push(`${v.name} — ${v.variant}`);
      } catch (e) {
        report.skipped.push({ name: `${name} — ${variant}`, reason: e instanceof Error ? e.message : String(e) });
      }
    }
    if (report.added.length) {
      await this.commit();
    }
    return report;
  }

  private keys(exceptId?: string): AppKey[] {
    return this.apps.filter((a) => a.id !== exceptId).map((a) => ({ name: a.name, variant: a.variant }));
  }

  private validate(input: AppInput, existing: AppKey[]): AppInput {
    try {
      return validateAppInput(input, existing);
    } catch (e) {
      if (e instanceof AppValidationError) {
        throw new BaronError('Validation', e.message);
      }
      throw e;
    }
  }

  private async commit(): Promise<void> {
    await this.persist();
    this.listeners.forEach((l) => {
      try {
        l();
      } catch {
        /* ignore */
      }
    });
  }

  private persist(): Promise<void> {
    const snapshot: AppsFile = { schemaVersion: 2, apps: this.apps.map((a) => ({ ...a })) };
    const run = async () => {
      await fs.mkdir(this.dir, { recursive: true });
      const tmp = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
      await fs.writeFile(tmp, JSON.stringify(snapshot, null, 2) + '\n', { mode: 0o600 });
      await fs.rename(tmp, this.filePath);
      await fs.chmod(this.filePath, 0o600).catch(() => undefined);
    };
    this.chain = this.chain.then(run, run);
    return this.chain.catch((e) => {
      throw new BaronError('Storage', 'Cannot save the applications registry.', String(e));
    });
  }

  private assertLoaded(): void {
    if (!this.loaded) {
      throw new BaronError('Internal', 'Application store used before load().');
    }
  }
}

function sanitize(raw: unknown, existing: AppKey[]): AppDefinition | undefined {
  if (!raw || typeof raw !== 'object') {
    return undefined;
  }
  const r = raw as Record<string, unknown>;
  if (typeof r.id !== 'string' || !APP_ID_RE.test(r.id)) {
    return undefined;
  }
  try {
    const v = validateAppInput(r as unknown as AppInput, existing.map((e) => ({ name: e.name, variant: e.variant })));
    const rec: AppDefinition = {
      id: r.id,
      ...v,
      createdAt: typeof r.createdAt === 'string' ? r.createdAt : new Date(0).toISOString(),
      updatedAt: typeof r.updatedAt === 'string' ? r.updatedAt : new Date(0).toISOString(),
    };
    for (const k of Object.keys(rec)) {
      if (!(APP_KEYS as readonly string[]).includes(k)) {
        delete (rec as unknown as Record<string, unknown>)[k];
      }
    }
    return rec;
  } catch {
    return undefined;
  }
}
