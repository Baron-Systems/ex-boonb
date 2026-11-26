import { BaronError } from '../errors';
import { Redactor } from '../redactor';

/** Subset of vscode.SecretStorage used by Baron (keeps this module testable without VS Code). */
export interface SecretBackend {
  get(key: string): Thenable<string | undefined>;
  store(key: string, value: string): Thenable<void>;
  delete(key: string): Thenable<void>;
}

/** Kinds of per-server secrets Baron may store. Phase 1 only provides the storage; consumers arrive later. */
export type ServerSecretKind = 'keyPassphrase' | 'sudoPassword' | 'deployKey' | 'dnsApiToken' | 'approvalKey' | 'vaultKey';

/** vaultKey (Phase 9): the encryption key of the offsite backups kept on this BACKUP server (it never reaches that server). */
export const SERVER_SECRET_KINDS: readonly ServerSecretKind[] = ['keyPassphrase', 'sudoPassword', 'deployKey', 'dnsApiToken', 'approvalKey', 'vaultKey'];

const PREFIX = 'baron.server';
const ID_RE = /^[A-Za-z0-9-]{1,64}$/;

/**
 * Namespaced wrapper over VS Code SecretStorage (OS keychain / libsecret).
 * Every value read or written is registered with the Redactor so it can never appear in logs.
 */
export class Secrets {
  constructor(
    private readonly backend: SecretBackend,
    private readonly redactor: Redactor,
  ) {}

  static key(serverId: string, kind: ServerSecretKind): string {
    if (!ID_RE.test(serverId)) {
      throw new BaronError('Validation', 'Invalid server id for secret storage.');
    }
    if (!SERVER_SECRET_KINDS.includes(kind)) {
      throw new BaronError('Validation', `Unknown secret kind "${kind}".`);
    }
    return `${PREFIX}.${serverId}.${kind}`;
  }

  async get(serverId: string, kind: ServerSecretKind): Promise<string | undefined> {
    const v = await this.backend.get(Secrets.key(serverId, kind));
    this.redactor.addSecret(v);
    return v;
  }

  async has(serverId: string, kind: ServerSecretKind): Promise<boolean> {
    return (await this.backend.get(Secrets.key(serverId, kind))) !== undefined;
  }

  async set(serverId: string, kind: ServerSecretKind, value: string): Promise<void> {
    if (!value) {
      throw new BaronError('Validation', 'Secret value must not be empty.');
    }
    this.redactor.addSecret(value);
    await this.backend.store(Secrets.key(serverId, kind), value);
  }

  async delete(serverId: string, kind: ServerSecretKind): Promise<void> {
    await this.backend.delete(Secrets.key(serverId, kind));
  }

  /** Account-wide secrets (not tied to one server). */
  static readonly CLOUDFLARE_TOKEN = 'baron.cloudflare.apiToken';

  async getGlobal(key: typeof Secrets.CLOUDFLARE_TOKEN): Promise<string | undefined> {
    const v = await this.backend.get(key);
    this.redactor.addSecret(v);
    return v;
  }

  async setGlobal(key: typeof Secrets.CLOUDFLARE_TOKEN, value: string): Promise<void> {
    if (!value) {
      throw new BaronError('Validation', 'Secret value must not be empty.');
    }
    this.redactor.addSecret(value);
    await this.backend.store(key, value);
  }

  async deleteGlobal(key: typeof Secrets.CLOUDFLARE_TOKEN): Promise<void> {
    await this.backend.delete(key);
  }

  /** Remove every secret belonging to a server (used when the server is removed). */
  async deleteAllForServer(serverId: string): Promise<void> {
    for (const kind of SERVER_SECRET_KINDS) {
      await this.backend.delete(Secrets.key(serverId, kind));
    }
  }
}
