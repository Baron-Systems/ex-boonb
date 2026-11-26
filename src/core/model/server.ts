/**
 * Server registry model (schema v1). Contains connection metadata only — never secrets.
 * Secrets (key passphrases, deploy keys, tokens) live in VS Code SecretStorage, keyed by server id.
 */
export type ServerEnvironment = 'production' | 'staging' | 'test';

export type HostKeyMethod = 'manual' | 'sshfp' | 'tofu';

export interface PinnedHostKey {
  /** Key type, e.g. "ssh-ed25519" */
  algorithm: string;
  /** Base64 public key blob (public data, needed to write Baron's known_hosts). */
  publicKey: string;
  /** "SHA256:<base64>" as printed by ssh-keygen -lf; always recomputed from publicKey on load. */
  sha256: string;
  method: HostKeyMethod;
  /** ISO timestamp */
  verifiedAt: string;
}

/**
 * Connection status as known locally. Phase 1 only ever produces 'unverified';
 * 'verified' requires a pinned host key (Phase 2).
 */
export type ServerStatus = 'unverified' | 'verified';

export interface ServerRecord {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  /** Path to the private key file. The key content is never read or stored by Baron. */
  identityFile?: string;
  /** Use the running ssh-agent for authentication. */
  useAgent: boolean;
  /** Optional Host alias from ~/.ssh/config; when set, ssh resolves options from it (Phase 2). */
  sshConfigAlias?: string;
  environment: ServerEnvironment;
  /** Only test targets may be used by integration tests that touch a server. Never true for production. */
  testTarget: boolean;
  tags: string[];
  hostKey?: PinnedHostKey;
  /** Phase 9: 'backup' = a backup server (offsite backups of the site servers); absent = a server for sites. */
  role?: 'backup';
  status: ServerStatus;
  createdAt: string;
  updatedAt: string;
}

/** Fields the user supplies when adding or editing a server. */
export interface ServerInput {
  name: string;
  host: string;
  port: number;
  username: string;
  identityFile?: string;
  useAgent: boolean;
  sshConfigAlias?: string;
  environment: ServerEnvironment;
  testTarget: boolean;
  tags: string[];
}

export const SERVER_ENVIRONMENTS: readonly ServerEnvironment[] = ['production', 'staging', 'test'];

/** Whitelist of persisted keys — anything else found in a file is dropped on load. */
export const SERVER_RECORD_KEYS: readonly (keyof ServerRecord)[] = [
  'id',
  'name',
  'host',
  'port',
  'username',
  'identityFile',
  'useAgent',
  'sshConfigAlias',
  'environment',
  'testTarget',
  'tags',
  'hostKey',
  'role',
  'status',
  'createdAt',
  'updatedAt',
];
