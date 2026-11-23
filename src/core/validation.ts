import * as net from 'node:net';
import { SERVER_ENVIRONMENTS, ServerEnvironment, ServerInput } from './model/server';
import { validationError } from './errors';

/**
 * Pure validators. Each `check*` returns an error message or undefined (shape used by vscode InputBox
 * `validateInput`). `validateServerInput` throws a BaronError('Validation') with all problems listed.
 */

const HOSTNAME_LABEL = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$/;
const USERNAME = /^[a-z_][a-z0-9_.-]{0,31}$/;
const ALIAS = /^[A-Za-z0-9._-]{1,128}$/;
const TAG = /^[A-Za-z0-9._-]{1,32}$/;
const NAME_MAX = 64;

export function checkName(value: string, existingNames: readonly string[] = []): string | undefined {
  const v = value.trim();
  if (!v) {
    return 'Name is required.';
  }
  if (v.length > NAME_MAX) {
    return `Name must be at most ${NAME_MAX} characters.`;
  }
  if ([...v].some((ch) => ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f)) {
    return 'Name must not contain control characters.';
  }
  if (existingNames.some((n) => n.toLowerCase() === v.toLowerCase())) {
    return `A server named "${v}" already exists.`;
  }
  return undefined;
}

export function checkHost(value: string): string | undefined {
  const v = value.trim();
  if (!v) {
    return 'Host is required.';
  }
  if (net.isIP(v)) {
    return undefined;
  }
  // Bracketed IPv6 is not valid here; ssh takes the bare address.
  if (v.length > 253) {
    return 'Hostname is too long.';
  }
  const labels = v.replace(/\.$/, '').split('.');
  if (labels.every((l) => HOSTNAME_LABEL.test(l))) {
    // Reject things that look like a mistyped IPv4 (e.g. 1692.168.1.201, 192.168.1).
    if (labels.every((l) => /^\d+$/.test(l))) {
      return 'Not a valid IPv4 address.';
    }
    return undefined;
  }
  return 'Enter a valid hostname or IP address (no user@, port, or scheme).';
}

export function checkPort(value: string | number): string | undefined {
  const s = String(value).trim();
  if (!/^\d{1,5}$/.test(s)) {
    return 'Port must be a number.';
  }
  const n = Number(s);
  if (n < 1 || n > 65535) {
    return 'Port must be between 1 and 65535.';
  }
  return undefined;
}

export function checkUsername(value: string): string | undefined {
  const v = value.trim();
  if (!v) {
    return 'Username is required.';
  }
  if (!USERNAME.test(v)) {
    return 'Username must be a valid Linux user name (lowercase letters, digits, "_", ".", "-").';
  }
  return undefined;
}

/**
 * Identity file must be a *path*. Rejects pasted key material so a private key can never end up in servers.json.
 */
export function checkIdentityFile(value: string): string | undefined {
  const v = value.trim();
  if (!v) {
    return undefined; // optional (agent-only auth)
  }
  if (/-----BEGIN|PRIVATE KEY|^ssh-(rsa|ed25519|dss)\s|^ecdsa-sha2-/.test(v) || v.includes('\n')) {
    return 'Enter the path to the key file, not the key itself. Baron never stores key contents.';
  }
  if (!(v.startsWith('/') || v.startsWith('~/'))) {
    return 'Use an absolute path or one starting with ~/ (e.g. ~/.ssh/id_ed25519).';
  }
  if (v.endsWith('.pub')) {
    return 'This is a public key. Select the private key file (without .pub).';
  }
  return undefined;
}

export function checkAlias(value: string): string | undefined {
  const v = value.trim();
  if (!v) {
    return undefined;
  }
  return ALIAS.test(v) ? undefined : 'Alias may only contain letters, digits, ".", "_" and "-".';
}

export function parseTags(value: string): { tags: string[]; error?: string } {
  const tags = [...new Set(value.split(',').map((t) => t.trim()).filter(Boolean))];
  const bad = tags.find((t) => !TAG.test(t));
  if (bad) {
    return { tags, error: `Invalid tag "${bad}". Tags may contain letters, digits, ".", "_" and "-" (max 32).` };
  }
  if (tags.length > 20) {
    return { tags, error: 'At most 20 tags.' };
  }
  return { tags };
}

export function isEnvironment(v: unknown): v is ServerEnvironment {
  return typeof v === 'string' && (SERVER_ENVIRONMENTS as readonly string[]).includes(v);
}

/** Full validation of a server input. Returns a normalised copy. */
export function validateServerInput(input: ServerInput, existingNames: readonly string[] = []): ServerInput {
  const problems: string[] = [];
  const push = (m: string | undefined) => m && problems.push(m);

  push(checkName(input.name ?? '', existingNames));
  push(checkHost(input.host ?? ''));
  push(checkPort(input.port));
  push(checkUsername(input.username ?? ''));
  push(checkIdentityFile(input.identityFile ?? ''));
  push(checkAlias(input.sshConfigAlias ?? ''));
  if (!isEnvironment(input.environment)) {
    problems.push('Environment must be production, staging or test.');
  }
  if (typeof input.useAgent !== 'boolean') {
    problems.push('useAgent must be true or false.');
  }
  if (input.testTarget && input.environment === 'production') {
    problems.push('A production server cannot be marked as a test target.');
  }
  const tagCheck = parseTags((input.tags ?? []).join(','));
  push(tagCheck.error);
  if (!input.useAgent && !(input.identityFile ?? '').trim() && !(input.sshConfigAlias ?? '').trim()) {
    problems.push('Choose an authentication source: ssh-agent, an identity file, or an ssh config alias.');
  }

  if (problems.length) {
    throw validationError(problems.join(' '));
  }

  const identityFile = input.identityFile?.trim() || undefined;
  const sshConfigAlias = input.sshConfigAlias?.trim() || undefined;
  return {
    name: input.name.trim(),
    host: input.host.trim().replace(/\.$/, ''),
    port: Number(input.port),
    username: input.username.trim(),
    ...(identityFile ? { identityFile } : {}),
    useAgent: input.useAgent,
    ...(sshConfigAlias ? { sshConfigAlias } : {}),
    environment: input.environment,
    testTarget: Boolean(input.testTarget),
    tags: tagCheck.tags,
  };
}
