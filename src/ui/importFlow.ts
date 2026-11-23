import * as os from 'node:os';
import * as path from 'node:path';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { ServerEnvironment, ServerRecord } from '../core/model/server';
import { checkHost, checkIdentityFile, checkPort, checkUsername } from '../core/validation';
import { ProcessRunner } from '../transport/ssh/process';
import { parseSshG, readSshConfigHosts, SshConfigHost } from '../transport/ssh/sshConfig';
import { resolveArgs } from '../transport/ssh/sshArgs';
import { Prompter, required } from './prompter';

export const DEFAULT_SSH_CONFIG = path.join(os.homedir(), '.ssh', 'config');

export interface ImportCandidate {
  alias: string;
  hostname: string;
  port: number;
  user: string;
  identityFile?: string;
  proxy?: string;
  problem?: string;
  alreadyRegistered?: string;
}

/** Resolve every concrete Host alias with `ssh -G` (no connection) and validate it. Pure apart from the runner. */
export async function buildCandidates(
  hosts: SshConfigHost[],
  runner: ProcessRunner,
  sshPath: string,
  configPath: string,
  existing: ServerRecord[],
): Promise<ImportCandidate[]> {
  const out: ImportCandidate[] = [];
  for (const h of hosts) {
    if (h.duplicate) {
      continue; // ssh merges duplicate blocks; the first declaration represents the alias
    }
    const c: ImportCandidate = { alias: h.alias, hostname: '', port: 22, user: '' };
    try {
      const args = configPath === DEFAULT_SSH_CONFIG ? resolveArgs(h.alias) : ['-F', configPath, ...resolveArgs(h.alias)];
      const r = await runner(sshPath, args, { timeoutMs: 5000 });
      if (r.code !== 0) {
        c.problem = `ssh -G failed: ${r.stderr.trim().split('\n').pop() ?? ''}`;
      } else {
        const g = parseSshG(r.stdout);
        c.hostname = g.hostname;
        c.port = g.port;
        c.user = g.user;
        const explicitKey = h.explicit.identityfile;
        // Keys with %-tokens or relative paths are left to ssh (via the alias) instead of being stored.
        if (explicitKey && explicitKey !== 'none' && !explicitKey.includes('%') && !checkIdentityFile(explicitKey)) {
          c.identityFile = explicitKey;
        }
        if (g.proxyJump || g.proxyCommand) {
          c.proxy = g.proxyJump ? `ProxyJump ${g.proxyJump}` : 'ProxyCommand';
        }
        c.problem = checkHost(c.hostname) ?? checkPort(c.port) ?? checkUsername(c.user);
      }
    } catch (err) {
      c.problem = err instanceof Error ? err.message : String(err);
    }
    const dup = existing.find(
      (s) =>
        (s.sshConfigAlias && s.sshConfigAlias === c.alias) ||
        (s.host === c.hostname && s.port === c.port && s.username === c.user),
    );
    if (dup) {
      c.alreadyRegistered = dup.name;
    }
    out.push(c);
  }
  return out;
}

function uniqueName(base: string, taken: Set<string>): string {
  let name = base.slice(0, 60);
  for (let i = 2; taken.has(name.toLowerCase()); i++) {
    name = `${base.slice(0, 55)} (${i})`;
  }
  taken.add(name.toLowerCase());
  return name;
}

export async function runImportFlow(
  prompter: Prompter,
  store: ServerStore,
  runner: ProcessRunner,
  sshPath: string,
  logger: Logger,
  configPath = DEFAULT_SSH_CONFIG,
): Promise<ServerRecord[]> {
  const hosts = await readSshConfigHosts(configPath);
  if (!hosts.length) {
    throw new BaronError('NotFound', `No concrete Host entries found in ${configPath}.`);
  }
  const candidates = await buildCandidates(hosts, runner, sshPath, configPath, store.list());
  const invalid = candidates.filter((c) => c.problem);
  const already = candidates.filter((c) => !c.problem && c.alreadyRegistered);
  const importable = candidates.filter((c) => !c.problem && !c.alreadyRegistered);

  for (const c of invalid) {
    logger.warn(`ssh config entry "${c.alias}" skipped: ${c.problem}`);
  }
  if (invalid.length) {
    prompter.warn(`${invalid.length} ssh config entr${invalid.length === 1 ? 'y was' : 'ies were'} skipped as invalid: ${invalid.map((c) => c.alias).join(', ')}. See Baron logs.`);
  }
  if (!importable.length) {
    prompter.info(already.length ? 'All valid ssh config entries are already registered.' : 'Nothing to import.');
    return [];
  }

  const selected = required(
    await prompter.pickMany(
      importable.map((c) => ({
        label: c.alias,
        description: `${c.user}@${c.hostname}:${c.port}`,
        detail: [c.identityFile ? `key ${c.identityFile}` : 'ssh-agent', c.proxy].filter(Boolean).join(' · '),
        value: c,
      })),
      { title: 'Import servers from ssh config', placeHolder: `${importable.length} importable, ${already.length} already registered, ${invalid.length} invalid` },
    ),
  );
  if (!selected.length) {
    return [];
  }

  const environment = required(
    await prompter.pick<ServerEnvironment>(
      [
        { label: 'production', detail: 'Recommended default for imported servers.', value: 'production' },
        { label: 'staging', value: 'staging' },
        { label: 'test', value: 'test' },
      ],
      { title: 'Environment for the imported servers', activeValue: 'production' },
    ),
  );

  const taken = new Set(store.list().map((s) => s.name.toLowerCase()));
  const added: ServerRecord[] = [];
  for (const c of selected) {
    const rec = await store.add({
      name: uniqueName(c.alias, taken),
      host: c.hostname,
      port: c.port,
      username: c.user,
      ...(c.identityFile ? { identityFile: c.identityFile } : {}),
      useAgent: true,
      // Keep the alias only when it resolves from the default config (ssh reads ~/.ssh/config on every connection).
      ...(configPath === DEFAULT_SSH_CONFIG ? { sshConfigAlias: c.alias } : {}),
      environment,
      testTarget: false,
      tags: ['imported'],
    });
    added.push(rec);
    logger.info(`imported "${rec.name}" from ssh config (${rec.username}@${rec.host}:${rec.port}) — host key unverified`);
  }
  prompter.info(`Imported ${added.length} server(s). Verify each host key before connecting.`);
  return added;
}
