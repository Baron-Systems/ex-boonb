import { Secrets } from '../core/config/secrets';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { ServerRecord } from '../core/model/server';
import { Prompter, required } from '../ui/prompter';
import { runServerForm } from '../ui/serverForm';
import { ActiveServer } from '../ui/statusBar';
import { ServerNode } from '../ui/tree/nodes';

export interface ServerCommandDeps {
  store: ServerStore;
  secrets: Secrets;
  logger: Logger;
  activeServer: ActiveServer;
  prompter: () => Prompter;
  /** Hooks so other services drop state tied to a server (connections, preflight cache). */
  lifecycle?: {
    removed(serverId: string): Promise<void>;
    endpointChanged(serverId: string): Promise<void>;
  };
}

/** Accepts a tree node, a server id, or nothing (then asks). */
export async function resolveServer(deps: ServerCommandDeps, arg: unknown, purpose: string): Promise<ServerRecord> {
  if (arg instanceof ServerNode) {
    return deps.store.require(arg.server.id);
  }
  if (typeof arg === 'string') {
    return deps.store.require(arg);
  }
  if (arg && typeof arg === 'object' && 'server' in arg) {
    const id = (arg as { server?: { id?: unknown } }).server?.id;
    if (typeof id === 'string') {
      return deps.store.require(id);
    }
  }
  const servers = deps.store.list();
  if (!servers.length) {
    throw new BaronError('NotFound', 'No servers registered. Use "Baron: Add Server" first.');
  }
  const id = required(
    await deps.prompter().pick(
      servers.map((s) => ({
        label: s.name,
        description: `${s.username}@${s.host}:${s.port}`,
        detail: s.environment,
        value: s.id,
      })),
      { title: purpose, placeHolder: 'Select a server', activeValue: deps.activeServer.id },
    ),
  );
  return deps.store.require(id);
}

export async function addServer(deps: ServerCommandDeps): Promise<ServerRecord> {
  const input = await runServerForm(deps.prompter(), deps.store.list().map((s) => s.name));
  const rec = await deps.store.add(input);
  deps.logger.info(`server added: "${rec.name}" (${rec.id}) ${rec.username}@${rec.host}:${rec.port} env=${rec.environment}`);
  if (!deps.activeServer.id) {
    await deps.activeServer.set(rec.id);
  }
  deps.prompter().info(`Server "${rec.name}" added. Verify its host key before connecting ("Baron: Verify Host Key").`);
  return rec;
}

export async function editServer(deps: ServerCommandDeps, arg: unknown): Promise<ServerRecord> {
  const current = await resolveServer(deps, arg, 'Edit Server');
  const input = await runServerForm(deps.prompter(), deps.store.list().map((s) => s.name), current);
  const endpointChanged =
    current.host !== input.host.trim().replace(/\.$/, '') ||
    current.port !== Number(input.port) ||
    (current.sshConfigAlias ?? '') !== (input.sshConfigAlias?.trim() ?? '') ||
    current.username !== input.username.trim();
  if (endpointChanged) {
    // Close the shared connection while the old endpoint is still known (its socket name depends on it).
    await deps.lifecycle?.endpointChanged(current.id);
  }
  const updated = await deps.store.update(current.id, input);
  if (current.hostKey && !updated.hostKey) {
    deps.logger.warn(`server "${updated.name}": endpoint changed, pinned host key cleared — re-verification required`);
    deps.prompter().info(`Endpoint of "${updated.name}" changed. Its host key must be verified again before use.`);
  }
  deps.logger.info(`server updated: "${updated.name}" (${updated.id})`);
  await deps.activeServer.reconcile();
  return updated;
}

export async function removeServer(deps: ServerCommandDeps, arg: unknown): Promise<ServerRecord | undefined> {
  const server = await resolveServer(deps, arg, 'Remove Server');
  const ok = await deps.prompter().confirm(
    `Remove server "${server.name}" from Baron?`,
    `${server.username}@${server.host}:${server.port} (${server.environment})\n\n` +
      'This deletes only the local registration and any secrets Baron stored for it in the OS keychain. ' +
      'Nothing on the server is changed.',
    'Remove',
  );
  if (!ok) {
    deps.logger.info(`remove server "${server.name}" cancelled by user`);
    return undefined;
  }
  await deps.lifecycle?.removed(server.id);
  await deps.store.remove(server.id);
  await deps.secrets.deleteAllForServer(server.id);
  await deps.activeServer.reconcile();
  deps.logger.info(`server removed: "${server.name}" (${server.id}); stored secrets deleted`);
  return server;
}

export async function selectActiveServer(deps: ServerCommandDeps): Promise<string | undefined> {
  if (!deps.store.list().length) {
    return (await addServer(deps)).id;
  }
  const server = await resolveServer(deps, undefined, 'Select Active Server');
  await deps.activeServer.set(server.id);
  deps.logger.info(`active server: "${server.name}"`);
  return server.id;
}
