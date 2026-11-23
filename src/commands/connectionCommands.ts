import { Logger } from '../core/logger';
import { ServerRecord } from '../core/model/server';
import { PreflightService } from '../preflight/PreflightService';
import { PreflightReport } from '../preflight/types';
import { ConnectionManager, TestResult } from '../transport/ConnectionManager';
import { HostKeyService } from '../transport/HostKeyService';
import { ProcessRunner } from '../transport/ssh/process';
import { runHostKeyFlow } from '../ui/hostKeyFlow';
import { DEFAULT_SSH_CONFIG, runImportFlow } from '../ui/importFlow';
import { PreflightPanels } from '../ui/webview/PreflightPanels';
import { resolveServer, ServerCommandDeps } from './serverCommands';

export interface ConnectionCommandDeps extends ServerCommandDeps {
  connections: ConnectionManager;
  hostKeys: HostKeyService;
  preflight: PreflightService;
  panels: PreflightPanels;
  runner: ProcessRunner;
  sshPath: () => string;
  logger: Logger;
}

/** Ensure the host key is pinned; offers verification if not. Returns the verified record. */
async function ensureVerified(deps: ConnectionCommandDeps, server: ServerRecord): Promise<ServerRecord> {
  if (server.status === 'verified' && server.hostKey) {
    return server;
  }
  deps.prompter().info(`The host key of "${server.name}" must be verified first.`);
  return runHostKeyFlow(deps.prompter(), deps.hostKeys, deps.logger, server);
}

export async function verifyHostKey(deps: ConnectionCommandDeps, arg: unknown): Promise<ServerRecord> {
  const server = await resolveServer(deps, arg, 'Verify Host Key');
  const before = server.hostKey?.publicKey;
  const updated = await runHostKeyFlow(deps.prompter(), deps.hostKeys, deps.logger, server);
  if (updated.hostKey?.publicKey !== before) {
    // A new pin invalidates any shared connection and cached inspection of the old endpoint key.
    await deps.connections.disconnect(updated.id);
  }
  await deps.connections.syncKnownHosts();
  return updated;
}

export async function connect(deps: ConnectionCommandDeps, arg: unknown): Promise<TestResult> {
  const server = await ensureVerified(deps, await resolveServer(deps, arg, 'Connect'));
  await deps.connections.syncKnownHosts();
  const r = await deps.prompter().progress(`Baron: connecting to ${server.name}…`, (token) => deps.connections.connect(server.id, token));
  deps.prompter().info(`Connected to "${server.name}" as ${r.remoteUser}@${r.remoteHostname} (${r.remoteArch}, ${r.latencyMs}ms).`);
  return r;
}

export async function testConnection(deps: ConnectionCommandDeps, arg: unknown): Promise<TestResult> {
  const server = await ensureVerified(deps, await resolveServer(deps, arg, 'Test Connection'));
  await deps.connections.syncKnownHosts();
  const r = await deps.prompter().progress(`Baron: testing ${server.name}…`, (token) => deps.connections.test(server.id, token));
  deps.prompter().info(`"${server.name}" OK — ${r.remoteUser}@${r.remoteHostname} (${r.remoteArch}), round trip ${r.latencyMs}ms.`);
  return r;
}

export async function disconnect(deps: ConnectionCommandDeps, arg: unknown): Promise<void> {
  const server = await resolveServer(deps, arg, 'Disconnect');
  await deps.connections.disconnect(server.id);
}

export async function runPreflight(deps: ConnectionCommandDeps, arg: unknown): Promise<PreflightReport> {
  const server = await ensureVerified(deps, await resolveServer(deps, arg, 'Run Preflight'));
  await deps.connections.syncKnownHosts();
  const report = await deps.prompter().progress(`Baron: inspecting ${server.name} (read-only)…`, (token) => deps.preflight.run(server.id, token));
  deps.panels.show(server.id);
  return report;
}

export async function showPreflightReport(deps: ConnectionCommandDeps, arg: unknown): Promise<boolean> {
  const server = await resolveServer(deps, arg, 'Show Preflight Report');
  if (deps.panels.show(server.id)) {
    return true;
  }
  deps.prompter().info(`No preflight report for "${server.name}" yet. Run "Baron: Run Preflight".`);
  return false;
}

export async function importSshConfig(deps: ConnectionCommandDeps, arg: unknown): Promise<ServerRecord[]> {
  const configPath =
    arg && typeof arg === 'object' && typeof (arg as { configPath?: unknown }).configPath === 'string'
      ? (arg as { configPath: string }).configPath
      : DEFAULT_SSH_CONFIG;
  const added = await runImportFlow(deps.prompter(), deps.store, deps.runner, deps.sshPath(), deps.logger, configPath);
  if (added.length && !deps.activeServer.id) {
    await deps.activeServer.set(added[0].id);
  }
  return added;
}
