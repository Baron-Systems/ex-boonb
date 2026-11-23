import * as vscode from 'vscode';
import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import { BaronError } from '../core/errors';
import { ServerRecord } from '../core/model/server';
import { DockerService } from '../docker/DockerService';
import { runInstallFlow } from '../docker/installFlow';
import { JobMonitor } from '../jobs/JobMonitor';
import { LOG_SCHEME, LogManager } from '../logs/LogManager';
import { AuditLog, SafetyGate } from '../ops/safety';
import { containerTerminal, serverTerminal, TerminalSpec } from '../terminal/terminals';
import { HelperService } from '../helper/HelperService';
import { OP_H_EXEC_AUTHORIZE } from '../ops/catalog';
import { ConnectionManager } from '../transport/ConnectionManager';
import { DocProvider } from '../ui/docs';
import { required } from '../ui/prompter';
import { resolveServer, ServerCommandDeps } from './serverCommands';

export interface DockerCommandDeps extends ServerCommandDeps {
  connections: ConnectionManager;
  docker: DockerService;
  logs: LogManager;
  gate: SafetyGate;
  audit: AuditLog;
  jobs: JobMonitor;
  docs: DocProvider;
  jobOutput: vscode.OutputChannel;
  sshPath: () => string;
  helper: HelperService;
}

/** Accepts a tree node (has serverId + c/img/net/vol) or a plain object for tests/automation. */
interface Target {
  serverId: string;
  containerId?: string;
  imageId?: string;
  networkId?: string;
  volumeName?: string;
}

function target(arg: unknown): Target {
  const a = (arg ?? {}) as Record<string, unknown>;
  const serverId = typeof a.serverId === 'string' ? a.serverId : undefined;
  if (!serverId) {
    throw new BaronError('Validation', 'Run this command from an item in the Baron view.');
  }
  const pick = (o: unknown, k: string) => (o && typeof o === 'object' ? ((o as Record<string, unknown>)[k] as string | undefined) : undefined);
  return {
    serverId,
    containerId: (a.containerId as string | undefined) ?? pick(a.c, 'id'),
    imageId: (a.imageId as string | undefined) ?? pick(a.img, 'id'),
    networkId: (a.networkId as string | undefined) ?? pick(a.net, 'id'),
    volumeName: (a.volumeName as string | undefined) ?? pick(a.vol, 'name'),
  };
}

function need<T>(v: T | undefined, what: string): T {
  if (!v) {
    throw new BaronError('Validation', `No ${what} selected.`);
  }
  return v;
}

export async function refreshDocker(deps: DockerCommandDeps, arg: unknown): Promise<void> {
  const server = await resolveServer(deps, arg, 'Refresh Docker');
  const inv = await deps.prompter().progress(`Baron: reading Docker on ${server.name}…`, (t) => deps.docker.refresh(server.id, t));
  if (!inv.accessible) {
    deps.prompter().warn(`Docker on "${server.name}": ${inv.error}`);
  }
}

export async function toggleLive(deps: DockerCommandDeps, arg: unknown): Promise<boolean> {
  const server = await resolveServer(deps, arg, 'Live Docker updates');
  if (deps.docker.isLive(server.id)) {
    deps.docker.stopLive(server.id);
    return false;
  }
  const inv = await deps.docker.refresh(server.id);
  if (!inv.accessible) {
    throw new BaronError('Validation', `Docker is not accessible on "${server.name}": ${inv.error}`);
  }
  deps.docker.startLive(server.id);
  return true;
}

export async function containerAction(deps: DockerCommandDeps, arg: unknown, action: 'start' | 'stop' | 'restart' | 'rm'): Promise<void> {
  const t = target(arg);
  await deps.docker.containerAction(t.serverId, need(t.containerId, 'container'), action);
  deps.prompter().info(`Container ${action === 'rm' ? 'removed' : `${action}${action === 'stop' ? 'ped' : 'ed'}`}.`);
}

export async function removeResource(deps: DockerCommandDeps, arg: unknown, kind: 'image' | 'network' | 'volume'): Promise<void> {
  const t = target(arg);
  if (kind === 'image') {
    await deps.docker.removeImage(t.serverId, need(t.imageId, 'image'));
  } else if (kind === 'network') {
    await deps.docker.removeNetwork(t.serverId, need(t.networkId, 'network'));
  } else {
    await deps.docker.removeVolume(t.serverId, need(t.volumeName, 'volume'));
  }
  deps.prompter().info(`${kind[0].toUpperCase()}${kind.slice(1)} removed.`);
}

export interface LogArgs extends Target {
  tail?: string;
  since?: string;
  follow?: boolean;
}

export async function openLogs(deps: DockerCommandDeps, arg: unknown): Promise<vscode.Uri> {
  const t = target(arg);
  const a = (arg ?? {}) as LogArgs;
  const server = deps.store.require(t.serverId);
  if (!deps.docker.get(server.id)) {
    await deps.docker.refresh(server.id);
  }
  const c = deps.docker.findContainer(server.id, need(t.containerId, 'container'));
  const p = deps.prompter();
  const tail = a.tail ?? required(await p.pick([
    { label: 'Last 200 lines', value: '200' },
    { label: 'Last 1000 lines', value: '1000' },
    { label: 'Last 5000 lines', value: '5000' },
    { label: 'All', detail: 'Can be large', value: 'all' },
  ], { title: `Logs — ${c.name}` }));
  const since = a.since ?? required(await p.pick([
    { label: 'Any time', value: '' },
    { label: 'Last 15 minutes', value: '15m' },
    { label: 'Last hour', value: '1h' },
    { label: 'Last 24 hours', value: '24h' },
  ], { title: `Logs — ${c.name}: time range` }));
  const follow = a.follow ?? required(await p.pick([
    { label: 'Follow (live)', value: true },
    { label: 'Snapshot only', value: false },
  ], { title: `Logs — ${c.name}: mode` }));
  const doc = await deps.logs.open(server.id, server.name, c, { tail, since, follow });
  return doc.uri;
}

function logUri(arg: unknown): vscode.Uri {
  if (arg instanceof vscode.Uri && arg.scheme === LOG_SCHEME) {
    return arg;
  }
  const u = vscode.window.activeTextEditor?.document.uri;
  if (u?.scheme === LOG_SCHEME) {
    return u;
  }
  throw new BaronError('Validation', 'Open a Baron log view first.');
}

export async function filterLogs(deps: DockerCommandDeps, arg: unknown, value?: string): Promise<void> {
  const uri = logUri(arg);
  const v = value ?? (await deps.prompter().input({
    title: 'Filter log',
    prompt: 'Text (case-insensitive), !text to exclude, or /regex/i. Empty clears the filter.',
  }));
  if (v === undefined) {
    return;
  }
  deps.logs.setFilter(uri, v);
}

export function stopLogs(deps: DockerCommandDeps, arg: unknown): void {
  deps.logs.stop(logUri(arg));
}

export async function saveLogs(deps: DockerCommandDeps, arg: unknown, dest?: vscode.Uri): Promise<vscode.Uri | undefined> {
  const uri = logUri(arg);
  const target = dest ?? (await vscode.window.showSaveDialog({
    title: 'Save log',
    defaultUri: vscode.Uri.file(`${os.homedir()}/${uri.path.split('/').pop()}`),
    filters: { Log: ['log', 'txt'] },
  }));
  if (!target) {
    return undefined;
  }
  await fs.writeFile(target.fsPath, deps.logs.text(uri), { mode: 0o600 });
  deps.prompter().info(`Log saved to ${target.fsPath} (secrets masked).`);
  return target;
}

async function openTerminal(deps: DockerCommandDeps, server: ServerRecord, spec: TerminalSpec, preApproved = false): Promise<vscode.Terminal> {
  const production = server.environment === 'production';
  const ok = preApproved || await deps.prompter().confirm(
    `Open ${spec.scope}?`,
    [
      `Server: ${server.name} (${server.environment}) — ${server.username}@${server.host}:${server.port}`,
      `Scope: ${spec.scope}.`,
      '',
      'Commands you type in this terminal are NOT checked, previewed or confirmed by Baron.',
      'They run immediately with the permissions of that user/container and can change or delete data.',
      ...(production ? ['', 'This is a PRODUCTION server. Prefer Baron actions for routine work.'] : []),
    ].join('\n'),
    'Open terminal',
  );
  if (!ok) {
    throw new BaronError('Cancelled', 'Declined.');
  }
  await deps.connections.syncKnownHosts();
  await deps.audit.append({
    ts: new Date().toISOString(), serverId: server.id, server: server.name, environment: server.environment,
    op: 'terminal.open', risk: 'change', command: `ssh -t … ${spec.auditCommand ?? spec.shellArgs[spec.shellArgs.length - 1]}`, target: spec.scope, outcome: 'approved',
  });
  const term = vscode.window.createTerminal({
    name: spec.name,
    shellPath: deps.sshPath(),
    shellArgs: spec.shellArgs,
    iconPath: new vscode.ThemeIcon(production ? 'warning' : 'terminal'),
    ...(production ? { color: new vscode.ThemeColor('terminal.ansiRed') } : {}),
  });
  term.show();
  return term;
}

export async function serverShell(deps: DockerCommandDeps, arg: unknown): Promise<vscode.Terminal> {
  const s = await resolveServer(deps, arg, 'Open Server Terminal');
  const { server, paths, tuning } = deps.connections.assertUsable(s.id);
  return openTerminal(deps, server, serverTerminal(server, paths, tuning));
}

export async function containerShell(deps: DockerCommandDeps, arg: unknown): Promise<vscode.Terminal> {
  const t = target(arg);
  const { server, paths, tuning } = deps.connections.assertUsable(t.serverId);
  if (!deps.docker.get(server.id)) {
    await deps.docker.refresh(server.id);
  }
  const c = deps.docker.findContainer(server.id, need(t.containerId, 'container'));
  if (c.state !== 'running') {
    throw new BaronError('Validation', `${c.name} is not running.`);
  }
  // Phase 4d.0: a container shell is a management operation → verified helper + UI approval + signed exec-authorize.
  await deps.helper.assertCanManage(server.id);
  const args = [c.id, ''];
  const approval = await deps.gate.request({
    server,
    op: OP_H_EXEC_AUTHORIZE,
    args,
    target: `container ${c.name} (${c.image})`,
    confirmName: c.name,
    details: [
      'Commands you type in this terminal are NOT checked, previewed or confirmed by Baron.',
      'They run immediately inside the container and can change or delete its data.',
      'Baron Helper refuses shells in privileged containers and containers with host sockets, host namespaces or sensitive host mounts.',
    ],
  });
  const ticket = await deps.helper.execTicket(server.id, OP_H_EXEC_AUTHORIZE, args, approval);
  return openTerminal(deps, server, containerTerminal(server, paths, tuning, c.id, c.name, { command: deps.connections.helperCommand, ticket }), true);
}

export async function installDocker(deps: DockerCommandDeps, arg: unknown) {
  const server = await resolveServer(deps, arg, 'Install Docker');
  deps.connections.assertUsable(server.id);
  deps.jobOutput.show(true);
  return runInstallFlow(
    {
      prompter: deps.prompter(),
      connections: deps.connections,
      gate: deps.gate,
      jobs: deps.jobs,
      logger: deps.logger,
      showPlan: async (title, text) => {
        await deps.docs.show(title, text);
      },
      output: (text) => deps.jobOutput.append(deps.logger.redactor.redact(text)),
    },
    server,
  );
}

export async function showJobs(deps: DockerCommandDeps, arg: unknown): Promise<void> {
  const server = await resolveServer(deps, arg, 'Server Jobs');
  const remote = await deps.jobs.remoteJobs(server.id);
  if (!remote.length) {
    deps.prompter().info(`No Baron jobs on "${server.name}".`);
    return;
  }
  const jobId = required(await deps.prompter().pick(
    remote.map((j) => ({ label: j.jobId, description: j.state, detail: j.meta.slice(0, 200), value: j.jobId })),
    { title: `Jobs on ${server.name}`, placeHolder: 'Select a job to follow its output (read-only)' },
  ));
  deps.jobOutput.show(true);
  deps.jobOutput.appendLine(`== Following job ${jobId} on ${server.name}`);
  const st = await deps.prompter().progress(`Baron: following job ${jobId}…`, (token) =>
    deps.jobs.follow(server.id, jobId, (t) => deps.jobOutput.append(deps.logger.redactor.redact(t)), token),
  );
  deps.jobOutput.appendLine(`== job ${jobId}: ${st.state} (exit ${st.exitCode ?? '?'})`);
}

export async function showAudit(deps: DockerCommandDeps): Promise<void> {
  const entries = await deps.audit.read(500);
  const lines = entries.length
    ? entries.reverse().map((e) => `${e.ts}  ${e.outcome.padEnd(9)} ${e.risk.padEnd(11)} ${e.server} (${e.environment})  ${e.op}  ${e.target}  — ${e.command}${e.detail ? `  [${e.detail}]` : ''}`)
    : ['(no entries yet)'];
  await deps.docs.show('Baron audit log', [`# Audit log (newest first) — ${deps.audit.path}`, '', ...lines, ''].join('\n'), 'plaintext');
}
