import * as vscode from 'vscode';
import {
  ConnectionCommandDeps,
  connect,
  disconnect,
  importSshConfig,
  runPreflight,
  showPreflightReport,
  testConnection,
  verifyHostKey,
} from './commands/connectionCommands';
import {
  containerAction,
  containerShell,
  DockerCommandDeps,
  filterLogs,
  installDocker,
  openLogs,
  refreshDocker,
  removeResource,
  saveLogs,
  serverShell,
  showAudit,
  showJobs,
  stopLogs,
  toggleLive,
} from './commands/dockerCommands';
import { addServer, editServer, removeServer, resolveServer, selectActiveServer } from './commands/serverCommands';
import { DockerService } from './docker/DockerService';
import { BaronStateService } from './baron/BaronStateService';
import { AppAccessService } from './apps/AppAccessService';
import { AppStore } from './apps/AppStore';
import {
  addApp,
  AppCommandDeps,
  checkApp,
  copyPublicKey,
  deleteKey,
  editApp,
  exportApps,
  importApps,
  removeApp,
  rotateKey,
  setupKey,
} from './commands/appCommands';
import { AppsTreeProvider } from './ui/tree/AppsTreeProvider';
import { ProfileService } from './profiles/ProfileService';
import { newProfile, newRevision, ProfileCommandDeps, showProfile, validateProfile } from './commands/profileCommands';
import { JobMonitor } from './jobs/JobMonitor';
import { LOG_SCHEME, LogManager } from './logs/LogManager';
import { AuditLog, SafetyGate } from './ops/safety';
import { DOC_SCHEME, DocProvider } from './ui/docs';
import { CATALOG } from './ops/catalog';
import { Approval } from './ops/approval';
import * as path from 'node:path';
import { CommandRegistry } from './core/commands/registry';
import { Secrets } from './core/config/secrets';
import { ServerStore } from './core/config/serverStore';
import { readSettings } from './core/config/settings';
import { readSources } from './core/config/sources';
import { describeAccess, HelperService, IncidentStore, IntegrityIncident } from './helper/HelperService';
import { Logger } from './core/logger';
import { Redactor } from './core/redactor';
import { PreflightService } from './preflight/PreflightService';
import { ConnectionManager, ConnState } from './transport/ConnectionManager';
import { HostKeyService } from './transport/HostKeyService';
import { runProcess } from './transport/ssh/process';
import { Prompter, VsCodePrompter } from './ui/prompter';
import { ActiveServer } from './ui/statusBar';
import { BaronTreeProvider } from './ui/tree/BaronTreeProvider';
import { DashboardPanel } from './ui/webview/DashboardPanel';
import { PreflightPanels } from './ui/webview/PreflightPanels';

/**
 * Object returned from activate(). Used by integration tests to inspect state and script prompts.
 * It exposes no capability beyond what the registered commands already offer.
 */
export interface BaronApi {
  /** Test-mode only: catalog + approval minting so integration tests can probe the gate directly. */
  testing?: { catalog: typeof CATALOG; mintApproval: typeof Approval.mint };
  store: ServerStore;
  tree: BaronTreeProvider;
  activeServer: ActiveServer;
  dashboard: DashboardPanel;
  secrets: Secrets;
  connections: ConnectionManager;
  preflight: PreflightService;
  panels: PreflightPanels;
  docker: DockerService;
  logs: LogManager;
  audit: AuditLog;
  jobs: JobMonitor;
  docs: DocProvider;
  baron: BaronStateService;
  apps: AppStore;
  access: AppAccessService;
  appsTree: AppsTreeProvider;
  profiles: ProfileService;
  helper: HelperService;
  commandIds: readonly string[];
  setPrompter(p: Prompter | undefined): void;
}

let connectionsRef: ConnectionManager | undefined;
let dockerRef: DockerService | undefined;

function connLabel(s: ConnState): string {
  switch (s.state) {
    case 'connected':
      return `connected${s.latencyMs !== undefined ? ` (${s.latencyMs}ms)` : ''}`;
    case 'error':
      return `error: ${s.message}`;
    case 'connecting':
      return 'connecting…';
    default:
      return 'not connected';
  }
}

/**
 * SECURITY: the internal API is returned ONLY in test mode. Exports are readable by every other installed extension;
 * exposing setPrompter()/connections in normal use would let another extension auto-approve and run server changes.
 */
export async function activate(context: vscode.ExtensionContext): Promise<BaronApi | { version: string }> {
  const redactor = new Redactor();
  const output = vscode.window.createOutputChannel('Baron Frappe Manager');
  const settings = () => readSettings((key) => vscode.workspace.getConfiguration('baron').get(key));
  const logger = new Logger(output, redactor, settings().logLevel);
  context.subscriptions.push(output);

  const version = String(context.extension.packageJSON.version ?? '0.0.0');
  const testMode = process.env.BARON_TEST_MODE === '1';
  logger.info(`Baron Frappe Manager v${version} activating (Phase 3: Docker management — every change needs explicit approval)${testMode ? ' [TEST MODE: test targets only]' : ''}`);

  const storageDir = context.globalStorageUri.fsPath;
  const store = new ServerStore(storageDir);
  const report = await store.load();
  if (report.recoveredFrom) {
    logger.error(`server registry was unreadable and was moved to ${report.recoveredFrom}; starting empty`);
    void vscode.window.showWarningMessage(
      `Baron: the server registry was unreadable. It was kept as ${report.recoveredFrom} and a new empty registry was started.`,
    );
  }
  if (report.migratedFrom !== undefined) {
    logger.info(`server registry migrated from schema v${report.migratedFrom}`);
  }
  if (report.droppedEntries) {
    logger.warn(`${report.droppedEntries} invalid server entr${report.droppedEntries === 1 ? 'y was' : 'ies were'} dropped from the registry`);
  }

  const sshPath = () => settings().sshPath;
  const tuning = () => ({ connectTimeoutSec: settings().connectTimeoutSec, controlPersistSec: settings().controlPersistSec });
  const connections = new ConnectionManager({
    store, logger, runner: runProcess, storageDir, sshPath, tuning, testMode,
    // Test mode only: how the unprivileged local test sshd runs the helper (ignored otherwise).
    ...(testMode ? { helperCommand: () => process.env.BARON_TEST_HELPER_COMMAND } : {}),
  });
  await connections.init();
  connectionsRef = connections;
  const hostKeys = new HostKeyService(store, logger, runProcess, sshPath, tuning, testMode);

  let prompterOverride: Prompter | undefined;
  const defaultPrompter = new VsCodePrompter();
  const prompter = () => prompterOverride ?? defaultPrompter;
  const audit = new AuditLog(path.join(storageDir, 'audit.jsonl'), logger);
  const gate = new SafetyGate(prompter, audit, logger);
  const baron = new BaronStateService(store, connections, gate, logger, () => ({
    subnetPool: settings().subnetPool,
    mariadbVersion: vscode.workspace.getConfiguration('baron').get<string>('infra.mariadbVersion', '11.8'),
    version,
  }));
  const appStore = new AppStore(storageDir);
  const appLoad = await appStore.load();
  if (appLoad.recoveredFrom) {
    logger.error(`applications registry was unreadable and was moved to ${appLoad.recoveredFrom}; starting empty`);
  }
  const access = new AppAccessService(store, connections, gate, logger);
  const secrets = new Secrets(context.secrets, redactor);
  const INCIDENTS_KEY = 'baron.helper.incidents';
  const incidentMap = (): Record<string, IntegrityIncident> => ({ ...(context.globalState.get<Record<string, IntegrityIncident>>(INCIDENTS_KEY) ?? {}) });
  const incidents: IncidentStore = {
    get: (id) => incidentMap()[id],
    set: async (id, i) => context.globalState.update(INCIDENTS_KEY, { ...incidentMap(), [id]: i }),
    clear: async (id) => {
      const m = incidentMap();
      delete m[id];
      await context.globalState.update(INCIDENTS_KEY, m);
    },
  };
  const helper = new HelperService(store, connections, gate, secrets, logger, testMode, incidents);
  const preflight = new PreflightService(store, connections, logger, storageDir, () => settings().thresholds, (id) => helper.readVia(id));
  await preflight.loadCache();
  const profiles = new ProfileService(
    store, appStore, access, connections, gate, logger, `baron-frappe-manager/${version}`,
    () => readSources((key) => vscode.workspace.getConfiguration('baron').get(key)),
    (id) => helper.readVia(id),
    (id, op, args) => helper.runSignedRead(id, op, args),
  );
  const docker = new DockerService(store, connections, gate, logger, () => settings().monitorIntervalSec, helper);
  dockerRef = docker;
  const logs = new LogManager(connections, logger, (id) => helper.readVia(id), (id, op, args) => helper.signedReadAuth(id, op, args));
  const docs = new DocProvider();
  const jobs = new JobMonitor(connections, logger, storageDir);
  const jobOutput = vscode.window.createOutputChannel('Baron Jobs');
  context.subscriptions.push(
    jobOutput,
    logs,
    docs,
    vscode.workspace.registerTextDocumentContentProvider(LOG_SCHEME, logs),
    vscode.workspace.registerTextDocumentContentProvider(DOC_SCHEME, docs),
    vscode.workspace.onDidCloseTextDocument((d) => d.uri.scheme === LOG_SCHEME && logs.close(d.uri)),
  );

  const activeServer = new ActiveServer(context.workspaceState, store, (id) => connLabel(connections.state(id)));
  const tree = new BaronTreeProvider({
    store,
    activeServerId: () => activeServer.id,
    connState: (id) => connections.state(id),
    preflight: (id) => preflight.get(id),
    docker: (id) => docker.get(id),
    dockerLive: (id) => docker.isLive(id),
    helper: (id) => helper.get(id),
    baron: (id) => baron.get(id),
    profiles: (id) => profiles.get(id),
  });
  const dashboard = new DashboardPanel(context.extensionUri, store, () => activeServer.id, version, () => {
    const conn: Record<string, string> = {};
    const pf: Record<string, { pass: number; warn: number; fail: number; collectedAt: string }> = {};
    for (const s of store.list()) {
      conn[s.id] = connLabel(connections.state(s.id));
      const r = preflight.get(s.id);
      if (r) {
        pf[s.id] = { ...r.summary, collectedAt: r.collectedAt };
      }
    }
    return { conn, preflight: pf };
  });
  const panels = new PreflightPanels(context.extensionUri, (id) => preflight.get(id));

  const treeView = vscode.window.createTreeView('baron.servers', { treeDataProvider: tree, showCollapseAll: true });
  const appsTree = new AppsTreeProvider(appStore, store, access);
  context.subscriptions.push(
    vscode.window.createTreeView('baron.apps', { treeDataProvider: appsTree, showCollapseAll: true }),
    appsTree,
    appStore.onDidChange(() => appsTree.refresh()),
    access.onDidChange(() => appsTree.refresh()),
    store.onDidChange(() => appsTree.refresh()),
  );
  context.subscriptions.push(treeView, tree, activeServer, dashboard, panels);

  const refreshAll = () => {
    tree.refresh();
    dashboard.render();
    activeServer.render();
  };
  context.subscriptions.push(
    store.onDidChange(() => {
      void connections.syncKnownHosts().then(() => connections.reconcile()).catch((e) => logger.error('known_hosts sync failed', e));
      refreshAll();
    }),
    activeServer.onDidChange(refreshAll),
    connections.onDidChangeState((id) => {
      refreshAll();
      const st = connections.state(id).state;
      if (st === 'connected' && !access.statusOf(id)) {
        void access.refresh(id).catch((e) => logger.debug(`git key status unavailable: ${String(e)}`));
      }
      if (st === 'connected' && !baron.get(id)) {
        void baron
          .inspect(id)
          .then((r) => (r.prepared && !profiles.get(id) ? profiles.list(id) : undefined))
          .catch((e) => logger.debug(`baron inspect / profiles list failed: ${String(e)}`));
      }
      if (st === 'connected' && !helper.get(id)) {
        void helper.probe(id).catch((e) => logger.debug(`helper probe failed: ${String(e)}`));
      }
      if (st === 'connected' && !docker.isLive(id) && vscode.workspace.getConfiguration('baron').get<boolean>('docker.liveUpdates', true)) {
        void docker
          .refresh(id)
          .then((inv) => inv.accessible && docker.startLive(id))
          .catch((e) => logger.debug(`docker inventory unavailable: ${String(e)}`));
      } else if (st === 'disconnected' || st === 'error') {
        helper.forget(id);
        docker.stopLive(id);
        logs.stopServer(id);
      }
    }),
    docker.onDidChange(refreshAll),
    baron.onDidChange(refreshAll),
    profiles.onDidChange(refreshAll),
    helper.onDidChange(refreshAll),
    preflight.onDidChange((id) => {
      refreshAll();
      panels.render(id);
    }),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('baron')) {
        logger.setLevel(settings().logLevel);
        logger.info('settings changed');
      }
    }),
  );

  const deps: ConnectionCommandDeps & DockerCommandDeps = {
    store,
    secrets,
    logger,
    activeServer,
    prompter,
    connections,
    docker,
    logs,
    gate,
    audit,
    jobs,
    docs,
    jobOutput,
    hostKeys,
    preflight,
    panels,
    runner: runProcess,
    sshPath,
    helper,
    lifecycle: {
      removed: async (id) => {
        helper.forget(id);
        await secrets.delete(id, 'approvalKey');
        await incidents.clear(id);
        profiles.forget(id);
        access.forgetServer(id);
        baron.forget(id);
        docker.forget(id);
        logs.stopServer(id);
        await connections.disconnect(id);
        await preflight.forget(id);
        panels.close(id);
      },
      endpointChanged: async (id) => {
        helper.forget(id);
        profiles.forget(id);
        access.forgetServer(id);
        baron.forget(id);
        docker.forget(id);
        logs.stopServer(id);
        await connections.disconnect(id);
        await preflight.forget(id);
        panels.close(id);
      },
    },
  };

  const appDeps: AppCommandDeps = {
    apps: appStore,
    servers: store,
    access,
    docs,
    logger,
    prompter,
    syncKnownHosts: () => connections.syncKnownHosts(),
  };

  const profileDeps: ProfileCommandDeps = {
    servers: store,
    apps: appStore,
    profiles,
    baron,
    docs,
    prompter,
    syncKnownHosts: () => connections.syncKnownHosts(),
  };
  const sidArg = (arg: unknown) => {
    const a = arg as { serverId?: string; p?: { id?: string } } | undefined;
    return a?.p?.id ? { serverId: a.serverId, profileId: a.p.id } : arg;
  };

  const registry = new CommandRegistry(
    (id, cb) => vscode.commands.registerCommand(id, cb),
    logger,
    { error: (msg, ...actions) => vscode.window.showErrorMessage(msg, ...actions) },
    () => logger.show(),
  );

  context.subscriptions.push(
    registry.add({ id: 'baron.addServer', handler: () => addServer(deps) }),
    registry.add({ id: 'baron.editServer', handler: (arg) => editServer(deps, arg) }),
    registry.add({ id: 'baron.removeServer', handler: (arg) => removeServer(deps, arg) }),
    registry.add({ id: 'baron.selectActiveServer', handler: () => selectActiveServer(deps) }),
    registry.add({ id: 'baron.importSshConfig', handler: (arg) => importSshConfig(deps, arg) }),
    registry.add({ id: 'baron.verifyHostKey', handler: (arg) => verifyHostKey(deps, arg) }),
    registry.add({ id: 'baron.connect', handler: (arg) => connect(deps, arg) }),
    registry.add({ id: 'baron.testConnection', handler: (arg) => testConnection(deps, arg) }),
    registry.add({ id: 'baron.disconnect', handler: (arg) => disconnect(deps, arg) }),
    registry.add({ id: 'baron.runPreflight', handler: (arg) => runPreflight(deps, arg) }),
    registry.add({ id: 'baron.showPreflightReport', handler: (arg) => showPreflightReport(deps, arg) }),
    registry.add({ id: 'baron.docker.refresh', handler: (arg) => refreshDocker(deps, (arg as { serverId?: string })?.serverId ?? arg) }),
    registry.add({ id: 'baron.docker.toggleLive', handler: (arg) => toggleLive(deps, (arg as { serverId?: string })?.serverId ?? arg) }),
    registry.add({ id: 'baron.container.start', handler: (arg) => containerAction(deps, arg, 'start') }),
    registry.add({ id: 'baron.container.stop', handler: (arg) => containerAction(deps, arg, 'stop') }),
    registry.add({ id: 'baron.container.restart', handler: (arg) => containerAction(deps, arg, 'restart') }),
    registry.add({ id: 'baron.container.remove', handler: (arg) => containerAction(deps, arg, 'rm') }),
    registry.add({ id: 'baron.container.logs', handler: (arg) => openLogs(deps, arg) }),
    registry.add({ id: 'baron.container.shell', handler: (arg) => containerShell(deps, arg) }),
    registry.add({ id: 'baron.image.remove', handler: (arg) => removeResource(deps, arg, 'image') }),
    registry.add({ id: 'baron.network.remove', handler: (arg) => removeResource(deps, arg, 'network') }),
    registry.add({ id: 'baron.volume.remove', handler: (arg) => removeResource(deps, arg, 'volume') }),
    registry.add({ id: 'baron.logs.filter', handler: (arg, value) => filterLogs(deps, arg, value as string | undefined) }),
    registry.add({ id: 'baron.logs.stop', handler: (arg) => stopLogs(deps, arg) }),
    registry.add({ id: 'baron.logs.save', handler: (arg, dest) => saveLogs(deps, arg, dest as vscode.Uri | undefined) }),
    registry.add({ id: 'baron.server.terminal', handler: (arg) => serverShell(deps, arg) }),
    registry.add({ id: 'baron.docker.install', handler: (arg) => installDocker(deps, arg) }),
    registry.add({ id: 'baron.jobs.show', handler: (arg) => showJobs(deps, arg) }),
    registry.add({ id: 'baron.audit.show', handler: () => showAudit(deps) }),
    registry.add({ id: 'baron.profiles.new', handler: (arg) => newProfile(profileDeps, arg) }),
    registry.add({ id: 'baron.profiles.show', handler: (arg) => showProfile(profileDeps, sidArg(arg)) }),
    registry.add({ id: 'baron.profiles.validate', handler: (arg) => validateProfile(profileDeps, sidArg(arg)) }),
    registry.add({ id: 'baron.profiles.newRevision', handler: (arg) => newRevision(profileDeps, sidArg(arg)) }),
    registry.add({
      id: 'baron.profiles.refresh',
      handler: async (arg) => {
        const sid = (arg as { serverId?: string })?.serverId;
        if (sid) {
          await profiles.list(sid);
        }
      },
    }),
    registry.add({ id: 'baron.apps.add', handler: () => addApp(appDeps) }),
    registry.add({ id: 'baron.apps.edit', handler: (arg) => editApp(appDeps, arg) }),
    registry.add({ id: 'baron.apps.remove', handler: (arg) => removeApp(appDeps, arg) }),
    registry.add({ id: 'baron.apps.export', handler: (dest) => exportApps(appDeps, dest as vscode.Uri | undefined) }),
    registry.add({ id: 'baron.apps.import', handler: (src) => importApps(appDeps, src as vscode.Uri | undefined) }),
    registry.add({ id: 'baron.apps.check', handler: (arg, override) => checkApp(appDeps, arg, override as { branch?: string; commit?: string } | undefined) }),
    registry.add({ id: 'baron.apps.setupKey', handler: (arg) => setupKey(appDeps, arg) }),
    registry.add({ id: 'baron.apps.rotateKey', handler: (arg) => rotateKey(appDeps, arg) }),
    registry.add({ id: 'baron.apps.deleteKey', handler: (arg) => deleteKey(appDeps, arg) }),
    registry.add({ id: 'baron.apps.copyPublicKey', handler: (arg) => copyPublicKey(appDeps, arg) }),
    registry.add({
      id: 'baron.server.prepare',
      handler: async (arg) => {
        const s = await resolveServer(deps, (arg as { serverId?: string })?.serverId ?? arg, 'Prepare Server for Baron');
        await connections.syncKnownHosts();
        const res = await baron.prepare(prompter(), s.id, async (t, text) => {
          await docs.show(t, text);
        });
        prompter().info(`"${s.name}" is prepared for Baron (state revision ${res.state?.revision}).`);
        return res;
      },
    }),
    registry.add({
      id: 'baron.helper.install',
      handler: async (arg) => {
        const s = await resolveServer(deps, (arg as { serverId?: string })?.serverId ?? arg, 'Install / Upgrade Baron Helper');
        await connections.syncKnownHosts();
        const st = await helper.install(prompter(), s.id, async (t, text) => {
          await docs.show(t, text);
        });
        docker.forget(s.id);
        void docker.refresh(s.id).then((inv) => inv.accessible && docker.startLive(s.id)).catch(() => undefined);
        prompter().info(`Baron Helper ${st.version} is installed and verified on "${s.name}". Docker is now managed only through it.`);
        return st;
      },
    }),
    registry.add({
      id: 'baron.helper.resetKey',
      handler: async (arg) => {
        const s = await resolveServer(deps, (arg as { serverId?: string })?.serverId ?? arg, 'Reset Approval Key');
        const st = await helper.install(prompter(), s.id, async (t, text) => docs.show(t, text).then(() => undefined), 'reset');
        prompter().info(`A new approval key was created for "${s.name}" and stored only in this computer's secret storage.`);
        return st;
      },
    }),
    registry.add({
      id: 'baron.helper.clearIncident',
      handler: async (arg) => {
        const s = await resolveServer(deps, (arg as { serverId?: string })?.serverId ?? arg, 'Clear Integrity Incident');
        const cleared = await helper.clearIncident(prompter(), s.id);
        prompter().info(cleared ? `Integrity incident of "${s.name}" cleared.` : `"${s.name}" has no recorded integrity incident.`);
        return cleared;
      },
    }),
    registry.add({
      id: 'baron.helper.rotateKey',
      handler: async (arg) => {
        const s = await resolveServer(deps, (arg as { serverId?: string })?.serverId ?? arg, 'Rotate Approval Key');
        const kid = await helper.rotateKey(s.id);
        prompter().info(`Approval key for "${s.name}" rotated (new key id ${kid}); the previous key no longer works.`);
        return kid;
      },
    }),
    registry.add({
      id: 'baron.helper.revokeKey',
      handler: async (arg) => {
        const s = await resolveServer(deps, (arg as { serverId?: string })?.serverId ?? arg, 'Revoke Approval Key');
        await helper.revokeKey(s.id);
        prompter().info(`Approval key for "${s.name}" revoked. Docker is read-only there until "Reset Approval Key" (sudo password).`);
      },
    }),
    registry.add({
      id: 'baron.helper.remove',
      handler: async (arg) => {
        const s = await resolveServer(deps, (arg as { serverId?: string })?.serverId ?? arg, 'Remove Baron Helper');
        await helper.remove(prompter(), s.id);
        docker.forget(s.id);
        prompter().info(`Baron Helper removed from "${s.name}". Docker is no longer managed there.`);
      },
    }),
    registry.add({
      id: 'baron.helper.check',
      handler: async (arg) => {
        const s = await resolveServer(deps, (arg as { serverId?: string })?.serverId ?? arg, 'Check Baron Helper');
        const st = await helper.probe(s.id);
        await docs.show(`Docker access — ${s.name}`, [
          `# Docker access — ${s.name}`,
          '',
          `State: **${describeAccess(st)}**`,
          `Read path: ${st.readVia}`,
          `Helper installed: ${st.installed ? `yes (version ${st.version ?? '?'})` : 'no'}`,
          `Approval key on this computer: ${st.keyOk ? 'present and matching' : st.keyProblem ?? 'n/a'}`,
          ...(st.incident
            ? ['', '## Integrity incident', `Detected ${st.incident.detectedAt}${st.incident.reregisteredAt ? `; helper re-registered ${st.incident.reregisteredAt}` : ''}.`, 'Re-installing the helper does NOT restore trust in the server. Clear the incident only after investigating it ("Baron: Clear Integrity Incident…").', ...st.incident.problems.map((p) => `- ${p}`)]
            : []),
          ...(st.problems.length && st.installed ? ['', '## Problems', ...st.problems.map((p) => `- ${p}`)] : []),
          ...(st.warnings.length ? ['', '## Warnings', ...st.warnings.map((p) => `- ${p}`)] : []),
          '',
        ].join('\n'));
        return st;
      },
    }),
    registry.add({
      id: 'baron.helper.showAudit',
      handler: async (arg) => {
        const s = await resolveServer(deps, (arg as { serverId?: string })?.serverId ?? arg, 'Show Server Audit Log');
        const text = await helper.auditTail(s.id, 300);
        await docs.show(`Server audit (baron-helper) — ${s.name}`, ['# Server audit log (baron-helper, last 300)', '', '```', text.trim(), '```', ''].join('\n'));
        return text;
      },
    }),
    registry.add({
      id: 'baron.server.showState',
      handler: async (arg) => {
        const s = await resolveServer(deps, (arg as { serverId?: string })?.serverId ?? arg, 'Show Baron State');
        const res = await baron.inspect(s.id);
        const body = [
          `# Baron state — ${s.name}`,
          '',
          `Prepared: ${res.prepared ? 'yes' : 'no'}`,
          ...(res.issues.length ? ['', '## Issues', ...res.issues.map((i) => `- ${i}`)] : []),
          '',
          '## Layout',
          ...res.paths.map((p) => `- ${p.path}: ${p.kind}${p.owner ? ` ${p.owner}:${p.group} ${p.mode}` : ''}`),
          '',
          '## state.json',
          '```json',
          res.state ? JSON.stringify(res.state, null, 2) : '(unavailable)',
          '```',
          '',
        ].join('\n');
        await docs.show(`Baron state — ${s.name}`, body);
        return res;
      },
    }),
    registry.add({
      id: 'baron.refresh',
      handler: async () => {
        await store.load();
        await connections.syncKnownHosts();
        await preflight.loadCache();
        await activeServer.reconcile();
        refreshAll();
        logger.debug('refreshed');
      },
    }),
    registry.add({ id: 'baron.showLogs', handler: () => logger.show() }),
    registry.add({
      id: 'baron.openDashboard',
      handler: (arg) => {
        const id =
          arg && typeof arg === 'object' && 'server' in arg ? (arg as { server: { id: string } }).server.id : undefined;
        dashboard.show(id);
      },
    }),
  );

  logger.info(`activated with ${store.list().length} registered server(s)`);

  if (!testMode) {
    return { version };
  }
  return {
    testing: { catalog: CATALOG, mintApproval: Approval.mint.bind(Approval) },
    store,
    tree,
    activeServer,
    dashboard,
    secrets,
    connections,
    preflight,
    panels,
    docker,
    logs,
    audit,
    jobs,
    docs,
    baron,
    apps: appStore,
    access,
    appsTree,
    profiles,
    helper,
    commandIds: registry.registeredIds,
    setPrompter: (p) => {
      prompterOverride = p;
    },
  };
}

export async function deactivate(): Promise<void> {
  // Stop live streams and close shared SSH master connections so nothing lingers after VS Code exits.
  dockerRef?.stopAll();
  await connectionsRef?.disconnectAll();
}
