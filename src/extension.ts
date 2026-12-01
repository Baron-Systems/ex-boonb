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
import { describeAccess, HelperService } from './helper/HelperService';
import { BuildService } from './build/BuildService';
import { SiteService } from './sites/SiteService';
import { VaultService } from './backup/VaultService';
import { collectCenter } from './backup/center';
import { BackupCenterPanel } from './ui/webview/BackupCenterPanel';
import {
  deleteOffsite, disableOffsite, downloadOffsite, enableOffsite, enterVaultKey, prepareVault, pushOffsite, recreateProfile, refreshVault, restoreDrill,
  restoreFromOffsite, showOffsite, showVaultKey, testOffsite, vaultRetention, verifyOffsite,
} from './commands/backupCommands';
import { bulkUpdate, checkSite, installApp, migrateSite, quickAction, uninstallApp } from './commands/maintCommands';
import { cloneToStaging, copyImage, deployToStaging, devBuildAssets, makeDevSite, newApp, openDevSite, promote, stagingMode } from './commands/devCommands';
import { ImageTransfer } from './build/ImageTransfer';
import { BuildServer } from './build/BuildServer';
import { addAppToSite, moveProfiles, updateApp } from './commands/rolloutCommands';
import { ProfilesTreeProvider } from './ui/tree/ProfilesTreeProvider';
import { GITHUB_API, GitHubClient } from './github/github';
import { execFile } from 'node:child_process';
import * as os from 'node:os';
import { TunnelManager } from './sites/TunnelManager';
import { connectCloudflare, backupNow, deleteBackup, downloadBackup, newSite, openSite, refreshBackups, refreshSites, removeDomain, removeSite, removeUnusedImages, resizeSite, restoreBackup, rollbackSite, scheduleBackups, setDomain, showBackups, showSiteLog, showSiteStatus, siteAction, updateSite, uploadBackup, verifyBackup } from './commands/siteCommands';
import { ACME_EMAIL_RE } from './sites/model';
import { BaronError } from './core/errors';
import { buildImage, cancelBuild, pruneBuilder, showBuildLog, showBuildStatus } from './commands/buildCommands';
import { Logger } from './core/logger';
import { Redactor } from './core/redactor';
import { PreflightService } from './preflight/PreflightService';
import { ConnectionManager, ConnState } from './transport/ConnectionManager';
import { HostKeyService } from './transport/HostKeyService';
import { runProcess } from './transport/ssh/process';
import { Prompter, VsCodePrompter } from './ui/prompter';
import { ActiveServer, AlertStatus } from './ui/statusBar';
import { MonitorService } from './monitor/MonitorService';
import { CF_API, CloudflareClient } from './dns/cloudflare';
import { MonitorPanel } from './ui/webview/MonitorPanel';
import { frappeLogs, MonitorCommandDeps, openMonitor, showAlerts, siteLogs } from './commands/monitorCommands';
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
  build: BuildService;
  sites: SiteService;
  tunnels: TunnelManager;
  monitor: MonitorService;
  alertStatus: AlertStatus;
  monitorPanel: (serverId: string) => MonitorPanel | undefined;
  vault: VaultService;
  backupCenter: () => BackupCenterPanel | undefined;
  commandErrors: () => readonly string[];
  commandIds: readonly string[];
  setPrompter(p: Prompter | undefined): void;
}

let connectionsRef: ConnectionManager | undefined;
let dockerRef: DockerService | undefined;
let tunnelsRef: TunnelManager | undefined;
let monitorRef: MonitorService | undefined;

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
  const output = vscode.window.createOutputChannel('Baron Server Manager');
  const settings = () => readSettings((key) => vscode.workspace.getConfiguration('baron').get(key));
  const logger = new Logger(output, redactor, settings().logLevel);
  context.subscriptions.push(output);

  const version = String(context.extension.packageJSON.version ?? '0.0.0');
  const testMode = process.env.BARON_TEST_MODE === '1';
  logger.info(`Baron Server Manager v${version} activating (Phase 3: Docker management — every change needs explicit approval)${testMode ? ' [TEST MODE: test targets only]' : ''}`);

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
  const helper = new HelperService(store, connections, gate, logger, testMode);
  const preflight = new PreflightService(store, connections, logger, storageDir, () => settings().thresholds, (id) => helper.readVia(id));
  await preflight.loadCache();
  const profiles = new ProfileService(
    store, appStore, access, connections, gate, logger, `baron-server-manager/${version}`,
    () => readSources((key) => vscode.workspace.getConfiguration('baron').get(key)),
    (id) => helper.readVia(id),
    (id, op, args) => connections.run(id, op, args),
  );
  const docker = new DockerService(store, connections, gate, logger, () => settings().monitorIntervalSec, helper);
  dockerRef = docker;
  const logs = new LogManager(connections, logger, (id) => helper.readVia(id));
  const build = new BuildService(store, connections, gate, helper, logger, () => readSources((key) => vscode.workspace.getConfiguration('baron').get(key)));
  const docs = new DocProvider();
  const jobs = new JobMonitor(connections, logger, storageDir);
  const jobOutput = vscode.window.createOutputChannel('Baron Jobs');
  const buildOutput = vscode.window.createOutputChannel('Baron Build');
  const siteOutput = vscode.window.createOutputChannel('Baron Sites');
  const sites = new SiteService(store, connections, gate, helper, logger);
  const vault = new VaultService(store, connections, gate, helper, secrets, logger);
  const tunnels = new TunnelManager(connections, sshPath, logger);
  tunnelsRef = tunnels;
  const openMonitorPanel = (serverId: string) => {
    MonitorPanel.show(context.extensionUri, store, monitor, serverId, () => settings().dashboardSec);
  };
  const monitor = new MonitorService(store, connections, helper, logger, () => settings().alerts, (serverId, fresh) => {
    const name = store.get(serverId)?.name ?? serverId;
    const worst = fresh.some((a) => a.level === 'error');
    const text = `Baron (${name}): ${fresh[0].message}${fresh.length > 1 ? ` (+${fresh.length - 1} more)` : ''}`;
    void (worst ? vscode.window.showErrorMessage(text, 'Open Monitor') : vscode.window.showWarningMessage(text, 'Open Monitor')).then((b) => b && openMonitorPanel(serverId));
  });
  monitorRef = monitor;
  const alertStatus = new AlertStatus(() => monitor.allAlerts());
  context.subscriptions.push(alertStatus, { dispose: () => MonitorPanel.disposeAll() });
  monitor.start();
  context.subscriptions.push(
    jobOutput,
    buildOutput,
    logs,
    docs,
    vscode.workspace.registerTextDocumentContentProvider(LOG_SCHEME, logs),
    vscode.workspace.registerTextDocumentContentProvider(DOC_SCHEME, docs),
    vscode.workspace.onDidCloseTextDocument((d) => d.uri.scheme === LOG_SCHEME && logs.close(d.uri)),
  );

  const activeServer = new ActiveServer(context.workspaceState, store, (id) => connLabel(connections.state(id)));
  // Phase 11: the Build Server (chosen by the owner; profiles live and images are built there)
  const buildServer = new BuildServer(context.globalState, store);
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
    sites: (id) => sites.get(id),
    tunnelPort: (id, site) => tunnels.isOpen(id, site),
    backups: (id, site) => sites.backupsCached(id, site),
    alerts: (id) => monitor.alerts(id),
    vault: (id) => vault.vaultCached(id),
    vaultList: (id, src) => vault.listCached(id, src),
    loadVaultList: (id, src) => vault.loadList(id, src),
    offsite: (id) => vault.offsiteCached(id),
    buildServerId: () => buildServer.id,
  });
  const syncBuildContext = () => void vscode.commands.executeCommand('setContext', 'baron.hasBuildServer', !!buildServer.id);
  syncBuildContext();
  context.subscriptions.push(
    buildServer.onDidChange(() => {
      syncBuildContext();
      tree.refresh();
      // the shared view lists the Build Server's profiles: read them now
      const id = buildServer.id;
      if (id) {
        void profiles.list(id).then(() => tree.refresh(), () => undefined);
      }
    }),
    store.onDidChange(syncBuildContext),
  );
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
  const profilesTree = new ProfilesTreeProvider(tree);
  context.subscriptions.push(profilesTree, vscode.window.createTreeView('baron.profiles', { treeDataProvider: profilesTree, showCollapseAll: true }));
  const appsTree = new AppsTreeProvider(appStore, store, access);
  context.subscriptions.push(
    vscode.window.createTreeView('baron.apps', { treeDataProvider: appsTree, showCollapseAll: true }),
    appsTree,
    appStore.onDidChange(() => appsTree.refresh()),
    access.onDidChange(() => appsTree.refresh()),
    store.onDidChange(() => appsTree.refresh()),
  );
  context.subscriptions.push(treeView, tree, activeServer, dashboard, panels);

  // 1.1.8: one reading (e.g. the Backup Center: a list per site) fires many change events; they are coalesced into one
  // redraw of the tree and the dashboard instead of one full redraw per event
  let redraw: NodeJS.Timeout | undefined;
  const refreshAll = () => {
    if (redraw) {
      clearTimeout(redraw);
      redraw = undefined;
    }
    tree.refresh();
    dashboard.render();
    activeServer.render();
  };
  /** for the frequent data events (sites, backups, Docker, profiles, backup server): at most one redraw per 100 ms */
  const refreshSoon = () => {
    redraw ??= setTimeout(refreshAll, 100);
  };
  context.subscriptions.push({ dispose: () => redraw && clearTimeout(redraw) });
  context.subscriptions.push(
    store.onDidChange(() => {
      void connections.syncKnownHosts().then(() => connections.reconcile()).catch((e) => logger.error('known_hosts sync failed', e));
      refreshAll();
    }),
    activeServer.onDidChange(refreshAll),
    connections.onDidChangeState((id) => {
      refreshAll();
      const st = connections.state(id).state;
      if (store.get(id)?.role === 'backup') {
        // Phase 9: a backup server has no sites, Docker or profiles — only its storage
        if (st === 'connected') {
          void helper.probe(id).then(() => vault.vaultStatus(id)).catch((e) => logger.debug(`backup server status unavailable: ${String(e)}`));
        } else if (st === 'disconnected' || st === 'error') {
          helper.forget(id);
          vault.forget(id);
          monitor.forget(id);
        }
        return;
      }
      if (st === 'connected' && helper.get(id)?.state === 'helper-verified') {
        void vault.offsiteStatus(id).catch(() => undefined);
      }
      if (st === 'connected' && !access.statusOf(id)) {
        void access.refresh(id).catch((e) => logger.debug(`git key status unavailable: ${String(e)}`));
      }
      if (st === 'connected' && !baron.get(id)) {
        void baron
          .inspect(id)
          .then((r) => (r.prepared && !profiles.get(id) ? profiles.list(id) : undefined))
          .then(() => (sites.get(id) ? undefined : sites.list(id)))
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
        monitor.forget(id);
      }
    }),
    docker.onDidChange(refreshSoon),
    baron.onDidChange(refreshSoon),
    profiles.onDidChange(refreshSoon),
    sites.onDidChange(refreshSoon),
    vault.onDidChange(refreshSoon),
    helper.onDidChange((id) => {
      refreshAll();
      // first check right after the helper is verified (then every minute)
      if (helper.get(id)?.state === 'helper-verified' && store.get(id)?.role === 'backup') {
        void monitor.checkVault(id).catch(() => undefined);
      } else if (helper.get(id)?.state === 'helper-verified' && !monitor.latest(id)) {
        void monitor.available(id).then((ok) => (ok ? monitor.refresh(id) : undefined)).catch(() => undefined);
        void vault.offsiteStatus(id).catch(() => undefined);
      }
    }),
    monitor.onDidChange(() => {
      tree.refresh();
      alertStatus.render();
    }),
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
        await secrets.delete(id, 'approvalKey'); // leftovers of 0.5.0/0.5.1
        profiles.forget(id);
        tunnels.closeServer(id);
        sites.forget(id);
        vault.forget(id);
        await secrets.delete(id, 'vaultKey');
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
        tunnels.closeServer(id);
        sites.forget(id);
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
    buildServer,
  };
  const monitorDeps: MonitorCommandDeps = { servers: store, sites, monitor, logs, prompter, openPanel: openMonitorPanel };
  // tests may point the client at a fake API (test mode only)
  const cfClient = (token: string) => new CloudflareClient(token, testMode && process.env.BARON_CLOUDFLARE_API ? process.env.BARON_CLOUDFLARE_API : CF_API);
  const imageTransfer = new ImageTransfer(connections, helper as never);
  const siteDeps = {
    servers: store, profiles, build, sites, tunnels, docs, prompter, output: siteOutput,
    buildServer, images: imageTransfer, gate,
    syncKnownHosts: () => connections.syncKnownHosts(),
    openExternal: async (url: string) => vscode.env.openExternal(vscode.Uri.parse(url)),
    docker,
    localBackupDir: () => settings().localBackupDir,
    addSecret: (v: string) => redactor.addSecret(v),
    cloudflare: async () => {
      const token = await secrets.getGlobal(Secrets.CLOUDFLARE_TOKEN);
      return token ? cfClient(token) : undefined;
    },
    acmeEmail: () => {
      const v = (vscode.workspace.getConfiguration('baron').get<string>('acme.email') ?? '').trim();
      if (!ACME_EMAIL_RE.test(v)) {
        throw new BaronError('Validation', 'baron.acme.email is not a valid e-mail address (leave it empty for none).');
      }
      return v;
    },
  };
  const buildDeps = { servers: store, profiles, build, docs, prompter, output: buildOutput, syncKnownHosts: () => connections.syncKnownHosts(), buildServer };

  const backupDeps = {
    servers: store, vault, sites, profiles, gate, docs, prompter, output: siteOutput,
    registry: () => build.effectiveSources().imageRegistry,
    localBackupDir: () => settings().localBackupDir,
    ...(testMode && process.env.BARON_TEST_POLL_MS ? { pollMs: Number(process.env.BARON_TEST_POLL_MS) } : {}),
  };
  const maintDeps = {
    servers: store, sites, profiles, build, gate, docs, prompter, output: siteOutput,
    buildImage: (serverId: string, profileId: string) => buildImage(buildDeps, { serverId, profileId }),
    ...(testMode && process.env.BARON_TEST_POLL_MS ? { pollMs: Number(process.env.BARON_TEST_POLL_MS) } : {}),
  };
  // Phase 10: GitHub through VS Code's own sign-in (scope repo); tests may point the client at a fake API (test mode only)
  const githubSession = async (createIfNone: boolean) => {
    if (testMode && process.env.BARON_GITHUB_API) {
      const token = process.env.BARON_GITHUB_TEST_TOKEN ?? 'test-token';
      const client = new GitHubClient(token, process.env.BARON_GITHUB_API);
      return { client, token, login: await client.login() };
    }
    const session = await vscode.authentication.getSession('github', ['repo'], createIfNone ? { createIfNone: true } : { silent: true });
    if (!session) {
      return undefined;
    }
    redactor.addSecret(session.accessToken);
    return { client: new GitHubClient(session.accessToken, GITHUB_API), token: session.accessToken, login: session.account.label };
  };
  const gitConfig = (key: string) => new Promise<string>((res) => execFile('git', ['config', '--get', key], { timeout: 10_000 }, (_e, out) => res(String(out ?? '').trim())));
  const devDeps = {
    servers: store, sites, profiles, build, apps: appStore, gate, docs, prompter, output: siteOutput,
    images: imageTransfer, buildServer,
    github: githubSession,
    appsDir: () => {
      const v = (vscode.workspace.getConfiguration('baron').get<string>('appsDir') ?? '').trim();
      return v ? v.replace(/^~(?=\/|$)/, os.homedir()) : path.join(os.homedir(), 'BaronApps');
    },
    openFolder: async (target: string, remote: boolean) =>
      vscode.commands.executeCommand('vscode.openFolder', remote ? vscode.Uri.parse(target) : vscode.Uri.file(target), { forceNewWindow: true }),
    gitAuthor: async () => ({ name: await gitConfig('user.name'), email: await gitConfig('user.email') }),
    ...(testMode && process.env.BARON_TEST_POLL_MS ? { pollMs: Number(process.env.BARON_TEST_POLL_MS) } : {}),
  };
  const rolloutDeps = {
    servers: store, sites, profiles, build, apps: appStore, gate, docs, prompter, output: buildOutput, buildServer, images: imageTransfer,
    ...(testMode && process.env.BARON_TEST_POLL_MS ? { pollMs: Number(process.env.BARON_TEST_POLL_MS) } : {}),
  };
  const openBackupCenter = () =>
    BackupCenterPanel.show(context.extensionUri, () => collectCenter({ servers: store, sites, vault, connected: (id) => connections.state(id).state === 'connected' }));
  context.subscriptions.push({ dispose: () => BackupCenterPanel.get()?.dispose() });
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
    registry.add({ id: 'baron.profiles.buildImage', handler: (arg) => buildImage(buildDeps, arg) }),
    registry.add({ id: 'baron.profiles.buildStatus', handler: (arg) => showBuildStatus(buildDeps, arg) }),
    registry.add({ id: 'baron.profiles.buildLog', handler: (arg) => showBuildLog(buildDeps, arg) }),
    registry.add({ id: 'baron.profiles.cancelBuild', handler: (arg) => cancelBuild(buildDeps, arg) }),
    registry.add({ id: 'baron.builder.prune', handler: (arg) => pruneBuilder(buildDeps, (arg as { serverId?: string })?.serverId ? arg : { serverId: (arg as { id?: string })?.id ?? (typeof arg === 'string' ? arg : undefined) }) }),
    registry.add({ id: 'baron.sites.new', handler: (arg) => newSite(siteDeps, arg) }),
    registry.add({ id: 'baron.sites.status', handler: (arg) => showSiteStatus(siteDeps, arg) }),
    registry.add({ id: 'baron.sites.log', handler: (arg) => showSiteLog(siteDeps, arg) }),
    registry.add({ id: 'baron.sites.start', handler: (arg) => siteAction(siteDeps, arg, 'start') }),
    registry.add({ id: 'baron.sites.stop', handler: (arg) => siteAction(siteDeps, arg, 'stop') }),
    registry.add({ id: 'baron.sites.restart', handler: (arg) => siteAction(siteDeps, arg, 'restart') }),
    registry.add({ id: 'baron.sites.open', handler: (arg) => openSite(siteDeps, arg) }),
    registry.add({ id: 'baron.sites.remove', handler: (arg) => removeSite(siteDeps, arg) }),
    registry.add({ id: 'baron.sites.setDomain', handler: (arg) => setDomain(siteDeps, arg) }),
    registry.add({ id: 'baron.sites.removeDomain', handler: (arg) => removeDomain(siteDeps, arg) }),
    registry.add({ id: 'baron.sites.update', handler: (arg) => updateSite(siteDeps, arg) }),
    registry.add({ id: 'baron.backups.now', handler: (arg) => backupNow(siteDeps, arg) }),
    registry.add({ id: 'baron.backups.schedule', handler: (arg) => scheduleBackups(siteDeps, arg) }),
    registry.add({ id: 'baron.backups.show', handler: (arg) => showBackups(siteDeps, arg) }),
    registry.add({ id: 'baron.backups.refresh', handler: (arg) => refreshBackups(siteDeps, arg) }),
    registry.add({ id: 'baron.backups.verify', handler: (arg) => verifyBackup(siteDeps, arg) }),
    registry.add({ id: 'baron.backups.download', handler: (arg) => downloadBackup(siteDeps, arg) }),
    registry.add({ id: 'baron.backups.upload', handler: (arg) => uploadBackup(siteDeps, arg) }),
    registry.add({ id: 'baron.backups.restore', handler: (arg) => restoreBackup(siteDeps, arg) }),
    registry.add({ id: 'baron.backups.delete', handler: (arg) => deleteBackup(siteDeps, arg) }),
    registry.add({ id: 'baron.cloudflare.connect', handler: (arg) => connectCloudflare({ prompter, secrets, client: cfClient }, arg) }),
    registry.add({
      id: 'baron.cloudflare.disconnect',
      handler: async () => {
        if (!(await secrets.getGlobal(Secrets.CLOUDFLARE_TOKEN))) {
          prompter().info('Cloudflare is not connected.');
          return false;
        }
        if (!(await prompter().confirm('Disconnect Cloudflare?', 'The API token is deleted from this computer. DNS records and sites are not changed.', 'Disconnect'))) {
          return false;
        }
        await secrets.deleteGlobal(Secrets.CLOUDFLARE_TOKEN);
        prompter().info('Cloudflare disconnected; the token was deleted from this computer.');
        return true;
      },
    }),
    registry.add({ id: 'baron.vault.prepare', handler: (arg) => prepareVault(backupDeps, arg) }),
    registry.add({ id: 'baron.vault.showKey', handler: (arg) => showVaultKey(backupDeps, arg) }),
    registry.add({ id: 'baron.vault.enterKey', handler: (arg) => enterVaultKey(backupDeps, arg) }),
    registry.add({ id: 'baron.vault.refresh', handler: (arg) => refreshVault(backupDeps, arg) }),
    registry.add({ id: 'baron.vault.retention', handler: (arg) => vaultRetention(backupDeps, arg) }),
    registry.add({ id: 'baron.offsite.enable', handler: (arg) => enableOffsite(backupDeps, arg) }),
    registry.add({ id: 'baron.offsite.test', handler: (arg) => testOffsite(backupDeps, arg) }),
    registry.add({ id: 'baron.offsite.push', handler: (arg) => pushOffsite(backupDeps, arg) }),
    registry.add({ id: 'baron.offsite.disable', handler: (arg) => disableOffsite(backupDeps, arg) }),
    registry.add({ id: 'baron.offsite.status', handler: (arg) => showOffsite(backupDeps, arg) }),
    registry.add({ id: 'baron.offsite.restore', handler: (arg) => restoreFromOffsite(backupDeps, arg) }),
    registry.add({ id: 'baron.offsite.verify', handler: (arg) => verifyOffsite(backupDeps, arg) }),
    registry.add({ id: 'baron.offsite.delete', handler: (arg) => deleteOffsite(backupDeps, arg) }),
    registry.add({ id: 'baron.offsite.download', handler: (arg) => downloadOffsite(backupDeps, arg) }),
    registry.add({ id: 'baron.offsite.recreateProfile', handler: (arg) => recreateProfile(backupDeps, arg) }),
    registry.add({ id: 'baron.backups.drill', handler: (arg) => restoreDrill(backupDeps, arg) }),
    registry.add({ id: 'baron.backupCenter.open', handler: () => void openBackupCenter() }),
    registry.add({ id: 'baron.backupCenter.refresh', handler: () => BackupCenterPanel.get()?.refresh() }),
    registry.add({ id: 'baron.sites.clearCache', handler: (arg) => quickAction(maintDeps, arg, 'clear-cache') }),
    registry.add({ id: 'baron.sites.maintenanceOn', handler: (arg) => quickAction(maintDeps, arg, 'maintenance-on') }),
    registry.add({ id: 'baron.sites.maintenanceOff', handler: (arg) => quickAction(maintDeps, arg, 'maintenance-off') }),
    registry.add({ id: 'baron.sites.schedulerOn', handler: (arg) => quickAction(maintDeps, arg, 'scheduler-on') }),
    registry.add({ id: 'baron.sites.schedulerOff', handler: (arg) => quickAction(maintDeps, arg, 'scheduler-off') }),
    registry.add({ id: 'baron.sites.migrate', handler: (arg) => migrateSite(maintDeps, arg) }),
    registry.add({ id: 'baron.sites.installApp', handler: (arg) => installApp(maintDeps, arg) }),
    registry.add({ id: 'baron.sites.uninstallApp', handler: (arg) => uninstallApp(maintDeps, arg) }),
    registry.add({ id: 'baron.sites.check', handler: (arg) => checkSite(maintDeps, arg) }),
    registry.add({ id: 'baron.sites.bulkUpdate', handler: (arg) => bulkUpdate(maintDeps, arg) }),
    registry.add({ id: 'baron.apps.newApp', handler: (arg) => newApp(devDeps, arg) }),
    registry.add({ id: 'baron.dev.make', handler: (arg) => makeDevSite(devDeps, arg) }),
    registry.add({ id: 'baron.dev.open', handler: (arg) => openDevSite(devDeps, arg) }),
    registry.add({ id: 'baron.dev.buildAssets', handler: (arg) => devBuildAssets(devDeps, arg) }),
    registry.add({ id: 'baron.staging.on', handler: (arg) => stagingMode(devDeps, arg, 'on') }),
    registry.add({ id: 'baron.staging.off', handler: (arg) => stagingMode(devDeps, arg, 'off') }),
    registry.add({ id: 'baron.staging.clone', handler: (arg) => cloneToStaging(devDeps, arg) }),
    registry.add({ id: 'baron.deploy.staging', handler: (arg) => deployToStaging(devDeps, arg) }),
    registry.add({ id: 'baron.deploy.promote', handler: (arg) => promote(devDeps, arg) }),
    registry.add({ id: 'baron.images.copyTo', handler: (arg) => copyImage(devDeps, arg) }),
    registry.add({ id: 'baron.sites.addApp', handler: (arg) => addAppToSite(rolloutDeps, arg) }),
    registry.add({ id: 'baron.apps.update', handler: (arg) => updateApp(rolloutDeps, arg) }),
    registry.add({ id: 'baron.profiles.moveToBuildServer', handler: (arg) => moveProfiles(rolloutDeps, (arg as { server?: { id?: string } })?.server?.id ? { serverId: (arg as { server: { id: string } }).server.id } : arg) }),
    registry.add({
      id: 'baron.buildServer.set',
      handler: async (arg) => {
        const id = (arg as { server?: { id?: string }; serverId?: string })?.server?.id ?? (arg as { serverId?: string })?.serverId ?? (typeof arg === 'string' ? arg : undefined);
        if (!id) {
          const picked = buildServer.candidates();
          const chosen = await prompter().pick(picked.map((x) => ({ label: x.name, description: `${x.username}@${x.host} · ${x.environment}`, value: x.id })), { title: 'Set as Build Server', activeValue: buildServer.id });
          if (!chosen) {
            throw new BaronError('Cancelled', 'No server chosen.');
          }
          return (await buildServer.set(chosen)).name;
        }
        const s = await buildServer.set(id);
        prompter().info(`"${s.name}" is now the Build Server: Framework Profiles live there and images are built there; other servers receive them by transfer.`);
        return s.name;
      },
    }),
    registry.add({ id: 'baron.monitor.open', handler: (arg) => openMonitor(monitorDeps, arg) }),
    registry.add({ id: 'baron.monitor.alerts', handler: () => showAlerts(monitorDeps) }),
    registry.add({ id: 'baron.sites.logs', handler: (arg) => siteLogs(monitorDeps, arg) }),
    registry.add({ id: 'baron.sites.frappeLogs', handler: (arg) => frappeLogs(monitorDeps, arg) }),
    registry.add({ id: 'baron.sites.rollback', handler: (arg) => rollbackSite(siteDeps, arg) }),
    registry.add({ id: 'baron.sites.resize', handler: (arg) => resizeSite(siteDeps, arg) }),
    registry.add({ id: 'baron.images.removeUnused', handler: (arg) => removeUnusedImages(siteDeps, (arg as { server?: { id?: string } })?.server?.id ? { serverId: (arg as { server: { id: string } }).server.id } : arg) }),
    registry.add({ id: 'baron.sites.refresh', handler: (arg) => refreshSites(siteDeps, (arg as { server?: { id?: string } })?.server?.id ? { serverId: (arg as { server: { id: string } }).server.id } : arg) }),
    registry.add({ id: 'baron.profiles.show', handler: (arg) => showProfile(profileDeps, sidArg(arg)) }),
    registry.add({ id: 'baron.profiles.validate', handler: (arg) => validateProfile(profileDeps, sidArg(arg)) }),
    registry.add({ id: 'baron.profiles.newRevision', handler: (arg) => newRevision(profileDeps, sidArg(arg)) }),
    registry.add({
      id: 'baron.profiles.refresh',
      handler: async (arg) => {
        // from the shared Framework Profiles view (no argument): the Build Server's profiles
        const sid = (arg as { serverId?: string })?.serverId ?? buildServer.id;
        if (sid) {
          await profiles.list(sid);
          tree.refresh();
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
      id: 'baron.helper.upgradeAll',
      handler: async () => {
        await connections.syncKnownHosts();
        const r = await helper.upgradeAll(prompter(), async (t, text) => {
          await docs.show(t, text);
        });
        for (const name of r.upgraded) {
          const s = store.list().find((x) => x.name === name);
          if (s) {
            docker.forget(s.id);
            void docker.refresh(s.id).then((inv) => inv.accessible && docker.startLive(s.id)).catch(() => undefined);
          }
        }
        if (r.upgraded.length || r.failed.length) {
          for (const f of r.failed) {
            logger.warn(`Baron Helper upgrade on "${f.server}" failed: ${f.reason}`);
          }
          const msg = [
            r.upgraded.length ? `Baron Helper upgraded and verified on: ${r.upgraded.join(', ')}.` : '',
            r.failed.length ? `Not upgraded: ${r.failed.map((f) => f.server).join(', ')} (reasons in Baron logs; use "Install / Upgrade Baron Helper" on each).` : '',
            r.skipped.length ? `Skipped: ${r.skipped.map((x) => `${x.server} (${x.reason})`).join('; ')}.` : '',
          ].filter(Boolean).join(' ');
          if (r.failed.length) {
            prompter().warn(msg);
          } else {
            prompter().info(msg);
          }
        }
        return r;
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
          `Access: every developer who can log in as ${s.username} over SSH (own SSH key), like Remote-SSH — no per-computer keys.`,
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
    build,
    sites,
    tunnels,
    monitor,
    alertStatus,
    monitorPanel: (id: string) => MonitorPanel.get(id),
    vault,
    backupCenter: () => BackupCenterPanel.get(),
    commandErrors: () => registry.recentErrors,
    commandIds: registry.registeredIds,
    setPrompter: (p) => {
      prompterOverride = p;
    },
  };
}

export async function deactivate(): Promise<void> {
  // Stop live streams and close shared SSH master connections so nothing lingers after VS Code exits.
  dockerRef?.stopAll();
  tunnelsRef?.dispose();
  monitorRef?.dispose();
  await connectionsRef?.disconnectAll();
}
