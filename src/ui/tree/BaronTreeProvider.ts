import * as vscode from 'vscode';
import { ServerStore } from '../../core/config/serverStore';
import { ServerRecord } from '../../core/model/server';
import { detectedDatabases, detectedProxies, detectedRedis, diskFor } from '../../preflight/evaluate';
import { PreflightReport } from '../../preflight/types';
import type { ConnState } from '../../transport/ConnectionManager';
import type { InspectResult } from '../../baron/BaronStateService';
import type { ProfileSummary } from '../../profiles/ProfileService';
import { DockerInventory, groupOf } from '../../docker/inventory';
import {
  BaronNode,
  ContainerGroupNode,
  ContainerNode,
  ImageNode,
  InfoNode,
  NetworkNode,
  PlaceholderNode,
  ProfileNode,
  SectionKind,
  SectionNode,
  BackupNode,
  BackupsNode,
  ServerNode,
  SiteNode,
  VaultBackupNode,
  VaultSiteNode,
  VaultSourceNode,
  VolumeNode,
} from './nodes';
import { backupProblem, certificateLabel, SiteRecord } from '../../sites/model';
import { bytes, offsiteProblem, OffsiteStatus, VaultStatus } from '../../backup/model';

import { describeAccess, HelperStatus } from '../../helper/HelperService';

const INFRA_SECTIONS: { kind: SectionKind; label: string; icon: string }[] = [
  { kind: 'infra.containers', label: 'Containers', icon: 'package' },
  { kind: 'infra.images', label: 'Images', icon: 'file-binary' },
  { kind: 'infra.databases', label: 'Databases', icon: 'database' },
  { kind: 'infra.redis', label: 'Redis', icon: 'layers' },
  { kind: 'infra.networks', label: 'Networks', icon: 'type-hierarchy' },
  { kind: 'infra.volumes', label: 'Volumes', icon: 'archive' },
  { kind: 'infra.proxy', label: 'Reverse Proxy', icon: 'globe' },
];

export interface TreeSources {
  store: ServerStore;
  activeServerId: () => string | undefined;
  connState: (serverId: string) => ConnState;
  preflight: (serverId: string) => PreflightReport | undefined;
  docker?: (serverId: string) => DockerInventory | undefined;
  dockerLive?: (serverId: string) => boolean;
  baron?: (serverId: string) => InspectResult | undefined;
  profiles?: (serverId: string) => ProfileSummary[] | undefined;
  helper?: (serverId: string) => HelperStatus | undefined;
  sites?: (serverId: string) => SiteRecord[] | undefined;
  tunnelPort?: (serverId: string, site: string) => number | undefined;
  backups?: (serverId: string, site: string) => import('../../sites/model').BackupList | undefined;
  /** Phase 8: current alerts per server */
  alerts?: (serverId: string) => import('../../monitor/model').Alert[];
  /** Phase 9 */
  vault?: (serverId: string) => import('../../backup/model').VaultStatus | undefined;
  offsite?: (serverId: string) => import('../../backup/model').OffsiteStatus | undefined;
  /** 1.1.8: offsite copies of one site server on a backup server (cached; `loadVaultList` fills it) */
  vaultList?: (vaultId: string, sourceId: string) => import('../../backup/model').VaultBackup[] | undefined;
  loadVaultList?: (vaultId: string, sourceId: string) => void;
  /** Phase 11: the chosen Build Server (its profiles are shown in the shared Framework Profiles view) */
  buildServerId?: () => string | undefined;
}

const GB = 1024 ** 3;
const gb = (b?: number) => (b === undefined ? '?' : `${(b / GB).toFixed(1)} GB`);
const time = (iso: string) => new Date(iso).toLocaleString();

export class BaronTreeProvider implements vscode.TreeDataProvider<BaronNode> {
  private readonly emitter = new vscode.EventEmitter<BaronNode | undefined | void>();
  readonly onDidChangeTreeData = this.emitter.event;

  constructor(private readonly src: TreeSources) {}

  refresh(): void {
    this.emitter.fire();
  }

  dispose(): void {
    this.emitter.dispose();
  }

  getTreeItem(node: BaronNode): vscode.TreeItem {
    return node.toTreeItem();
  }

  /**
   * Phase 11: with a Build Server chosen, its profiles appear in the shared "Framework Profiles" view, not under the server;
   * another server shows its own (older, local) profiles only when it has some. Without a Build Server: as before.
   */
  private profilesSection(serverId: string): SectionNode[] {
    const list = this.src.profiles?.(serverId);
    const count = list ? `${list.length}` : undefined;
    const bs = this.src.buildServerId?.();
    if (!bs) {
      return [new SectionNode(serverId, 'profiles', 'Framework Profiles', 'package', count)];
    }
    return serverId !== bs && list?.length ? [new SectionNode(serverId, 'profiles', 'Framework Profiles (local)', 'package', count)] : [];
  }

  /** The shared view: the Build Server's profiles (empty → the view's welcome text offers to choose a Build Server). */
  sharedProfiles(): BaronNode[] {
    const bs = this.src.buildServerId?.();
    const server = bs ? this.src.store.get(bs) : undefined;
    if (!server) {
      return [];
    }
    return this.sectionChildren(new SectionNode(server.id, 'profiles', 'Framework Profiles', 'package'));
  }

  getChildren(node?: BaronNode): BaronNode[] {
    if (!node) {
      const active = this.src.activeServerId();
      return this.src.store
        .list()
        .sort((a, b) => a.name.localeCompare(b.name))
        .map((s) => new ServerNode(s, s.id === active, this.src.connState(s.id), this.src.alerts?.(s.id).length ?? 0, s.id === this.src.buildServerId?.()));
    }
    switch (node.type) {
      case 'server': {
        const r = this.src.preflight(node.server.id);
        const inv = this.src.docker?.(node.server.id);
        const snap = this.src.dockerLive?.(node.server.id)
          ? `● live${inv ? ` · ${time(inv.collectedAt)}` : ''}`
          : inv
            ? `docker ${time(inv.collectedAt)}`
            : r
              ? `preflight ${time(r.collectedAt)}`
              : undefined;
        if (node.server.role === 'backup') {
          const v = this.src.vault?.(node.server.id);
          return [
            new SectionNode(node.server.id, 'overview', 'Overview', 'info'),
            new SectionNode(node.server.id, 'vault', 'Backup Storage', 'archive', v?.prepared ? `${bytes(v.free ?? 0)} free · ${(v.servers ?? []).filter((x) => x.authorized).length} server(s)` : undefined),
          ];
        }
        return [
          new SectionNode(node.server.id, 'overview', 'Overview', 'info'),
          new SectionNode(node.server.id, 'sites', 'Sites', 'globe'),
          new SectionNode(node.server.id, 'infrastructure', 'Infrastructure', 'server-environment', snap),
          ...this.profilesSection(node.server.id),
        ];
      }
      case 'section':
        return this.sectionChildren(node);
      case 'profile': {
        const l = node.p.latest;
        if (!l) {
          return [];
        }
        const pid = `pf:${node.serverId}:${node.p.id}`;
        return [
          new InfoNode(`${pid}:fw`, 'Framework', `${l.framework.repoUrl.replace(/^https:\/\//, '')} ${l.framework.branch}@${l.framework.commit.slice(0, 7)} (${l.framework.version ?? '?'})`, 'symbol-namespace'),
          ...l.apps.map((a, i) => new InfoNode(`${pid}:a${i}`, a.name, `${a.branch}@${a.commit.slice(0, 7)}${a.version ? ` (${a.version})` : ''}`, a.auth === 'deployKey' ? 'lock' : 'repo')),
          new InfoNode(`${pid}:rt`, 'Runtime', `Python ${l.runtime.python} · Node ${l.runtime.node}`, 'symbol-property'),
          new InfoNode(`${pid}:bi`, 'Base image', `${l.builder.baseImage}@${l.builder.baseImageDigest.slice(0, 19)}`, 'file-binary'),
          new InfoNode(`${pid}:h`, 'Hash', l.hash, 'shield'),
        ];
      }
      case 'site': {
        const x = node.s;
        const sid = `site:${node.serverId}:${x.site}`;
        return [
          new InfoNode(`${sid}:img`, 'Image', x.image, 'file-binary'),
          new InfoNode(`${sid}:apps`, 'Applications', ['frappe', ...x.apps].join(', '), 'extensions'),
          new InfoNode(`${sid}:mode`, 'Mode / size', `${x.mode} · ${x.tier}`, 'settings'),
          new InfoNode(`${sid}:net`, 'Network', `${x.subnet} · 127.0.0.1:${x.port} on the server`, 'plug'),
          new InfoNode(`${sid}:dom`, 'Domain', x.domain ? `https://${x.domain.name}${x.domain.www ? ' (+ www)' : ''} · ${certificateLabel(x.certificate)}` : 'none — Open Site uses the SSH tunnel', x.domain ? 'lock' : 'unlock'),
          ...(x.message ? [new InfoNode(`${sid}:msg`, 'Message', x.message, 'warning')] : []),
          ...offsiteNode(sid, this.src.offsite?.(node.serverId), x.site),
          ...(x.state === 'removed' ? [] : [new BackupsNode(node.serverId, x.site, (() => {
            const v = this.src.backups?.(node.serverId, x.site);
            const problem = backupProblem(v);
            return v ? `${problem ? '⚠ ' + problem + ' · ' : ''}${v.backups.length}${v.schedule ? ` · daily ${v.schedule.hour}:00` : ' · no schedule'}` : undefined;
          })())]),
        ];
      }
      case 'backups': {
        const v = this.src.backups?.(node.serverId, node.site);
        if (!v) {
          return [new PlaceholderNode(`ph:bk:${node.serverId}:${node.site}`, 'Load backups', 'Read the backup list from the server.',
            { title: 'Refresh Backups', command: 'baron.backups.refresh', arguments: [{ serverId: node.serverId, site: node.site }] })];
        }
        return v.backups.length
          ? v.backups.map((b) => {
            const o = this.src.offsite?.(node.serverId);
            const os = o?.configured ? o.sites.find((x) => x.site === node.site) : undefined;
            return new BackupNode(node.serverId, node.site, b, os ? (os.sent.includes(b.id) ? 'sent' : os.pending.includes(b.id) ? 'pending' : undefined) : undefined);
          })
          : [new PlaceholderNode(`ph:bk0:${node.serverId}:${node.site}`, 'No backups yet — Backup Now', 'Create one from the menu.',
            { title: 'Backup Now', command: 'baron.backups.now', arguments: [{ serverId: node.serverId, site: node.site }] })];
      }
      case 'vaultSource': {
        const list = this.src.vaultList?.(node.vaultId, node.sourceId);
        if (!list) {
          this.src.loadVaultList?.(node.vaultId, node.sourceId);
          return [new PlaceholderNode(`ph:vl:${node.vaultId}:${node.sourceId}`, 'Loading offsite copies…', 'Reading the list from the backup server.')];
        }
        const sites = [...new Set(list.map((x) => x.site))].sort();
        return sites.length
          ? sites.map((site) => new VaultSiteNode(node.vaultId, node.sourceId, site, list.filter((x) => x.site === site).sort((a, b) => b.backup.localeCompare(a.backup))))
          : [new PlaceholderNode(`ph:vl0:${node.vaultId}:${node.sourceId}`, 'No offsite copies', 'Nothing was received from this server yet (or the list could not be read: see Baron logs).')];
      }
      case 'vaultSite':
        return node.copies.map((c) => new VaultBackupNode(node.vaultId, node.sourceId, node.site, c));
      case 'containerGroup':
        return node.containers.map((c) => new ContainerNode(node.serverId, c));
      default:
        return [];
    }
  }

  private sectionChildren(node: SectionNode): BaronNode[] {
    const server = this.src.store.get(node.serverId);
    if (!server) {
      return [];
    }
    const report = this.src.preflight(server.id);
    if (node.kind === 'overview') {
      return [
        ...overviewNodes(server, this.src.connState(server.id)),
        ...dockerAccessNode(server, this.src.helper?.(server.id)),
        ...baronNode(server, this.src.baron?.(server.id)),
        ...preflightOverview(server, report),
      ];
    }
    if (node.kind === 'profiles') {
      const list = this.src.profiles?.(server.id);
      if (!list) {
        return [new PlaceholderNode(`ph:${server.id}:profiles`, 'Connect to list profiles', 'Profiles are read from /opt/baron/profiles on the server.')];
      }
      return list.length
        ? list.map((p) => new ProfileNode(server.id, p))
        : [new PlaceholderNode(`ph:${server.id}:profiles-empty`, 'No profiles yet — New Framework Profile…', 'Create one from the section menu.', { title: 'New Framework Profile', command: 'baron.profiles.new', arguments: [{ serverId: server.id }] })];
    }
    if (node.kind === 'vault') {
      return vaultNodes(server, this.src.vault?.(server.id), this.src.store.list());
    }
    if (node.kind === 'infrastructure') {
      return INFRA_SECTIONS.map((s) => new SectionNode(server.id, s.kind, s.label, s.icon));
    }
    if (node.kind === 'sites') {
      const list = this.src.sites?.(server.id);
      const existing = report?.facts.benchConfigs ?? [];
      const benches = existing.map((p, i) => new InfoNode(`bench:${server.id}:${i}`, p.replace(/\/sites\/common_site_config\.json$/, ''),
        'existing bench (not managed by Baron)', 'folder-library'));
      if (!list) {
        return [new PlaceholderNode(`ph:${server.id}:sites`, 'Connect to list sites', 'Sites are read from the server through Baron Helper.',
          { title: 'Refresh Sites', command: 'baron.sites.refresh', arguments: [{ serverId: server.id }] }), ...benches];
      }
      return [
        ...(list.length ? list.map((x) => new SiteNode(server.id, x, this.src.tunnelPort?.(server.id, x.site), (this.src.alerts?.(server.id) ?? []).filter((a) => a.site === x.site).map((a) => a.message)))
          : [new PlaceholderNode(`ph:${server.id}:sites-empty`, 'No sites yet — New Site…', 'Create one from a built image.',
            { title: 'New Site', command: 'baron.sites.new', arguments: [{ serverId: server.id }] })]),
        ...benches,
      ];
    }
    const inv = this.src.docker?.(server.id);
    if (inv?.accessible) {
      const live = liveNodes(server, node.kind, inv);
      if (live) {
        return live;
      }
    }
    return infraNodes(server, node.kind, report);
  }
}

/** Nodes from the live Docker inventory (Phase 3). Undefined → fall back to the preflight snapshot. */
function liveNodes(s: ServerRecord, kind: SectionKind, inv: DockerInventory): BaronNode[] | undefined {
  const p = `live:${s.id}:${kind}`;
  const empty = (label: string) => [new PlaceholderNode(`${p}:empty`, label, 'Live Docker inventory.')];
  switch (kind) {
    case 'infra.containers': {
      if (!inv.containers.length) {
        return empty('No containers');
      }
      const groups = new Map<string, typeof inv.containers>();
      for (const c of inv.containers) {
        const g = groupOf(c);
        groups.set(g, [...(groups.get(g) ?? []), c]);
      }
      return [...groups.entries()]
        .sort(([a], [b]) => (a === 'standalone' ? 1 : b === 'standalone' ? -1 : a.localeCompare(b)))
        .map(([g, cs]) => new ContainerGroupNode(s.id, g, cs.sort((a, b) => a.name.localeCompare(b.name))));
    }
    case 'infra.images':
      return inv.images.length
        ? inv.images.map((i) => new ImageNode(s.id, i, inv.containers.filter((c) => c.imageId === i.id).length))
        : empty('No images');
    case 'infra.networks':
      return inv.networks.map((n) => new NetworkNode(s.id, n, inv.containers.filter((c) => c.networks.includes(n.name)).length));
    case 'infra.volumes':
      return inv.volumes.length
        ? inv.volumes.map((v) => new VolumeNode(s.id, v, inv.containers.filter((c) => c.volumes.includes(v.name)).map((c) => c.name)))
        : empty('No volumes');
    default:
      return undefined;
  }
}

const runPreflight = (id: string): vscode.Command => ({ title: 'Run Preflight', command: 'baron.runPreflight', arguments: [id] });

export function overviewNodes(s: ServerRecord, conn: ConnState = { state: 'disconnected' }): InfoNode[] {
  const p = `info:${s.id}`;
  const auth = s.sshConfigAlias
    ? `ssh config alias "${s.sshConfigAlias}"`
    : [s.useAgent ? 'ssh-agent' : undefined, s.identityFile ? s.identityFile : undefined].filter(Boolean).join(' + ');
  const connValue =
    conn.state === 'connected' ? `connected${conn.latencyMs !== undefined ? ` (${conn.latencyMs}ms)` : ''}` :
    conn.state === 'error' ? `error: ${conn.message}` : conn.state === 'connecting' ? 'connecting…' : 'not connected';
  return [
    new InfoNode(`${p}:endpoint`, 'Endpoint', `${s.host}:${s.port}`, 'plug'),
    new InfoNode(`${p}:user`, 'User', s.username, 'account'),
    new InfoNode(`${p}:auth`, 'Authentication', auth, 'key'),
    new InfoNode(`${p}:env`, 'Environment', s.environment + (s.testTarget ? ' (test target)' : ''), 'tag'),
    new InfoNode(
      `${p}:hostkey`,
      'Host key',
      s.hostKey ? `${s.hostKey.algorithm} ${s.hostKey.sha256} (${s.hostKey.method})` : 'not verified — click to verify',
      s.hostKey ? 'verified' : 'unverified',
      s.hostKey ? `Pinned ${time(s.hostKey.verifiedAt)} via ${s.hostKey.method}` : 'Verify and pin the server host key before connecting.',
      s.hostKey ? undefined : { title: 'Verify Host Key', command: 'baron.verifyHostKey', arguments: [s.id] },
      s.hostKey ? undefined : 'list.warningForeground',
    ),
    new InfoNode(`${p}:status`, 'Connection', connValue, conn.state === 'connected' ? 'vm-running' : 'debug-disconnect', undefined, undefined,
      conn.state === 'error' ? 'testing.iconFailed' : undefined),
    ...(s.tags.length ? [new InfoNode(`${p}:tags`, 'Tags', s.tags.join(', '), 'symbol-keyword')] : []),
  ];
}

/** Persistent Docker access state (Phase 4d.0): verified helper, or a read-only warning. */
function dockerAccessNode(s: ServerRecord, h: HelperStatus | undefined): BaronNode[] {
  if (!h) {
    return [];
  }
  const id = `dockeraccess:${s.id}`;
  const verified = h.state === 'helper-verified';
  const failed = h.state === 'helper-integrity-failed';
  const tip = [
    describeAccess(h),
    ...(h.installed ? h.problems.map((p) => `✗ ${p}`) : []),
    ...h.warnings.map((w) => `! ${w}`),
    h.state === 'legacy-group' ? 'Docker group access is root-equivalent. Baron stays read-only here until Baron Helper is installed.' : '',
  ].filter(Boolean).join('\n');
  const cmd = verified || failed
    ? { title: 'Check Docker Access', command: 'baron.helper.check', arguments: [s.id] }
    : { title: 'Install Baron Helper', command: 'baron.helper.install', arguments: [s.id] };
  return [new InfoNode(id, 'Docker access', describeAccess(h) + (h.warnings.length ? ' ⚠' : ''), failed ? 'error' : verified ? 'shield' : 'warning', tip, cmd,
    failed ? 'testing.iconFailed' : verified ? 'testing.iconPassed' : 'list.warningForeground')];
}

function baronNode(s: ServerRecord, b: InspectResult | undefined): BaronNode[] {
  const id = `baron:${s.id}`;
  if (!b) {
    return [];
  }
  if (b.prepared) {
    return [new InfoNode(id, 'Baron', `prepared · state rev ${b.state!.revision} · MariaDB target ${b.state!.infra.mariadb.targetVersion}`, 'pass',
      `serverUuid ${b.state!.serverUuid}\nupdated ${b.state!.updatedAt}`, { title: 'Show Baron State', command: 'baron.server.showState', arguments: [s.id] }, 'testing.iconPassed')];
  }
  return [new InfoNode(id, 'Baron', b.pristine ? 'not prepared — click to prepare' : `layout issues (${b.issues.length}) — click to review`,
    'warning', b.issues.join('\n') || 'Not prepared.', { title: 'Prepare Server for Baron', command: 'baron.server.prepare', arguments: [s.id] }, 'list.warningForeground')];
}

function preflightOverview(s: ServerRecord, r: PreflightReport | undefined): BaronNode[] {
  const p = `pf:${s.id}`;
  if (!r) {
    return s.hostKey
      ? [new PlaceholderNode(`${p}:none`, 'No preflight yet — click to run', 'Runs a read-only inspection of the server.', runPreflight(s.id))]
      : [];
  }
  const f = r.facts;
  const disk = diskFor(f, f.docker.rootDir ?? '/var/lib/docker');
  const d = f.docker;
  const dockerValue = !d.installed ? 'not installed' : !d.accessible ? `installed, not accessible` : `${d.serverVersion}${d.composeVersion ? ` · compose ${d.composeVersion}` : ''}`;
  const s2 = r.summary;
  return [
    new InfoNode(`${p}:summary`, 'Preflight', `${s2.pass} pass · ${s2.warn} warn · ${s2.fail} fail — ${time(r.collectedAt)}`,
      s2.fail ? 'error' : s2.warn ? 'warning' : 'pass', 'Open the preflight report',
      { title: 'Show Preflight Report', command: 'baron.showPreflightReport', arguments: [s.id] },
      s2.fail ? 'testing.iconFailed' : s2.warn ? 'list.warningForeground' : 'testing.iconPassed'),
    new InfoNode(`${p}:os`, 'OS', `${f.os.prettyName ?? '?'} · ${f.arch ?? '?'}`, 'terminal-linux'),
    new InfoNode(`${p}:cpu`, 'CPU', `${f.cpu.cores ?? '?'} cores${f.load ? ` · load ${f.load.join(' ')}` : ''}`, 'chip'),
    new InfoNode(`${p}:ram`, 'Memory', `${gb(f.mem.totalBytes)} total · ${gb(f.mem.availableBytes)} available`, 'pulse'),
    new InfoNode(`${p}:disk`, 'Disk', disk ? `${gb(disk.availBytes)} free of ${gb(disk.sizeBytes)} (${disk.mount})` : '?', 'database'),
    new InfoNode(`${p}:docker`, 'Docker', dockerValue, 'package'),
  ];
}

function infraNodes(s: ServerRecord, kind: SectionKind, r: PreflightReport | undefined): BaronNode[] {
  const p = `inf:${s.id}:${kind}`;
  if (!r) {
    return [new PlaceholderNode(`${p}:none`, s.hostKey ? 'Not inspected yet — click to run preflight' : 'Verify the host key first',
      'Infrastructure is discovered by the read-only preflight.', s.hostKey ? runPreflight(s.id) : { title: 'Verify', command: 'baron.verifyHostKey', arguments: [s.id] })];
  }
  const d = r.facts.docker;
  const dockerNeeded = kind === 'infra.containers' || kind === 'infra.images' || kind === 'infra.networks' || kind === 'infra.volumes';
  if (dockerNeeded && !d.accessible) {
    return [new PlaceholderNode(`${p}:nodocker`, d.installed ? 'Docker not accessible to this user' : 'Docker not installed',
      d.accessError ?? 'Docker Engine is not installed. Installation is offered later, only with your approval.')];
  }
  const empty = (label: string) => [new PlaceholderNode(`${p}:empty`, label, 'From the last preflight snapshot.')];
  switch (kind) {
    case 'infra.images':
      return [new PlaceholderNode(`${p}:connect`, 'Connect to see images', 'Images are listed from the live Docker inventory.')];
    case 'infra.containers':
      return d.containers.length
        ? d.containers.map((c, i) => new InfoNode(`${p}:${i}`, c.name, `${c.image} · ${c.status}`, c.state === 'running' ? 'vm-running' : 'vm-outline',
            `${c.name}\n${c.image}\n${c.status}\n${c.ports}`, undefined, c.state === 'running' ? 'testing.iconPassed' : 'disabledForeground'))
        : empty('No containers');
    case 'infra.networks':
      return d.networks.length ? d.networks.map((n, i) => new InfoNode(`${p}:${i}`, n.name, `${n.driver}${n.internal ? ' · internal' : ''}`, 'type-hierarchy')) : empty('No networks');
    case 'infra.volumes':
      return d.volumes.length ? d.volumes.map((v, i) => new InfoNode(`${p}:${i}`, v.name, v.driver, 'archive')) : empty('No volumes');
    case 'infra.databases': {
      const dbs = detectedDatabases(r.facts);
      return dbs.length ? dbs.map((x, i) => new InfoNode(`${p}:${i}`, x, '', 'database')) : empty('No database servers detected');
    }
    case 'infra.redis': {
      const rs = detectedRedis(r.facts);
      return rs.length ? rs.map((x, i) => new InfoNode(`${p}:${i}`, x, '', 'layers')) : empty('No Redis detected');
    }
    case 'infra.proxy': {
      const px = detectedProxies(r.facts);
      const ports = r.facts.listeners.filter((l) => l.port === 80 || l.port === 443).map((l) => `${l.address}:${l.port}`);
      const nodes: BaronNode[] = px.map((x, i) => new InfoNode(`${p}:${i}`, x, '', 'globe'));
      nodes.push(new InfoNode(`${p}:ports`, 'Ports 80/443', ports.length ? `in use: ${ports.join(', ')}` : 'free', ports.length ? 'warning' : 'pass'));
      return nodes;
    }
    default:
      return [];
  }
}

/** Phase 9: offsite state of a site (only when the server sends backups to a backup server). */
function offsiteNode(sid: string, o: OffsiteStatus | undefined, site: string): BaronNode[] {
  if (!o?.configured) {
    return [];
  }
  const st = o.sites.find((x) => x.site === site);
  const problem = offsiteProblem(st);
  const last = st?.lastSent ? `last copy ${new Date(st.lastSent.at).toLocaleString()}` : 'nothing sent yet';
  return [new InfoNode(`${sid}:offsite`, 'Offsite', `${problem ? '⚠ ' + problem : last}${st?.pending.length ? ` · ${st.pending.length} pending` : ''} → ${o.vault ?? o.host}`,
    problem ? 'warning' : 'cloud', undefined, undefined, problem ? 'list.warningForeground' : undefined)];
}

/** Phase 9: what a backup server holds. */
function vaultNodes(s: ServerRecord, v: VaultStatus | undefined, all: ServerRecord[]): BaronNode[] {
  const p = `vault:${s.id}`;
  if (!v) {
    return [new PlaceholderNode(`${p}:load`, 'Load backup storage', 'Read the backup server status.', { title: 'Refresh', command: 'baron.vault.refresh', arguments: [{ serverId: s.id }] })];
  }
  if (!v.prepared) {
    return [new PlaceholderNode(`${p}:prep`, 'Not prepared — Prepare Backup Server…', 'Run Prepare Backup Server on this server.', { title: 'Prepare', command: 'baron.vault.prepare', arguments: [{ serverId: s.id }] })];
  }
  const used = (v.total ?? 0) - (v.free ?? 0);
  const pct = v.total ? Math.round((100 * used) / v.total) : 0;
  const names = new Map(all.map((x) => [x.id, x.name]));
  return [
    new InfoNode(`${p}:disk`, 'Disk', `${bytes(v.free ?? 0)} free of ${bytes(v.total ?? 0)} (${pct}% used)`, pct > 85 ? 'warning' : 'database', undefined, undefined, pct > 85 ? 'list.warningForeground' : undefined),
    new InfoNode(`${p}:ret`, 'Retention', `newest of the last ${v.retention?.daily ?? 30} days + ${v.retention?.monthly ?? 12} months, per site`, 'history'),
    ...(v.servers ?? []).map((x) => new VaultSourceNode(s.id, x.serverId, x.name ?? x.serverId.slice(0, 8),
      `${x.authorized ? '' : 'revoked · '}${x.backups} backup(s) · ${bytes(x.bytes)} · ${x.sites.length} site(s)${x.newest ? ` · newest ${x.newest.slice(0, 8)}` : ''}`,
      x.authorized, `${[...names.values()].includes(x.name ?? '') ? '' : 'not in this extension · '}${x.sites.join(', ') || 'no copies'}\nExpand to see every copy; right-click a copy for Restore, Verify, Download, Delete.`)),
    ...(!(v.servers ?? []).length ? [new PlaceholderNode(`${p}:none`, 'No server sends backups here yet', 'Use "Enable Offsite Backups…" on a server with sites.')] : []),
  ];
}
