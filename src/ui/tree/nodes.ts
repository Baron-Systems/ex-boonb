import * as vscode from 'vscode';
import { ServerRecord } from '../../core/model/server';
import type { ConnState } from '../../transport/ConnectionManager';
import type { ProfileSummary } from '../../profiles/ProfileService';
import type { ContainerInfo, ImageInfo, NetworkInfo, VolumeInfo } from '../../docker/inventory';
import type { BackupInfo, SiteRecord } from '../../sites/model';
import type { VaultBackup } from '../../backup/model';

/**
 * Tree node model. Pure data + a toTreeItem() — the provider decides children.
 * contextValue conventions (used by package.json menus):
 *   server.<status>.<environment>.<conn>   e.g. server.verified.production.connected
 *   section.<kind>                    e.g. section.sites
 *   info / placeholder
 */
export type SectionKind =
  | 'overview'
  | 'sites'
  | 'infrastructure'
  | 'profiles'
  | 'vault'
  | 'infra.containers'
  | 'infra.images'
  | 'infra.databases'
  | 'infra.redis'
  | 'infra.networks'
  | 'infra.volumes'
  | 'infra.proxy';

export type BaronNode =
  | ServerNode
  | SectionNode
  | InfoNode
  | PlaceholderNode
  | ContainerGroupNode
  | ContainerNode
  | ImageNode
  | NetworkNode
  | VolumeNode
  | ProfileNode
  | SiteNode
  | BackupsNode
  | BackupNode
  | VaultSourceNode
  | VaultSiteNode
  | VaultBackupNode;

export class ServerNode {
  readonly type = 'server' as const;
  constructor(
    readonly server: ServerRecord,
    readonly isActive: boolean,
    readonly conn: ConnState = { state: 'disconnected' },
    /** Phase 8: current alerts of this server */
    readonly alertCount = 0,
    /** Phase 11: the chosen Build Server */
    readonly isBuild = false,
  ) {}

  toTreeItem(): vscode.TreeItem {
    const s = this.server;
    const item = new vscode.TreeItem(s.name, vscode.TreeItemCollapsibleState.Collapsed);
    item.id = `server:${s.id}`;
    const connText =
      this.conn.state === 'connected'
        ? `connected${this.conn.latencyMs !== undefined ? ` ${this.conn.latencyMs}ms` : ''}`
        : this.conn.state === 'error'
          ? 'error'
          : this.conn.state === 'connecting'
            ? 'connecting…'
            : s.status === 'verified'
              ? 'disconnected'
              : 'host key not verified';
    item.description = `${this.alertCount ? `⚠ ${this.alertCount} alert${this.alertCount === 1 ? '' : 's'} · ` : ''}${s.username}@${s.host}${s.port !== 22 ? `:${s.port}` : ''} · ${connText}${this.isActive ? ' · active' : ''}${this.isBuild ? ' · ★ build server' : ''}`;
    // Phase 9: a backup server has its own menus (vault.…): no sites, Docker or profiles there
    item.contextValue = `${s.role === 'backup' ? 'vault' : 'server'}.${s.status}.${s.environment}.${this.conn.state}`;
    const envColor = s.environment === 'production' ? 'charts.red' : s.environment === 'staging' ? 'charts.yellow' : 'charts.green';
    item.iconPath =
      this.conn.state === 'connected'
        ? new vscode.ThemeIcon('vm-running', new vscode.ThemeColor('testing.iconPassed'))
        : this.conn.state === 'error'
          ? new vscode.ThemeIcon('vm-outline', new vscode.ThemeColor('testing.iconFailed'))
          : this.conn.state === 'connecting'
            ? new vscode.ThemeIcon('loading~spin')
            : s.status === 'verified'
              ? new vscode.ThemeIcon(s.role === 'backup' ? 'archive' : 'server', new vscode.ThemeColor(envColor))
              : new vscode.ThemeIcon('unverified', new vscode.ThemeColor('list.warningForeground'));
    const md = new vscode.MarkdownString(undefined, true);
    md.appendMarkdown(`**${escapeMd(s.name)}** — ${s.environment}${s.role === 'backup' ? ' · backup server' : ''}\n\n`);
    md.appendMarkdown(`- Endpoint: \`${s.username}@${s.host}:${s.port}\`${s.sshConfigAlias ? ` (alias \`${s.sshConfigAlias}\`)` : ''}\n`);
    md.appendMarkdown(`- Host key: ${s.hostKey ? `\`${s.hostKey.sha256}\` (${s.hostKey.method})` : '**not verified**'}\n`);
    md.appendMarkdown(`- Connection: ${connText}${this.conn.state === 'error' ? ` — ${escapeMd(this.conn.message)}` : ''}\n`);
    item.tooltip = md;
    return item;
  }
}

export class SectionNode {
  readonly type = 'section' as const;
  constructor(
    readonly serverId: string,
    readonly kind: SectionKind,
    readonly label: string,
    readonly icon: string,
    readonly description?: string,
  ) {}

  toTreeItem(): vscode.TreeItem {
    const item = new vscode.TreeItem(this.label, vscode.TreeItemCollapsibleState.Collapsed);
    item.id = `section:${this.serverId}:${this.kind}`;
    item.description = this.description;
    item.contextValue = `section.${this.kind}`;
    item.iconPath = new vscode.ThemeIcon(this.icon);
    return item;
  }
}

export class InfoNode {
  readonly type = 'info' as const;
  constructor(
    readonly id: string,
    readonly label: string,
    readonly value: string,
    readonly icon: string,
    readonly tooltip?: string,
    readonly command?: vscode.Command,
    readonly iconColor?: string,
  ) {}

  toTreeItem(): vscode.TreeItem {
    const item = new vscode.TreeItem(this.label, vscode.TreeItemCollapsibleState.None);
    item.id = this.id;
    item.description = this.value;
    item.contextValue = 'info';
    item.iconPath = new vscode.ThemeIcon(this.icon, this.iconColor ? new vscode.ThemeColor(this.iconColor) : undefined);
    item.tooltip = this.tooltip ?? `${this.label}: ${this.value}`;
    if (this.command) {
      item.command = this.command;
    }
    return item;
  }
}

export class PlaceholderNode {
  readonly type = 'placeholder' as const;
  constructor(
    readonly id: string,
    readonly label: string,
    readonly tooltip: string,
    readonly command?: vscode.Command,
  ) {}

  toTreeItem(): vscode.TreeItem {
    const item = new vscode.TreeItem(this.label, vscode.TreeItemCollapsibleState.None);
    item.id = this.id;
    if (this.command) {
      item.command = this.command;
    }
    item.contextValue = 'placeholder';
    item.iconPath = new vscode.ThemeIcon('debug-disconnect', new vscode.ThemeColor('disabledForeground'));
    item.tooltip = this.tooltip;
    return item;
  }
}

function escapeMd(s: string): string {
  return s.replace(/[\\`*_{}[\]()#+\-.!|<>]/g, '\\$&');
}

// ---------- Docker (Phase 3) ----------

export class ContainerGroupNode {
  readonly type = 'containerGroup' as const;
  constructor(readonly serverId: string, readonly group: string, readonly containers: ContainerInfo[]) {}

  toTreeItem(): vscode.TreeItem {
    const running = this.containers.filter((c) => c.state === 'running').length;
    const item = new vscode.TreeItem(this.group, vscode.TreeItemCollapsibleState.Expanded);
    item.id = `cg:${this.serverId}:${this.group}`;
    item.description = `${running}/${this.containers.length} running`;
    item.contextValue = 'containerGroup';
    item.iconPath = new vscode.ThemeIcon(this.group.startsWith('site:') ? 'globe' : this.group.startsWith('project:') ? 'layers' : 'package');
    return item;
  }
}

export class ContainerNode {
  readonly type = 'container' as const;
  constructor(readonly serverId: string, readonly c: ContainerInfo) {}

  toTreeItem(): vscode.TreeItem {
    const c = this.c;
    const item = new vscode.TreeItem(c.name, vscode.TreeItemCollapsibleState.None);
    item.id = `ct:${this.serverId}:${c.id}`;
    item.description = `${c.image} · ${c.status}${c.stats ? ` · CPU ${c.stats.cpu} · ${c.stats.mem}` : ''}`;
    item.contextValue = `container.${c.state === 'running' ? 'running' : 'stopped'}.${c.baronManaged ? 'managed' : 'unmanaged'}`;
    const color = c.state === 'running' ? (c.health === 'unhealthy' ? 'list.warningForeground' : 'testing.iconPassed') : c.state === 'restarting' ? 'list.warningForeground' : 'disabledForeground';
    item.iconPath = new vscode.ThemeIcon(c.state === 'running' ? 'vm-running' : 'vm-outline', new vscode.ThemeColor(color));
    const md = new vscode.MarkdownString(undefined, true);
    md.appendMarkdown(`**${escapeMd(c.name)}** — ${c.status}\n\n`);
    md.appendMarkdown(`- Image: \`${c.image}\`\n- ID: \`${c.id.slice(0, 12)}\`\n- Restart policy: ${c.restartPolicy}\n`);
    if (c.composeProject) {
      md.appendMarkdown(`- Compose: ${escapeMd(c.composeProject)} / ${escapeMd(c.composeService ?? '?')}\n`);
    }
    if (c.baronSite) {
      md.appendMarkdown(`- Baron site: ${escapeMd(c.baronSite)}\n`);
    }
    md.appendMarkdown(`- Networks: ${c.networks.join(', ') || '—'}\n- Volumes: ${c.volumes.join(', ') || '—'}\n- Ports: ${c.ports.join(', ') || '—'}\n`);
    if (c.stats) {
      md.appendMarkdown(`- CPU ${c.stats.cpu} · Mem ${c.stats.mem} (${c.stats.memPerc}) · Net ${c.stats.net} · Block ${c.stats.block}\n`);
    }
    item.tooltip = md;
    return item;
  }
}

export class ImageNode {
  readonly type = 'image' as const;
  constructor(readonly serverId: string, readonly img: ImageInfo, readonly usedBy: number) {}

  toTreeItem(): vscode.TreeItem {
    const item = new vscode.TreeItem(this.img.repoTags[0] ?? `<untagged> ${this.img.id.slice(7, 19)}`, vscode.TreeItemCollapsibleState.None);
    item.id = `img:${this.serverId}:${this.img.id}`;
    item.description = `${this.img.size} · ${this.img.created}${this.usedBy ? ` · used by ${this.usedBy}` : ' · unused'}`;
    item.contextValue = `image.${this.usedBy ? 'inuse' : 'unused'}`;
    item.iconPath = new vscode.ThemeIcon('file-binary');
    item.tooltip = `${this.img.repoTags.join(', ') || 'untagged'}\n${this.img.id}`;
    return item;
  }
}

export class NetworkNode {
  readonly type = 'network' as const;
  constructor(readonly serverId: string, readonly net: NetworkInfo, readonly attached: number) {}

  toTreeItem(): vscode.TreeItem {
    const n = this.net;
    const item = new vscode.TreeItem(n.name, vscode.TreeItemCollapsibleState.None);
    item.id = `net:${this.serverId}:${n.id}`;
    item.description = `${n.driver}${n.internal ? ' · internal' : ''} · ${this.attached} container(s)`;
    item.contextValue = `network.${['bridge', 'host', 'none'].includes(n.name) ? 'default' : this.attached ? 'inuse' : 'unused'}`;
    item.iconPath = new vscode.ThemeIcon('type-hierarchy');
    return item;
  }
}

export class VolumeNode {
  readonly type = 'volume' as const;
  constructor(readonly serverId: string, readonly vol: VolumeInfo, readonly usedBy: string[]) {}

  toTreeItem(): vscode.TreeItem {
    const item = new vscode.TreeItem(this.vol.name, vscode.TreeItemCollapsibleState.None);
    item.id = `vol:${this.serverId}:${this.vol.name}`;
    item.description = `${this.vol.driver}${this.usedBy.length ? ` · used by ${this.usedBy.join(', ')}` : ' · unused'}`;
    item.contextValue = `volume.${this.usedBy.length ? 'inuse' : 'unused'}`;
    item.iconPath = new vscode.ThemeIcon('archive');
    return item;
  }
}

// ---------- Framework Profiles (Phase 4c) ----------

export class ProfileNode {
  readonly type = 'profile' as const;
  constructor(readonly serverId: string, readonly p: ProfileSummary) {}

  get broken(): boolean {
    return Object.values(this.p.integrity).some((x) => x.length);
  }

  toTreeItem(): vscode.TreeItem {
    const l = this.p.latest;
    const item = new vscode.TreeItem(l?.name ?? this.p.id, vscode.TreeItemCollapsibleState.Collapsed);
    item.id = `profile:${this.serverId}:${this.p.id}`;
    item.description = `rev ${this.p.revisions.at(-1)} · ${l?.apps.length ?? 0} app(s) · ${l?.hash.slice(0, 10) ?? '?'}${this.broken ? ' · INTEGRITY PROBLEM' : ''}`;
    item.contextValue = 'profile';
    item.iconPath = new vscode.ThemeIcon(this.broken ? 'warning' : 'package', this.broken ? new vscode.ThemeColor('testing.iconFailed') : undefined);
    item.tooltip = Object.entries(this.p.integrity).filter(([, x]) => x.length).map(([n, x]) => `rev ${n}: ${x.join(', ')}`).join('\n') || `${this.p.id} · revisions ${this.p.revisions.join(', ')} · intact`;
    return item;
  }
}

/** Phase 4e: a Baron site. contextValue site.<state> (e.g. site.ready) drives the menus. */
export class SiteNode {
  readonly type = 'site' as const;
  constructor(
    readonly serverId: string,
    readonly s: SiteRecord,
    readonly tunnelPort?: number,
    /** Phase 8: current alert messages of this site */
    readonly alerts: string[] = [],
  ) {}

  toTreeItem(): vscode.TreeItem {
    const item = new vscode.TreeItem(this.s.site, vscode.TreeItemCollapsibleState.Collapsed);
    item.id = `site:${this.serverId}:${this.s.site}`;
    const running = this.s.services?.filter((c) => c.State === 'running').length;
    item.description = `${this.s.state}${['creating', 'maintaining', 'restoring', 'updating'].includes(this.s.state) && this.s.step ? ` (${this.s.step})` : ''}${this.s.maintenanceMode ? ' · maintenance mode' : ''}${(this.s as { dev?: unknown }).dev ? ' · dev' : ''}${(this.s as { staging?: unknown }).staging ? ' · staging (mails muted)' : ''}${this.s.schedulerPaused ? ' · scheduler off' : ''}${this.s.domain ? ` · https://${this.s.domain.name}${this.s.domain.via === 'tunnel' ? ' (Cloudflare Tunnel)' : ''}` : ''} · ${this.s.mode} · ${this.s.tier}${this.tunnelPort ? ` · open at 127.0.0.1:${this.tunnelPort}` : ''}${running !== undefined && this.s.services?.length ? ` · ${running}/${this.s.services.length} up` : ''}`;
    item.contextValue = `site.${this.s.state}${this.s.previous ? '.prev' : ''}`;
    const icon: string = ({ ready: 'globe', creating: 'loading~spin', failed: 'error', removed: 'circle-slash', updating: 'sync~spin', 'rolling-back': 'history', 'update-failed': 'error', restoring: 'history', maintaining: 'tools' } as Record<string, string>)[this.s.state] ?? 'globe';
    item.iconPath = new vscode.ThemeIcon(icon, /failed/.test(this.s.state) ? new vscode.ThemeColor('testing.iconFailed') : undefined);
    item.tooltip = `${this.s.site}\n${this.s.image} · ${this.s.project}\n${this.s.message ?? ''}${this.alerts.map((a) => `\n⚠ ${a}`).join('')}`.trim();
    if (this.alerts.length) {
      item.description = `⚠ ${item.description}`;
      if (!/failed/.test(this.s.state)) {
        item.iconPath = new vscode.ThemeIcon('warning', new vscode.ThemeColor('list.warningForeground'));
      }
    }
    return item;
  }
}

/** Phase 7: "Backups" under a site (contextValue backups). */
export class BackupsNode {
  readonly type = 'backups' as const;
  constructor(readonly serverId: string, readonly site: string, readonly summary?: string) {}

  toTreeItem(): vscode.TreeItem {
    const item = new vscode.TreeItem('Backups', vscode.TreeItemCollapsibleState.Collapsed);
    item.id = `backups:${this.serverId}:${this.site}`;
    item.description = this.summary;
    item.contextValue = 'backups';
    item.iconPath = new vscode.ThemeIcon('archive');
    return item;
  }
}

const SIZE = (n: number) => (n >= 1024 ** 3 ? `${(n / 1024 ** 3).toFixed(1)} GiB` : `${Math.max(1, Math.round(n / 1024 ** 2))} MiB`);

/** One backup (contextValue backup). */
export class BackupNode {
  readonly type = 'backup' as const;
  constructor(readonly serverId: string, readonly site: string, readonly b: BackupInfo, readonly offsite?: 'sent' | 'pending') {}

  toTreeItem(): vscode.TreeItem {
    const when = /^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})/.exec(this.b.id);
    const item = new vscode.TreeItem(when ? `${when[1]}-${when[2]}-${when[3]} ${when[4]}:${when[5]} UTC` : this.b.id, vscode.TreeItemCollapsibleState.None);
    item.id = `backup:${this.serverId}:${this.site}:${this.b.id}`;
    item.description = `${this.b.kind} · ${SIZE(this.b.size)}${this.b.manifest ? '' : ' · no manifest'}${this.offsite === 'sent' ? ' · ☁ offsite' : this.offsite === 'pending' ? ' · not offsite yet' : ''}`;
    item.contextValue = 'backup';
    item.iconPath = new vscode.ThemeIcon(this.b.kind === 'scheduled' ? 'clock' : this.b.kind === 'uploaded' ? 'cloud-upload' : 'file-zip');
    item.tooltip = `${this.b.id}\n${this.b.files.join('\n')}${this.b.versions ? `\n${Object.entries(this.b.versions).map(([a, v]) => `${a} ${v}`).join(', ')}` : ''}`;
    return item;
  }
}

/**
 * 1.1.8: the offsite copies on a backup server, browsable: site server → site → copy. The fields vaultId / sourceId /
 * site / backupId are read by the offsite commands (Restore, Verify, Download, Delete, Recreate Profile), so a command
 * started from a copy asks nothing about which copy.
 */
export class VaultSourceNode {
  readonly type = 'vaultSource' as const;
  constructor(readonly vaultId: string, readonly sourceId: string, readonly label: string, readonly value: string, readonly authorized: boolean, readonly tooltip: string) {}

  toTreeItem(): vscode.TreeItem {
    const item = new vscode.TreeItem(this.label, vscode.TreeItemCollapsibleState.Collapsed);
    item.id = `vault:${this.vaultId}:src:${this.sourceId}`;
    item.description = this.value;
    item.contextValue = 'vaultSource';
    item.iconPath = new vscode.ThemeIcon(this.authorized ? 'vm' : 'circle-slash');
    item.tooltip = this.tooltip;
    return item;
  }
}

export class VaultSiteNode {
  readonly type = 'vaultSite' as const;
  constructor(readonly vaultId: string, readonly sourceId: string, readonly site: string, readonly copies: VaultBackup[]) {}

  toTreeItem(): vscode.TreeItem {
    const item = new vscode.TreeItem(this.site, vscode.TreeItemCollapsibleState.Collapsed);
    item.id = `vault:${this.vaultId}:src:${this.sourceId}:site:${this.site}`;
    const newest = this.copies[0]?.backup;
    item.description = `${this.copies.length} copy(ies)${newest ? ` · newest ${offsiteWhen(newest)}` : ''}`;
    item.contextValue = 'vaultSite';
    item.iconPath = new vscode.ThemeIcon('globe');
    return item;
  }
}

export class VaultBackupNode {
  readonly type = 'vaultBackup' as const;
  readonly backupId: string;
  constructor(readonly vaultId: string, readonly sourceId: string, readonly site: string, readonly copy: VaultBackup) {
    this.backupId = copy.backup;
  }

  toTreeItem(): vscode.TreeItem {
    const item = new vscode.TreeItem(offsiteWhen(this.copy.backup), vscode.TreeItemCollapsibleState.None);
    item.id = `vault:${this.vaultId}:src:${this.sourceId}:site:${this.site}:${this.copy.backup}`;
    item.description = `${this.copy.kind} · ${SIZE(this.copy.size)}${this.copy.hasProfile ? '' : ' · no profile'}`;
    item.contextValue = 'offsiteBackup';
    item.iconPath = new vscode.ThemeIcon(this.copy.kind === 'scheduled' ? 'clock' : 'cloud');
    item.tooltip = [
      this.copy.backup,
      ...(this.copy.versions ? [Object.entries(this.copy.versions).map(([a, v]) => `${a} ${v}`).join(', ')] : []),
      ...(this.copy.receivedAt ? [`received ${this.copy.receivedAt}`] : []),
      'Right-click: Restore · Verify · Download · Delete · Recreate Profile',
    ].join('\n');
    return item;
  }
}

/** "20261201-020000-scheduled" → "2026-12-01 02:00 UTC" */
export function offsiteWhen(id: string): string {
  const m = /^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})/.exec(id);
  return m ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]} UTC` : id;
}
