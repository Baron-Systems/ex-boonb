import * as vscode from 'vscode';
import { AppAccessService } from '../../apps/AppAccessService';
import { AppStore } from '../../apps/AppStore';
import { AppDefinition, appLabel } from '../../apps/model';
import { ServerStore } from '../../core/config/serverStore';

/** Applications view: the local registry + per-server access state (deploy key, last check). */
export class AppNode {
  readonly type = 'app' as const;
  constructor(readonly app: AppDefinition) {}
  toTreeItem(): vscode.TreeItem {
    const a = this.app;
    const item = new vscode.TreeItem(appLabel(a), vscode.TreeItemCollapsibleState.Collapsed);
    item.id = `app:${a.id}`;
    item.description = `${a.visibility === 'private' ? 'private' : 'public'} · ${a.defaultBranch}${a.pinnedCommit ? ` · pinned ${a.pinnedCommit.slice(0, 7)}` : ''}`;
    item.contextValue = `app.${a.visibility}`;
    item.iconPath = new vscode.ThemeIcon(a.visibility === 'private' ? 'lock' : 'repo');
    item.tooltip = `${a.title} (${a.name}, variant ${a.variant})\n${a.repoUrl}\nbranch ${a.defaultBranch}${a.pinnedCommit ? `\npinned ${a.pinnedCommit}` : ''}`;
    return item;
  }
}

export class AppInfoNode {
  readonly type = 'appInfo' as const;
  constructor(readonly id: string, readonly label: string, readonly value: string, readonly icon: string) {}
  toTreeItem(): vscode.TreeItem {
    const item = new vscode.TreeItem(this.label, vscode.TreeItemCollapsibleState.None);
    item.id = this.id;
    item.description = this.value;
    item.tooltip = `${this.label}: ${this.value}`;
    item.iconPath = new vscode.ThemeIcon(this.icon);
    item.contextValue = 'appInfo';
    return item;
  }
}

export class AppAccessNode {
  readonly type = 'appAccess' as const;
  constructor(
    readonly serverId: string,
    readonly appId: string,
    readonly label: string,
    readonly description: string,
    readonly state: 'keyed' | 'nokey' | 'public' | 'unknown',
    readonly checkOk: boolean | undefined,
    readonly tooltip: string,
  ) {}
  toTreeItem(): vscode.TreeItem {
    const item = new vscode.TreeItem(this.label, vscode.TreeItemCollapsibleState.None);
    item.id = `access:${this.serverId}:${this.appId}`;
    item.description = this.description;
    item.tooltip = this.tooltip;
    item.contextValue = `appAccess.${this.state}`;
    item.iconPath =
      this.checkOk === true
        ? new vscode.ThemeIcon('pass', new vscode.ThemeColor('testing.iconPassed'))
        : this.checkOk === false
          ? new vscode.ThemeIcon('error', new vscode.ThemeColor('testing.iconFailed'))
          : new vscode.ThemeIcon(this.state === 'nokey' ? 'key' : 'server');
    item.command =
      this.state === 'nokey'
        ? { title: 'Set Up Deploy Key', command: 'baron.apps.setupKey', arguments: [{ serverId: this.serverId, appId: this.appId }] }
        : this.state === 'unknown'
          ? undefined
          : { title: 'Check Access', command: 'baron.apps.check', arguments: [{ serverId: this.serverId, appId: this.appId }] };
    return item;
  }
}

export type AppTreeNode = AppNode | AppInfoNode | AppAccessNode;

export class AppsTreeProvider implements vscode.TreeDataProvider<AppTreeNode> {
  private readonly emitter = new vscode.EventEmitter<AppTreeNode | undefined | void>();
  readonly onDidChangeTreeData = this.emitter.event;

  constructor(
    private readonly apps: AppStore,
    private readonly servers: ServerStore,
    private readonly access: AppAccessService,
  ) {}

  refresh(): void {
    this.emitter.fire();
  }

  dispose(): void {
    this.emitter.dispose();
  }

  getTreeItem(n: AppTreeNode): vscode.TreeItem {
    return n.toTreeItem();
  }

  getChildren(n?: AppTreeNode): AppTreeNode[] {
    if (!n) {
      return this.apps.list().map((a) => new AppNode(a));
    }
    if (n.type !== 'app') {
      return [];
    }
    const a = n.app;
    const p = `ai:${a.id}`;
    const nodes: AppTreeNode[] = [
      new AppInfoNode(`${p}:repo`, 'Repository', a.repoUrl, 'repo'),
      new AppInfoNode(`${p}:branch`, 'Branch', a.defaultBranch, 'git-branch'),
      new AppInfoNode(`${p}:commit`, 'Pinned commit', a.pinnedCommit ?? '— (branch head at profile creation)', 'git-commit'),
      new AppInfoNode(`${p}:access`, 'Access', a.auth === 'deployKey' ? 'deploy key per server' : 'anonymous https', a.auth === 'deployKey' ? 'key' : 'globe'),
    ];
    for (const s of this.servers.list().filter((x) => x.status === 'verified').sort((x, y) => x.name.localeCompare(y.name))) {
      const st = this.access.statusOf(s.id);
      const chk = this.access.lastCheck(s.id, a.id);
      const chkText = chk ? (chk.ok ? `check ✓ ${chk.target?.slice(0, 7)} (${new Date(chk.at).toLocaleTimeString()})` : `check ✗ ${chk.errors[0]?.code}`) : 'not checked';
      const tooltip = chk ? [...chk.errors.map((e) => `✗ ${e.message}`), ...chk.warnings.map((w) => `! ${w}`)].join('\n') || 'Last check passed.' : 'Click to check.';
      if (a.auth === 'none') {
        nodes.push(new AppAccessNode(s.id, a.id, s.name, chkText, 'public', chk?.ok, tooltip));
      } else if (!st) {
        nodes.push(new AppAccessNode(s.id, a.id, s.name, 'connect to see deploy key state', 'unknown', undefined, 'Connect to the server to read its deploy keys.'));
      } else {
        const key = st.keys.get(a.id);
        nodes.push(
          key
            ? new AppAccessNode(s.id, a.id, s.name, `deploy key ${key.fingerprint.slice(0, 19)}… · ${chkText}`, 'keyed', chk?.ok, `${key.fingerprint}${key.retired ? `\n${key.retired} retired key(s) kept` : ''}\n${tooltip}`)
            : new AppAccessNode(s.id, a.id, s.name, 'no deploy key — click to set up', 'nokey', undefined, 'Creates a key on the server; you add its public key to the repository.'),
        );
      }
    }
    return nodes;
  }
}
