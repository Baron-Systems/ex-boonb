import * as vscode from 'vscode';
import type { BaronTreeProvider } from './BaronTreeProvider';
import type { BaronNode } from './nodes';

/**
 * Phase 11: the shared "Framework Profiles" view — the Build Server's profiles, one list for every server. Nodes and
 * their children are the same as under a server (same commands), so this view only changes where they are shown.
 */
export class ProfilesTreeProvider implements vscode.TreeDataProvider<BaronNode>, vscode.Disposable {
  private readonly emitter = new vscode.EventEmitter<BaronNode | undefined | void>();
  readonly onDidChangeTreeData = this.emitter.event;
  private readonly sub: vscode.Disposable;

  constructor(private readonly tree: BaronTreeProvider) {
    this.sub = tree.onDidChangeTreeData(() => this.emitter.fire());
  }

  getTreeItem(node: BaronNode): vscode.TreeItem {
    const item = node.toTreeItem();
    // other ids than in the Servers view (a tree item id must be unique per view only, but keep them distinct anyway)
    item.id = item.id ? `shared:${item.id}` : undefined;
    return item;
  }

  getChildren(node?: BaronNode): BaronNode[] {
    return node ? this.tree.getChildren(node) : this.tree.sharedProfiles();
  }

  dispose(): void {
    this.sub.dispose();
    this.emitter.dispose();
  }
}
