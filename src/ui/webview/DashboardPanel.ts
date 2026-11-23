import * as vscode from 'vscode';
import { ServerStore } from '../../core/config/serverStore';
import { DashboardModel, renderDashboardHtml } from './dashboardHtml';

/** Single dashboard panel; re-renders when servers change. No scripts are enabled in the webview. */
export class DashboardPanel implements vscode.Disposable {
  private panel: vscode.WebviewPanel | undefined;
  private focusServerId: string | undefined;
  private readonly subscriptions: vscode.Disposable[] = [];

  constructor(
    private readonly extensionUri: vscode.Uri,
    private readonly store: ServerStore,
    private readonly getActiveServerId: () => string | undefined,
    private readonly version: string,
    private readonly extra: () => Pick<DashboardModel, 'conn' | 'preflight'> = () => ({}),
  ) {}

  get isOpen(): boolean {
    return this.panel !== undefined;
  }

  get html(): string | undefined {
    return this.panel?.webview.html;
  }

  show(focusServerId?: string): void {
    this.focusServerId = focusServerId;
    if (this.panel) {
      this.panel.reveal();
      this.render();
      return;
    }
    const mediaRoot = vscode.Uri.joinPath(this.extensionUri, 'media');
    this.panel = vscode.window.createWebviewPanel('baron.dashboard', 'Baron Dashboard', vscode.ViewColumn.Active, {
      enableScripts: false,
      enableCommandUris: false,
      localResourceRoots: [mediaRoot],
      retainContextWhenHidden: false,
    });
    this.panel.iconPath = vscode.Uri.joinPath(mediaRoot, 'baron.svg');
    this.panel.onDidDispose(() => {
      this.panel = undefined;
    }, undefined, this.subscriptions);
    this.render();
  }

  render(): void {
    if (!this.panel) {
      return;
    }
    const webview = this.panel.webview;
    const style = webview.asWebviewUri(vscode.Uri.joinPath(this.extensionUri, 'media', 'dashboard.css'));
    webview.html = renderDashboardHtml(
      {
        servers: this.store.list(),
        activeServerId: this.getActiveServerId(),
        focusServerId: this.focusServerId,
        version: this.version,
        ...this.extra(),
      },
      webview.cspSource,
      style.toString(),
    );
  }

  dispose(): void {
    this.panel?.dispose();
    this.subscriptions.forEach((d) => d.dispose());
  }
}
