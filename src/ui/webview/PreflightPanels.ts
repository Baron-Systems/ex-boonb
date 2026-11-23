import * as vscode from 'vscode';
import { PreflightReport } from '../../preflight/types';
import { renderPreflightHtml } from './preflightHtml';

/** One report panel per server; re-rendered when a new report arrives. Scripts disabled. */
export class PreflightPanels implements vscode.Disposable {
  private readonly panels = new Map<string, vscode.WebviewPanel>();

  constructor(
    private readonly extensionUri: vscode.Uri,
    private readonly getReport: (serverId: string) => PreflightReport | undefined,
  ) {}

  html(serverId: string): string | undefined {
    return this.panels.get(serverId)?.webview.html;
  }

  show(serverId: string): boolean {
    const report = this.getReport(serverId);
    if (!report) {
      return false;
    }
    let panel = this.panels.get(serverId);
    if (!panel) {
      const media = vscode.Uri.joinPath(this.extensionUri, 'media');
      panel = vscode.window.createWebviewPanel('baron.preflight', `Preflight: ${report.serverName}`, vscode.ViewColumn.Active, {
        enableScripts: false,
        enableCommandUris: false,
        localResourceRoots: [media],
      });
      panel.iconPath = vscode.Uri.joinPath(media, 'baron.svg');
      panel.onDidDispose(() => this.panels.delete(serverId));
      this.panels.set(serverId, panel);
    } else {
      panel.reveal();
    }
    this.render(serverId);
    return true;
  }

  render(serverId: string): void {
    const panel = this.panels.get(serverId);
    const report = this.getReport(serverId);
    if (!panel || !report) {
      return;
    }
    const css = panel.webview.asWebviewUri(vscode.Uri.joinPath(this.extensionUri, 'media', 'dashboard.css'));
    panel.title = `Preflight: ${report.serverName}`;
    panel.webview.html = renderPreflightHtml(report, panel.webview.cspSource, css.toString());
  }

  close(serverId: string): void {
    this.panels.get(serverId)?.dispose();
  }

  dispose(): void {
    for (const p of this.panels.values()) {
      p.dispose();
    }
  }
}
