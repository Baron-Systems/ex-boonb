import * as crypto from 'node:crypto';
import * as vscode from 'vscode';
import { ServerStore } from '../../core/config/serverStore';
import { MonitorService } from '../../monitor/MonitorService';
import { MonitorModel, renderMonitorBody, renderMonitorPage } from './monitorHtml';

/**
 * Phase 8: one monitoring panel per server. It refreshes every `intervalSec` while it is visible; when hidden or closed
 * it stops (the 60-second alert check runs independently in MonitorService).
 */
export class MonitorPanel implements vscode.Disposable {
  private static readonly panels = new Map<string, MonitorPanel>();
  private timer: NodeJS.Timeout | undefined;
  private readonly subs: vscode.Disposable[] = [];
  private lastBody = '';

  static show(extensionUri: vscode.Uri, store: ServerStore, monitor: MonitorService, serverId: string, intervalSec: () => number): MonitorPanel {
    const existing = MonitorPanel.panels.get(serverId);
    if (existing) {
      existing.panel.reveal();
      void existing.tick();
      return existing;
    }
    const p = new MonitorPanel(extensionUri, store, monitor, serverId, intervalSec);
    MonitorPanel.panels.set(serverId, p);
    return p;
  }

  static get(serverId: string): MonitorPanel | undefined {
    return MonitorPanel.panels.get(serverId);
  }

  static disposeAll(): void {
    [...MonitorPanel.panels.values()].forEach((p) => p.dispose());
  }

  private readonly panel: vscode.WebviewPanel;

  private constructor(
    extensionUri: vscode.Uri,
    private readonly store: ServerStore,
    private readonly monitor: MonitorService,
    private readonly serverId: string,
    private readonly intervalSec: () => number,
  ) {
    const media = vscode.Uri.joinPath(extensionUri, 'media');
    const name = store.require(serverId).name;
    this.panel = vscode.window.createWebviewPanel('baron.monitor', `Monitor: ${name}`, vscode.ViewColumn.Active, {
      enableScripts: true,
      enableCommandUris: false,
      localResourceRoots: [media],
      retainContextWhenHidden: false,
    });
    this.panel.iconPath = vscode.Uri.joinPath(media, 'baron.svg');
    const nonce = crypto.randomBytes(16).toString('base64');
    const style = this.panel.webview.asWebviewUri(vscode.Uri.joinPath(media, 'dashboard.css')).toString();
    this.panel.webview.html = renderMonitorPage(this.panel.webview.cspSource, nonce, style, `Monitor: ${name}`, (this.lastBody = renderMonitorBody(this.model())));
    this.subs.push(
      this.panel.onDidDispose(() => this.dispose()),
      this.panel.onDidChangeViewState(() => this.schedule()),
      monitor.onDidChange((id) => {
        if (id === serverId) {
          this.render();
        }
      }),
    );
    this.schedule();
  }

  /** Current body (tests). */
  get body(): string {
    return this.lastBody;
  }

  private model(): MonitorModel {
    return {
      serverName: this.store.get(this.serverId)?.name ?? this.serverId,
      snapshot: this.monitor.latest(this.serverId),
      history: this.monitor.history(this.serverId),
      alerts: this.monitor.alerts(this.serverId),
      error: this.monitor.error(this.serverId),
      intervalSec: this.intervalSec(),
      unavailable: this.unavailable,
    };
  }

  private unavailable: string | undefined;

  private render(): void {
    this.lastBody = renderMonitorBody(this.model());
    void this.panel.webview.postMessage({ type: 'body', html: this.lastBody });
  }

  private schedule(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
    if (this.panel.visible) {
      void this.tick();
      this.timer = setInterval(() => void this.tick(), Math.max(5, this.intervalSec()) * 1000);
    }
  }

  async tick(): Promise<void> {
    if (!(await this.monitor.available(this.serverId))) {
      this.unavailable = 'Not connected, or Baron Helper is not installed and verified on this server. Connect first ("Baron: Connect").';
      this.render();
      return;
    }
    this.unavailable = undefined;
    await this.monitor.refresh(this.serverId).catch(() => undefined); // the error is shown from monitor.error()
  }

  dispose(): void {
    if (this.timer) {
      clearInterval(this.timer);
    }
    MonitorPanel.panels.delete(this.serverId);
    this.subs.forEach((d) => d.dispose());
    this.subs.length = 0;
    this.panel.dispose();
  }
}
