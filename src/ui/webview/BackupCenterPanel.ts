import * as crypto from 'node:crypto';
import * as vscode from 'vscode';
import { CENTER_COMMANDS, CenterModel, renderCenterBody, renderCenterPage } from './backupCenterHtml';

/**
 * Phase 9: the Backup Center (one panel). Buttons post {cmd, args}; only CENTER_COMMANDS run, with string arguments only.
 * Every change still goes through the command's own confirmation.
 */
export class BackupCenterPanel implements vscode.Disposable {
  private static current: BackupCenterPanel | undefined;
  private readonly subs: vscode.Disposable[] = [];
  private lastBody = '';
  private loading: Promise<void> | undefined;

  static show(extensionUri: vscode.Uri, collect: () => Promise<CenterModel>): BackupCenterPanel {
    if (BackupCenterPanel.current) {
      BackupCenterPanel.current.panel.reveal();
      void BackupCenterPanel.current.refresh();
      return BackupCenterPanel.current;
    }
    BackupCenterPanel.current = new BackupCenterPanel(extensionUri, collect);
    return BackupCenterPanel.current;
  }

  static get(): BackupCenterPanel | undefined {
    return BackupCenterPanel.current;
  }

  private readonly panel: vscode.WebviewPanel;

  private constructor(extensionUri: vscode.Uri, private readonly collect: () => Promise<CenterModel>) {
    const media = vscode.Uri.joinPath(extensionUri, 'media');
    this.panel = vscode.window.createWebviewPanel('baron.backupCenter', 'Backup Center', vscode.ViewColumn.Active, {
      enableScripts: true,
      enableCommandUris: false,
      localResourceRoots: [media],
      retainContextWhenHidden: false,
    });
    this.panel.iconPath = vscode.Uri.joinPath(media, 'baron.svg');
    const nonce = crypto.randomBytes(16).toString('base64');
    const style = this.panel.webview.asWebviewUri(vscode.Uri.joinPath(media, 'dashboard.css')).toString();
    this.panel.webview.html = renderCenterPage(this.panel.webview.cspSource, nonce, style, (this.lastBody = '<p class="muted">Reading backups from the connected servers…</p>'));
    this.subs.push(
      this.panel.onDidDispose(() => this.dispose()),
      this.panel.webview.onDidReceiveMessage((m) => void this.onMessage(m)),
    );
    void this.refresh();
  }

  get body(): string {
    return this.lastBody;
  }

  refresh(): Promise<void> {
    if (!this.loading) {
      void this.panel.webview.postMessage({ type: 'loading' });
    }
    this.loading ??= this.collect()
      .then((m) => this.render(renderCenterBody(m)))
      .catch((e) => this.render(`<p class="st-fail">${String(e instanceof Error ? e.message : e).replace(/[<>&]/g, '')}</p>`))
      .finally(() => (this.loading = undefined));
    return this.loading;
  }

  private render(html: string): void {
    this.lastBody = html;
    void this.panel.webview.postMessage({ type: 'body', html });
  }

  /** Exposed for tests: the same path a button click takes. */
  async onMessage(m: unknown): Promise<unknown> {
    const msg = m as { type?: unknown; cmd?: unknown; args?: unknown };
    if (msg?.type !== 'run' || typeof msg.cmd !== 'string' || !(CENTER_COMMANDS as readonly string[]).includes(msg.cmd)) {
      return undefined;
    }
    if (msg.cmd === 'baron.backupCenter.refresh') {
      return this.refresh();
    }
    const raw = (msg.args && typeof msg.args === 'object' ? msg.args : {}) as Record<string, unknown>;
    const args = Object.fromEntries(Object.entries(raw).filter(([k, v]) => /^[a-zA-Z]{1,20}$/.test(k) && typeof v === 'string' && v.length < 300));
    try {
      return await vscode.commands.executeCommand(msg.cmd, args);
    } finally {
      void this.refresh();
    }
  }

  dispose(): void {
    BackupCenterPanel.current = undefined;
    this.subs.forEach((d) => d.dispose());
    this.panel.dispose();
  }
}
