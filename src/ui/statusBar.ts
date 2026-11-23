import * as vscode from 'vscode';
import { ServerStore } from '../core/config/serverStore';

const ACTIVE_KEY = 'baron.activeServerId';

/** Tracks the active server (per workspace) and shows it in the status bar. */
export class ActiveServer implements vscode.Disposable {
  private readonly item: vscode.StatusBarItem;
  private readonly emitter = new vscode.EventEmitter<string | undefined>();
  readonly onDidChange = this.emitter.event;

  constructor(
    private readonly state: vscode.Memento,
    private readonly store: ServerStore,
    private connLabel: (serverId: string) => string = () => 'not connected',
  ) {
    this.item = vscode.window.createStatusBarItem('baron.activeServer', vscode.StatusBarAlignment.Left, 50);
    this.item.name = 'Baron Active Server';
    this.item.command = 'baron.selectActiveServer';
    this.render();
    this.item.show();
  }

  get id(): string | undefined {
    const id = this.state.get<string>(ACTIVE_KEY);
    return id && this.store.get(id) ? id : undefined;
  }

  async set(id: string | undefined): Promise<void> {
    await this.state.update(ACTIVE_KEY, id);
    this.render();
    this.emitter.fire(id);
  }

  /** Call after the store changes: drops a removed active server and re-renders. */
  async reconcile(): Promise<void> {
    const stored = this.state.get<string>(ACTIVE_KEY);
    if (stored && !this.store.get(stored)) {
      await this.set(undefined);
    } else {
      this.render();
    }
  }

  setConnLabel(fn: (serverId: string) => string): void {
    this.connLabel = fn;
    this.render();
  }

  get text(): string {
    return this.item.text;
  }

  render(): void {
    const count = this.store.list().length;
    const active = this.id ? this.store.get(this.id) : undefined;
    if (active) {
      const conn = this.connLabel(active.id);
      const icon = conn.startsWith('connected') ? '$(vm-running)' : conn.startsWith('error') ? '$(vm-outline)' : '$(server)';
      this.item.text = `${icon} Baron: ${active.name}`;
      this.item.tooltip = `Active server: ${active.username}@${active.host}:${active.port} (${active.environment}) — ${conn}.\nClick to switch.`;
    } else {
      this.item.text = `$(server) Baron: ${count} server${count === 1 ? '' : 's'}`;
      this.item.tooltip = count ? 'Click to choose the active server.' : 'No servers yet. Click to add one.';
    }
  }

  dispose(): void {
    this.item.dispose();
    this.emitter.dispose();
  }
}
