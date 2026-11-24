import * as vscode from 'vscode';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { TokenSource } from '../docker/DockerService';
import { ContainerInfo } from '../docker/inventory';
import { OP_DOCKER_LOGS, OP_H_LOGS, OpSpec } from '../ops/catalog';
import { ConnectionManager } from '../transport/ConnectionManager';
import { LogBuffer, LogFilter, parseFilter, renderLog } from './logView';

export const LOG_SCHEME = 'baron-log';

interface Session {
  id: string;
  uri: vscode.Uri;
  serverId: string;
  serverName: string;
  container: ContainerInfo;
  args: string[];
  op: OpSpec;
  buffer: LogBuffer;
  filter?: LogFilter;
  state: 'streaming' | 'finished' | 'stopped' | 'error';
  error?: string;
  source: TokenSource;
}

export interface LogOptions {
  tail: string;
  since: string;
  follow: boolean;
}

/**
 * Container logs as read-only virtual documents (scheme baron-log): editor search (Ctrl+F), copy and selection work
 * natively; Baron adds live follow, filter, stop and save. All text is passed through the secret redactor.
 */
export class LogManager implements vscode.TextDocumentContentProvider, vscode.Disposable {
  private readonly sessions = new Map<string, Session>();
  private readonly emitter = new vscode.EventEmitter<vscode.Uri>();
  readonly onDidChange = this.emitter.event;
  private readonly pending = new Set<string>();
  private flushTimer: NodeJS.Timeout | undefined;
  private counter = 0;

  constructor(
    private readonly connections: ConnectionManager,
    private readonly logger: Logger,
    /** How Docker is read on a server (helper when verified, else docker group read-only). */
    private readonly readVia: (serverId: string) => Promise<'helper' | 'group' | 'none'> = async () => 'group',
    /** 0.5.1: container logs through the helper are a SIGNED read (only the approval-key holder can read them). */
    private readonly helperAuth?: (serverId: string, op: OpSpec, args: readonly string[]) => Promise<string>,
  ) {}

  provideTextDocumentContent(uri: vscode.Uri): string {
    const s = this.byUri(uri);
    if (!s) {
      return '# This log session has ended. Open the logs again from the Baron view.\n';
    }
    const lines = s.buffer.view(s.filter);
    return renderLog(
      {
        title: `${s.container.name} (${s.container.image}) on ${s.serverName}`,
        state: s.state === 'streaming' ? 'FOLLOWING (live)' : s.state === 'error' ? `ERROR: ${s.error}` : s.state === 'stopped' ? 'stopped' : 'complete',
        command: s.op.display(s.args),
        filter: s.filter?.raw,
        shown: lines.length,
        total: s.buffer.size,
        dropped: s.buffer.dropped,
      },
      lines,
      (l) => this.logger.redactor.redact(l),
    );
  }

  byUri(uri: vscode.Uri): Session | undefined {
    return this.sessions.get(uri.query);
  }

  get activeSessions(): number {
    return [...this.sessions.values()].filter((s) => s.state === 'streaming').length;
  }

  async open(serverId: string, serverName: string, container: ContainerInfo, opts: LogOptions): Promise<vscode.TextDocument> {
    const id = `s${++this.counter}-${Date.now().toString(36)}`;
    const safe = container.name.replace(/[^A-Za-z0-9_.-]/g, '_');
    const uri = vscode.Uri.from({ scheme: LOG_SCHEME, path: `/${serverName.replace(/[^A-Za-z0-9_.-]/g, '_')}/${safe}.log`, query: id });
    const args = [container.id, opts.tail, opts.since, opts.follow ? '1' : '0'];
    const via = await this.readVia(serverId);
    if (via === 'none') {
      throw new BaronError('Validation', 'No Docker access for this account. Install Baron Helper ("Baron: Install Baron Helper…").');
    }
    const op = via === 'helper' ? OP_H_LOGS : OP_DOCKER_LOGS;
    let helperAuth: string | undefined;
    if (via === 'helper') {
      if (!this.helperAuth) {
        throw new BaronError('Internal', 'signed log reads are not wired');
      }
      helperAuth = await this.helperAuth(serverId, op, args);
    }
    const s: Session = {
      id,
      uri,
      serverId,
      serverName,
      container,
      args,
      op,
      buffer: new LogBuffer(),
      state: 'streaming',
      source: new TokenSource(),
    };
    this.sessions.set(id, s);
    this.connections
      .run(serverId, op, args, { token: s.source, onStdout: (chunk) => this.onChunk(s, chunk), ...(helperAuth ? { helperAuth } : {}) })
      .then(
        (r) => {
          s.buffer.end();
          if (s.state === 'streaming') {
            s.state = r.code === 0 ? 'finished' : 'error';
            if (r.code !== 0) {
              s.error = r.stderr.trim().split('\n').pop() || `exit ${r.code}`;
            }
          }
        },
        (e) => {
          s.buffer.end();
          if (e instanceof BaronError && e.kind === 'Cancelled') {
            s.state = 'stopped';
          } else {
            s.state = 'error';
            s.error = e instanceof Error ? e.message : String(e);
          }
        },
      )
      .finally(() => this.schedule(s));
    const doc = await vscode.workspace.openTextDocument(uri);
    await vscode.window.showTextDocument(doc, { preview: false });
    return doc;
  }

  private onChunk(s: Session, chunk: string): void {
    if (s.buffer.push(chunk)) {
      this.schedule(s);
    }
  }

  private schedule(s: Session): void {
    this.pending.add(s.id);
    if (!this.flushTimer) {
      this.flushTimer = setTimeout(() => {
        this.flushTimer = undefined;
        for (const id of this.pending) {
          const x = this.sessions.get(id);
          if (x) {
            this.emitter.fire(x.uri);
          }
        }
        this.pending.clear();
      }, 300);
    }
  }

  setFilter(uri: vscode.Uri, input: string): void {
    const s = this.require(uri);
    const f = parseFilter(input);
    if (f && 'error' in f) {
      throw new BaronError('Validation', f.error);
    }
    s.filter = f;
    this.emitter.fire(s.uri);
  }

  stop(uri: vscode.Uri): void {
    const s = this.require(uri);
    s.source.cancel();
  }

  /** Text exactly as displayed (header + filtered, redacted lines). */
  text(uri: vscode.Uri): string {
    this.require(uri);
    return this.provideTextDocumentContent(uri);
  }

  async waitForLines(uri: vscode.Uri, n: number, timeoutMs = 10_000): Promise<void> {
    const s = this.require(uri);
    const start = Date.now();
    while (s.buffer.size < n && Date.now() - start < timeoutMs) {
      await new Promise((r) => setTimeout(r, 100));
    }
  }

  stateOf(uri: vscode.Uri): string | undefined {
    return this.byUri(uri)?.state;
  }

  private require(uri: vscode.Uri): Session {
    const s = this.byUri(uri);
    if (!s) {
      throw new BaronError('NotFound', 'Not a Baron log view (or the session ended).');
    }
    return s;
  }

  close(uri: vscode.Uri): void {
    const s = this.byUri(uri);
    if (s) {
      s.source.cancel();
      this.sessions.delete(s.id);
    }
  }

  /** Stop all streams belonging to a server (disconnect / removal). */
  stopServer(serverId: string): void {
    for (const s of this.sessions.values()) {
      if (s.serverId === serverId) {
        s.source.cancel();
      }
    }
  }

  dispose(): void {
    for (const s of this.sessions.values()) {
      s.source.cancel();
    }
    this.sessions.clear();
    this.emitter.dispose();
  }
}
