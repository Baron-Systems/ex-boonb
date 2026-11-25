import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { ServerRecord } from '../core/model/server';
import { Approval, consumeApproval } from '../ops/approval';
import { checkArgs, helperArgv, isCatalogued, OP_TEST, OpSpec, shq } from '../ops/catalog';
import { HELPER_PATH } from '../helper/protocol';
import { classifySshFailure } from './ssh/classify';
import { renderKnownHosts } from './ssh/hostKeys';
import { CancelToken, ProcessRunner, ProcResult } from './ssh/process';
import { connectionArgs, controlArgs, MAX_CONTROL_DIR_LENGTH, SshPaths, SshTuning } from './ssh/sshArgs';

export type ConnState =
  | { state: 'disconnected' }
  | { state: 'connecting' }
  | { state: 'connected'; since: string; latencyMs?: number }
  | { state: 'error'; kind: string; message: string; at: string };

export interface ConnectionManagerOptions {
  store: ServerStore;
  logger: Logger;
  runner: ProcessRunner;
  /** Directory for Baron's known_hosts (extension global storage). */
  storageDir: string;
  sshPath: () => string;
  tuning: () => SshTuning;
  /** When true (integration tests), refuses every server that is not marked testTarget. */
  testMode?: boolean;
  /** Override for the ControlMaster socket directory (tests). */
  controlDir?: string;
  /**
   * Test mode only: command line that replaces `sudo -n /opt/baron/bin/baron-helper` (the local test sshd has no root;
   * the helper then runs in its unprivileged test-root mode). Ignored unless testMode is set.
   */
  helperCommand?: () => string | undefined;
}

const REMOTE_SHELL = 'bash --noprofile --norc -s';

/** How a root operation gains privileges. The password is used once (sudo -S via stdin) and never stored. */
export type SudoMode = { mode: 'root' } | { mode: 'nopasswd' } | { mode: 'password'; password: string };

export interface RunOpts {
  token?: CancelToken;
  /** Required for change / destructive operations. */
  approval?: Approval;
  /** Required for operations with sudo: true. */
  sudo?: SudoMode;
  /** Streaming output (logs, events). */
  onStdout?: (chunk: string) => void;
  /** Secret JSON for helper operations that read it on stdin (site-create). Redacted from logs; never on a command line. */
  secretStdin?: string;
  /** Data for helper operations that read it on stdin (backup-upload chunks). Not a secret: not added to the redactor. */
  stdinData?: string;
}

/**
 * Remote command line (parsed by the remote login shell). Every argument is validated and single-quoted.
 *
 * Non-sudo / root: the script arrives on stdin (`bash -s`).
 * sudo: the script must NOT share stdin with the password — if sudo does not read the password (NOPASSWD rule, cached
 * credentials), bash would execute the password line as a command. So for sudo the script travels base64-encoded in the
 * command line (it is not secret), stdin carries only the password, `-k` forces sudo to always ask (and therefore consume
 * it), and the script detaches from stdin before doing anything.
 */
export function remoteCommand(op: OpSpec, args: readonly string[], sudo?: SudoMode, helperCommand = `sudo -n ${HELPER_PATH}`): string {
  if (op.helper) {
    return `${helperCommand} ${shq(op.helper.verb)}${helperArgv(op.helper, args).map((a) => ' ' + shq(a)).join('')}`;
  }
  const quoted = args.map(shq).join(' ');
  if (!op.sudo || !sudo || sudo.mode === 'root') {
    return `${REMOTE_SHELL} --${args.length ? ' ' + quoted : ''}`;
  }
  const b64 = Buffer.from(`exec 0</dev/null\n${op.script}`, 'utf8').toString('base64');
  const inner = `bash --noprofile --norc -c "$(printf %s ${b64} | base64 -d)" baron-op${args.length ? ' ' + quoted : ''}`;
  return sudo.mode === 'nopasswd' ? `sudo -n -- ${inner}` : `sudo -S -k -p '' -- ${inner}`;
}

/** stdin for an operation: the script (bash -s), or for sudo only the password line. */
export function remoteStdin(op: OpSpec, sudo?: SudoMode): string {
  if (op.helper) {
    return '';
  }
  if (!op.sudo || !sudo || sudo.mode === 'root') {
    return op.script;
  }
  return sudo.mode === 'password' ? `${sudo.password}\n` : '';
}

export interface TestResult {
  latencyMs: number;
  remoteUser: string;
  remoteHostname: string;
  remoteArch: string;
}

/**
 * Owns all SSH connections. Guarantees:
 *  - never connects to a server without a pinned host key (StrictHostKeyChecking=yes against Baron's own known_hosts)
 *  - only runs catalogued operations with validated arguments; change/destructive ones need a single-use Approval
 *  - in test mode, only touches servers marked as test targets
 */
export class ConnectionManager {
  private readonly states = new Map<string, ConnState>();
  private readonly listeners = new Set<(serverId: string) => void>();
  private paths: SshPaths | undefined;

  constructor(private readonly o: ConnectionManagerOptions) {}

  /** How baron-helper is invoked on servers (the test override applies only in test mode). */
  get helperCommand(): string {
    const override = this.o.testMode ? this.o.helperCommand?.() : undefined;
    return override || `sudo -n ${HELPER_PATH}`;
  }

  get knownHostsFile(): string {
    return path.join(this.o.storageDir, 'known_hosts');
  }

  onDidChangeState(l: (serverId: string) => void): { dispose(): void } {
    this.listeners.add(l);
    return { dispose: () => this.listeners.delete(l) };
  }

  state(serverId: string): ConnState {
    return this.states.get(serverId) ?? { state: 'disconnected' };
  }

  private setState(serverId: string, s: ConnState): void {
    this.states.set(serverId, s);
    for (const l of this.listeners) {
      try {
        l(serverId);
      } catch {
        /* ignore */
      }
    }
  }

  /** Prepare directories and write known_hosts from the store's pins. Call on start and whenever pins change. */
  async init(): Promise<void> {
    await fs.mkdir(this.o.storageDir, { recursive: true });
    const controlDir = this.o.controlDir ?? path.join(os.tmpdir(), `baron-${process.getuid?.() ?? 'u'}`);
    let usable: string | undefined;
    if (controlDir.length <= MAX_CONTROL_DIR_LENGTH) {
      await fs.mkdir(controlDir, { recursive: true, mode: 0o700 });
      const st = await fs.stat(controlDir);
      // Refuse a socket dir someone else owns or others can access.
      if ((process.getuid === undefined || st.uid === process.getuid()) && (st.mode & 0o077) === 0) {
        usable = controlDir;
      } else {
        this.o.logger.warn(`control socket dir ${controlDir} has unsafe ownership/permissions; connection sharing disabled`);
      }
    } else {
      this.o.logger.warn('control socket path too long; connection sharing disabled');
    }
    this.paths = { knownHostsFile: this.knownHostsFile, ...(usable ? { controlDir: usable } : {}) };
    await this.syncKnownHosts();
  }

  async syncKnownHosts(): Promise<void> {
    const pins = this.o.store
      .list()
      .filter((s) => s.hostKey)
      .map((s) => ({ serverId: s.id, type: s.hostKey!.algorithm, publicKey: s.hostKey!.publicKey }));
    const tmp = `${this.knownHostsFile}.${process.pid}.tmp`;
    await fs.writeFile(tmp, renderKnownHosts(pins), { mode: 0o600 });
    await fs.rename(tmp, this.knownHostsFile);
  }

  /** Drop state for servers that no longer exist or lost their pin. */
  async reconcile(): Promise<void> {
    for (const id of [...this.states.keys()]) {
      const s = this.o.store.get(id);
      if (!s || !s.hostKey) {
        await this.disconnect(id).catch(() => undefined);
        this.states.delete(id);
      }
    }
  }

  /** Public guard for features that build their own ssh invocation (terminals): pinned key + test-mode rules. */
  assertUsable(serverId: string): { server: ServerRecord; paths: SshPaths; tuning: SshTuning } {
    const server = this.guard(serverId);
    return { server, paths: this.paths!, tuning: this.o.tuning() };
  }

  private guard(serverId: string): ServerRecord {
    const s = this.o.store.require(serverId);
    if (this.o.testMode && !s.testTarget) {
      throw new BaronError('Validation', `Test mode: refusing to contact "${s.name}" because it is not marked as a test target.`);
    }
    if (s.status !== 'verified' || !s.hostKey) {
      throw new BaronError('HostKey', `The host key of "${s.name}" is not verified yet. Run "Baron: Verify Host Key" first.`);
    }
    if (!this.paths) {
      throw new BaronError('Internal', 'Connection manager used before init().');
    }
    return s;
  }

  /** Establish (or reuse) the shared master connection and verify it with a read-only test. */
  async connect(serverId: string, token?: CancelToken): Promise<TestResult> {
    const s = this.guard(serverId);
    this.setState(serverId, { state: 'connecting' });
    try {
      const result = await this.test(serverId, token);
      this.setState(serverId, { state: 'connected', since: new Date().toISOString(), latencyMs: result.latencyMs });
      this.o.logger.info(`connected to "${s.name}" as ${result.remoteUser}@${result.remoteHostname} (${result.latencyMs}ms)`);
      return result;
    } catch (err) {
      this.fail(serverId, err);
      throw err;
    }
  }

  async test(serverId: string, token?: CancelToken): Promise<TestResult> {
    const r = await this.run(serverId, OP_TEST, [], { token });
    const [remoteUser = '', remoteHostname = '', remoteArch = ''] = r.stdout.trim().split('\n');
    return { latencyMs: r.durationMs, remoteUser, remoteHostname, remoteArch };
  }

  /** Backwards-compatible alias for read-only operations without arguments. */
  exec(serverId: string, op: OpSpec, token?: CancelToken): Promise<ProcResult> {
    return this.run(serverId, op, [], { token });
  }

  /**
   * Run a catalogued operation. Returns the result even when the remote script exits non-zero (callers inspect `code`);
   * ssh-level failures (exit 255) throw a classified BaronError.
   */
  async run(serverId: string, op: OpSpec, args: readonly string[], opts: RunOpts = {}): Promise<ProcResult> {
    if (!isCatalogued(op)) {
      throw new BaronError('Validation', `Operation "${op.id}" is not in the Baron operation catalog.`);
    }
    const argErr = checkArgs(op, args);
    if (argErr) {
      throw new BaronError('Validation', argErr);
    }
    const s = this.guard(serverId);
    if (op.risk !== 'read') {
      consumeApproval(opts.approval, op, serverId, args);
    }
    if (op.sudo && !opts.sudo) {
      throw new BaronError('Validation', `"${op.title}" needs root privileges; no sudo method was provided.`);
    }
    if (op.helper && !op.helper.stream && op.timeoutMs === 0) {
      throw new BaronError('Internal', `"${op.title}" is terminal-only`);
    }
    if ((opts.secretStdin !== undefined) !== !!op.helper?.secretStdin) {
      throw new BaronError('Internal', `"${op.title}": secret stdin is only for operations that declare it`);
    }
    if ((opts.stdinData !== undefined) !== !!op.helper?.dataStdin) {
      throw new BaronError('Internal', `"${op.title}": stdin data is only for operations that declare it`);
    }
    const stdin = opts.secretStdin ?? opts.stdinData ?? remoteStdin(op, opts.sudo);
    if (opts.secretStdin !== undefined) {
      this.o.logger.redactor.addSecret(opts.secretStdin);
    }
    if (opts.sudo?.mode === 'password') {
      this.o.logger.redactor.addSecret(opts.sudo.password);
    }
    const { args: sshArgs, destination } = connectionArgs(s, this.paths!, this.o.tuning());
    const full = [...sshArgs, '--', destination, remoteCommand(op, args, opts.sudo, this.helperCommand)];
    this.o.logger.debug(`run ${op.id} on "${s.name}": ${op.display(args)}`);
    let r: ProcResult;
    try {
      r = await this.o.runner(this.o.sshPath(), full, {
        stdin,
        timeoutMs: op.timeoutMs || undefined,
        token: opts.token,
        ...(opts.onStdout ? { onStdout: opts.onStdout, bufferOutput: false, keepStdinOpen: true } : {}),
      });
    } catch (err) {
      if (!(err instanceof BaronError && err.kind === 'Cancelled' && opts.onStdout)) {
        this.fail(serverId, err);
      }
      throw err;
    }
    if (r.code === 255) {
      const err = classifySshFailure(r.stderr, s.name);
      this.fail(serverId, err);
      throw err;
    }
    const st = this.state(serverId).state;
    if (st !== 'connected' && st !== 'connecting') {
      this.setState(serverId, { state: 'connected', since: new Date().toISOString(), latencyMs: r.durationMs });
    }
    this.o.logger.debug(`run ${op.id} on "${s.name}" finished rc=${r.code} in ${r.durationMs}ms`);
    return r;
  }

  async disconnect(serverId: string): Promise<void> {
    const s = this.o.store.get(serverId);
    if (s && this.paths?.controlDir) {
      const { args, destination } = controlArgs(s, this.paths, 'exit');
      await this.o.runner(this.o.sshPath(), [...args, '--', destination], { timeoutMs: 5000 }).catch(() => undefined);
    }
    if (this.states.has(serverId)) {
      this.setState(serverId, { state: 'disconnected' });
    }
    if (s) {
      this.o.logger.info(`disconnected from "${s.name}"`);
    }
  }

  async disconnectAll(): Promise<void> {
    await Promise.all([...this.states.keys()].map((id) => this.disconnect(id).catch(() => undefined)));
  }

  private fail(serverId: string, err: unknown): void {
    if (err instanceof BaronError && err.kind === 'Cancelled') {
      this.setState(serverId, { state: 'disconnected' });
      return;
    }
    const kind = err instanceof BaronError ? err.kind : 'Internal';
    const message = err instanceof Error ? err.message : String(err);
    this.setState(serverId, { state: 'error', kind, message, at: new Date().toISOString() });
  }
}
