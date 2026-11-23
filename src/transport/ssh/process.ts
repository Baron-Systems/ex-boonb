import { spawn } from 'node:child_process';
import { BaronError } from '../../core/errors';

/** Result of a finished local process. */
export interface ProcResult {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  truncated: boolean;
}

export interface CancelToken {
  readonly isCancellationRequested: boolean;
  onCancellationRequested(listener: () => void): { dispose(): void };
}

export interface RunOptions {
  stdin?: string;
  timeoutMs?: number;
  token?: CancelToken;
  maxOutputBytes?: number;
  env?: NodeJS.ProcessEnv;
  /** Streaming: receives stdout chunks as they arrive. */
  onStdout?: (chunk: string) => void;
  /** Keep stdout in the result (default true). Disable for long streams. */
  bufferOutput?: boolean;
  /** Write stdin but do not close it (streaming watchdog on the remote side waits for EOF). */
  keepStdinOpen?: boolean;
}

/** Spawns a local executable (never through a shell). Abstracted so tests can fake it. */
export type ProcessRunner = (file: string, args: string[], opts?: RunOptions) => Promise<ProcResult>;

const DEFAULT_MAX = 5 * 1024 * 1024;

export const runProcess: ProcessRunner = (file, args, opts = {}) =>
  new Promise((resolve, reject) => {
    const started = Date.now();
    const max = opts.maxOutputBytes ?? DEFAULT_MAX;
    let stdout = '';
    let stderr = '';
    let truncated = false;
    let finished = false;
    let cancelled = false;
    let timedOut = false;

    const child = spawn(file, args, {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, ...opts.env, LC_ALL: 'C', LANG: 'C' },
    });

    const append = (which: 'out' | 'err', chunk: Buffer) => {
      const s = chunk.toString('utf8');
      if (which === 'out') {
        opts.onStdout?.(s);
        if (opts.bufferOutput === false) {
          return;
        }
        if (stdout.length + s.length > max) {
          stdout += s.slice(0, Math.max(0, max - stdout.length));
          truncated = true;
        } else {
          stdout += s;
        }
      } else if (stderr.length < 256 * 1024) {
        stderr += s;
      }
    };
    child.stdout.on('data', (c: Buffer) => append('out', c));
    child.stderr.on('data', (c: Buffer) => append('err', c));

    const kill = () => {
      if (!finished) {
        child.kill('SIGTERM');
        setTimeout(() => !finished && child.kill('SIGKILL'), 2000).unref();
      }
    };
    const timer = opts.timeoutMs
      ? setTimeout(() => {
          timedOut = true;
          kill();
        }, opts.timeoutMs)
      : undefined;
    const sub = opts.token?.onCancellationRequested(() => {
      cancelled = true;
      kill();
    });
    if (opts.token?.isCancellationRequested) {
      cancelled = true;
      kill();
    }

    child.on('error', (err) => {
      finished = true;
      if (timer) {
        clearTimeout(timer);
      }
      sub?.dispose();
      const code = (err as NodeJS.ErrnoException).code;
      reject(
        code === 'ENOENT'
          ? new BaronError('Connection', `Executable not found: ${file}. Install OpenSSH client or set "baron.ssh.path".`)
          : new BaronError('Internal', `Failed to start ${file}.`, String(err)),
      );
    });

    child.on('close', (code, signal) => {
      finished = true;
      if (timer) {
        clearTimeout(timer);
      }
      sub?.dispose();
      if (cancelled) {
        reject(new BaronError('Cancelled', 'Cancelled.'));
        return;
      }
      if (timedOut) {
        reject(new BaronError('Connection', `Timed out after ${Math.round((opts.timeoutMs ?? 0) / 1000)}s.`, stderr.trim()));
        return;
      }
      resolve({ code, signal, stdout, stderr, durationMs: Date.now() - started, truncated });
    });

    child.stdin.on('error', () => undefined);
    if (opts.keepStdinOpen) {
      child.stdin.write(opts.stdin ?? '');
    } else if (opts.stdin !== undefined) {
      child.stdin.end(opts.stdin);
    } else {
      child.stdin.end();
    }
  });
