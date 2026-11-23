import { promises as fs } from 'node:fs';
import * as path from 'node:path';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { OP_JOB_STATUS, OP_JOBS_LIST } from '../ops/catalog';
import { ConnectionManager } from '../transport/ConnectionManager';
import { CancelToken } from '../transport/ssh/process';

/**
 * Follows long-running server jobs (/opt/baron/jobs/<id>) by polling a read-only status operation.
 * Jobs run detached on the server, so closing VS Code or losing SSH does not stop them; following can resume later
 * from the last byte offset.
 */
export type JobState = 'queued' | 'running' | 'done' | 'failed' | 'missing' | 'unknown';

export interface JobStatus {
  state: JobState;
  exitCode?: number;
  size: number;
  log: string;
}

export function parseJobStatus(out: string): JobStatus {
  if (/^@@BARON@@ missing/m.test(out)) {
    return { state: 'missing', size: 0, log: '' };
  }
  const st = /^@@BARON@@ status (\S+)/m.exec(out)?.[1] ?? 'unknown';
  const ex = /^@@BARON@@ exit (\S+)/m.exec(out)?.[1];
  const size = Number(/^@@BARON@@ size (\d+)/m.exec(out)?.[1] ?? 0);
  const i = out.indexOf('@@BARON@@ log\n');
  const state = (['queued', 'running', 'done', 'failed'] as const).includes(st as never) ? (st as JobState) : 'unknown';
  return {
    state,
    ...(ex && /^\d+$/.test(ex) ? { exitCode: Number(ex) } : {}),
    size,
    log: i >= 0 ? out.slice(i + '@@BARON@@ log\n'.length) : '',
  };
}

export interface JobRecord {
  serverId: string;
  jobId: string;
  kind: string;
  title: string;
  startedAt: string;
  finished?: boolean;
  state?: JobState;
}

export function newJobId(kind: string, now = new Date()): string {
  const ts = now.toISOString().replace(/[-:TZ.]/g, '').slice(0, 14);
  return `${kind}-${ts}-${Math.random().toString(36).slice(2, 8)}`.toLowerCase().replace(/[^a-z0-9-]/g, '-');
}

export class JobMonitor {
  constructor(
    private readonly connections: ConnectionManager,
    private readonly logger: Logger,
    private readonly storageDir: string,
    private readonly pollMs = 2000,
  ) {}

  private get file(): string {
    return path.join(this.storageDir, 'jobs.json');
  }

  async list(): Promise<JobRecord[]> {
    try {
      const v = JSON.parse(await fs.readFile(this.file, 'utf8')) as unknown;
      return Array.isArray(v) ? (v as JobRecord[]) : [];
    } catch {
      return [];
    }
  }

  async remember(rec: JobRecord): Promise<void> {
    const all = (await this.list()).filter((r) => !(r.serverId === rec.serverId && r.jobId === rec.jobId));
    all.push(rec);
    await fs.mkdir(this.storageDir, { recursive: true });
    await fs.writeFile(this.file, JSON.stringify(all.slice(-200), null, 2), { mode: 0o600 });
  }

  /** Jobs present on the server (read-only). */
  async remoteJobs(serverId: string): Promise<{ jobId: string; state: string; meta: string }[]> {
    const r = await this.connections.run(serverId, OP_JOBS_LIST, []);
    return r.stdout
      .split('\n')
      .filter(Boolean)
      .map((l) => {
        const [jobId, state, meta] = l.split('\t');
        return { jobId, state, meta: meta ?? '' };
      });
  }

  /**
   * Poll until the job finishes. `onOutput` receives new log text. Transient SSH errors are retried (the job keeps running).
   * Cancelling stops following only — never the job.
   */
  async follow(serverId: string, jobId: string, onOutput: (text: string) => void, token?: CancelToken): Promise<JobStatus> {
    let offset = 0;
    let failures = 0;
    for (;;) {
      if (token?.isCancellationRequested) {
        throw new BaronError('Cancelled', 'Stopped following (the job continues on the server).');
      }
      try {
        const r = await this.connections.run(serverId, OP_JOB_STATUS, [jobId, String(offset)]);
        const st = parseJobStatus(r.stdout);
        failures = 0;
        if (st.state === 'missing') {
          throw new BaronError('NotFound', `Job ${jobId} does not exist on the server.`);
        }
        if (st.log) {
          onOutput(st.log);
          offset += Buffer.byteLength(st.log, 'utf8');
        }
        if ((st.state === 'done' || st.state === 'failed') && offset >= st.size) {
          return st;
        }
      } catch (e) {
        if (e instanceof BaronError && (e.kind === 'NotFound' || e.kind === 'HostKey' || e.kind === 'Cancelled')) {
          throw e;
        }
        if (++failures > 30) {
          throw e;
        }
        this.logger.warn(`job ${jobId}: status poll failed (${failures}), retrying — the job keeps running on the server`, e);
      }
      await new Promise((r) => setTimeout(r, this.pollMs));
    }
  }
}
