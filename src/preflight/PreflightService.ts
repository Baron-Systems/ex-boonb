import { promises as fs } from 'node:fs';
import * as path from 'node:path';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { ConnectionManager } from '../transport/ConnectionManager';
import { OP_H_DOCKER_INFO, OP_H_INVENTORY, OP_PREFLIGHT } from '../ops/catalog';
import { CancelToken } from '../transport/ssh/process';
import { evaluate, summarise } from './evaluate';
import { parseProbe } from './parse';
import { PreflightReport, PreflightThresholds } from './types';

/**
 * Runs the read-only probe and keeps the last report per server as a local cache (`<storage>/preflight/<id>.json`).
 * The cache is disposable; the server itself is the source of truth.
 */
export class PreflightService {
  private readonly cache = new Map<string, PreflightReport>();
  private readonly listeners = new Set<(serverId: string) => void>();

  constructor(
    private readonly store: ServerStore,
    private readonly connections: ConnectionManager,
    private readonly logger: Logger,
    private readonly storageDir: string,
    private readonly thresholds: () => PreflightThresholds,
    /** Phase 4d.0: where Docker facts come from (helper when verified; otherwise the probe's own docker group reads). */
    private readonly dockerVia: (serverId: string) => Promise<'helper' | 'group' | 'none'> = async () => 'group',
  ) {}

  private get dir(): string {
    return path.join(this.storageDir, 'preflight');
  }

  onDidChange(l: (serverId: string) => void): { dispose(): void } {
    this.listeners.add(l);
    return { dispose: () => this.listeners.delete(l) };
  }

  async loadCache(): Promise<void> {
    this.cache.clear();
    const files = await fs.readdir(this.dir).catch(() => [] as string[]);
    for (const f of files) {
      const id = f.replace(/\.json$/, '');
      if (!f.endsWith('.json') || !this.store.get(id)) {
        continue;
      }
      try {
        const r = JSON.parse(await fs.readFile(path.join(this.dir, f), 'utf8')) as PreflightReport;
        if (r && r.serverId === id && Array.isArray(r.checks)) {
          this.cache.set(id, r);
        }
      } catch {
        /* ignore unreadable cache */
      }
    }
  }

  get(serverId: string): PreflightReport | undefined {
    return this.cache.get(serverId);
  }

  async forget(serverId: string): Promise<void> {
    this.cache.delete(serverId);
    await fs.rm(path.join(this.dir, `${serverId}.json`), { force: true });
  }

  async run(serverId: string, token?: CancelToken): Promise<PreflightReport> {
    const server = this.store.require(serverId);
    const r = await this.connections.exec(serverId, OP_PREFLIGHT, token);
    if (r.truncated) {
      throw new BaronError('Remote', 'Preflight output was unexpectedly large and was truncated.');
    }
    let stdout = r.stdout;
    if ((await this.dockerVia(serverId).catch(() => 'group')) === 'helper') {
      // The account has no direct Docker access: take the Docker facts from the helper (same commands, read-only).
      const info = await this.connections.run(serverId, OP_H_DOCKER_INFO, [], { token });
      const inv = await this.connections.run(serverId, OP_H_INVENTORY, [], { token });
      stdout += '\n' + helperSectionsForProbe(info.stdout + '\n' + inv.stdout);
    }
    const facts = parseProbe(stdout);
    if (!facts.probeVersion) {
      throw new BaronError('Remote', 'Preflight probe produced no usable output (is bash available on the server?).', r.stderr.slice(0, 2000));
    }
    const checks = evaluate(facts, this.thresholds());
    const summary = summarise(checks);
    const report: PreflightReport = {
      serverId,
      serverName: server.name,
      collectedAt: new Date().toISOString(),
      durationMs: r.durationMs,
      facts,
      checks,
      summary,
      ready: summary.fail === 0,
    };
    this.cache.set(serverId, report);
    await fs.mkdir(this.dir, { recursive: true });
    await fs.writeFile(path.join(this.dir, `${serverId}.json`), JSON.stringify(report, null, 2), { mode: 0o600 });
    this.logger.info(`preflight "${server.name}": ${summary.pass} pass, ${summary.warn} warn, ${summary.fail} fail, ${summary.info} info (${r.durationMs}ms)`);
    for (const l of this.listeners) {
      l(serverId);
    }
    return report;
  }
}

const HELPER_TO_PROBE: Record<string, string> = {
  version: 'docker_version',
  compose: 'compose_version',
  info: 'docker_info',
  ps: 'docker_ps',
  networks: 'docker_networks',
  volumes: 'docker_volumes',
};

/** Rename helper sections to the probe's section names (later sections override the probe's failed docker reads). */
export function helperSectionsForProbe(text: string): string {
  return text.replace(/^@@BARON@@ (begin|end) (\S+)/gm, (m, kind: string, name: string) => (HELPER_TO_PROBE[name] ? `@@BARON@@ ${kind} ${HELPER_TO_PROBE[name]}` : m));
}
