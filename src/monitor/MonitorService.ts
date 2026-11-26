import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { ServerStore } from '../core/config/serverStore';
import { HelperService } from '../helper/HelperService';
import { helperReply } from '../helper/protocol';
import { OP_H_MONITOR, OP_H_VAULT_STATUS } from '../ops/catalog';
import { ConnectionManager } from '../transport/ConnectionManager';
import { Alert, AlertThresholds, evaluateAlerts, History, MonitorSnapshot, newAlerts, vaultAlerts } from './model';

interface ServerMonitor {
  snapshot?: MonitorSnapshot;
  error?: string;
  alerts: Alert[];
  history: History;
  certsAt: number;
  certs: Map<string, MonitorSnapshot['sites'][number]['certificate']>;
  inFlight?: Promise<MonitorSnapshot>;
}

/** Certificates are read with openssl on the server: at most once an hour (they change rarely). */
const CERT_EVERY_MS = 3_600_000;

/**
 * Phase 8: snapshots through `baron-helper monitor` (read-only), the alert check every `checkMs` for every connected
 * server whose helper is verified, and a 30-minute in-memory history for the dashboard. Nothing is stored.
 */
export class MonitorService {
  private readonly servers = new Map<string, ServerMonitor>();
  private readonly listeners = new Set<(serverId: string) => void>();
  private timer: NodeJS.Timeout | undefined;

  constructor(
    private readonly store: ServerStore,
    private readonly connections: ConnectionManager,
    private readonly helper: HelperService,
    private readonly logger: Logger,
    private readonly thresholds: () => AlertThresholds,
    /** Called once per alert that newly appeared (not on every check). */
    private readonly notify: (serverId: string, alerts: Alert[]) => void,
    private readonly checkMs = 60_000,
  ) {}

  onDidChange(l: (serverId: string) => void): { dispose(): void } {
    this.listeners.add(l);
    return { dispose: () => this.listeners.delete(l) };
  }

  private emit(serverId: string): void {
    this.listeners.forEach((l) => {
      try {
        l(serverId);
      } catch {
        /* ignore */
      }
    });
  }

  private entry(serverId: string): ServerMonitor {
    let e = this.servers.get(serverId);
    if (!e) {
      e = { alerts: [], history: new History(), certsAt: 0, certs: new Map() };
      this.servers.set(serverId, e);
    }
    return e;
  }

  latest(serverId: string): MonitorSnapshot | undefined {
    return this.servers.get(serverId)?.snapshot;
  }

  error(serverId: string): string | undefined {
    return this.servers.get(serverId)?.error;
  }

  alerts(serverId: string): Alert[] {
    return this.servers.get(serverId)?.alerts ?? [];
  }

  history(serverId: string): History | undefined {
    return this.servers.get(serverId)?.history;
  }

  /** Every current alert of every server. */
  allAlerts(): Array<Alert & { serverId: string }> {
    return [...this.servers.entries()].flatMap(([serverId, e]) => e.alerts.map((a) => ({ ...a, serverId })));
  }

  /** Can this server be monitored now? (connected, Baron Helper verified — the monitor verb is a helper verb) */
  async available(serverId: string): Promise<boolean> {
    if (this.connections.state(serverId).state !== 'connected') {
      return false;
    }
    return (await this.helper.access(serverId)).state === 'helper-verified';
  }

  /**
   * One snapshot (coalesced per server); evaluates the alerts and notifies new ones. `fresh`: never return a snapshot
   * that was already being taken — wait for it, then take a new one (after a change that must be seen).
   */
  refresh(serverId: string, fresh = false): Promise<MonitorSnapshot> {
    const e = this.entry(serverId);
    if (e.inFlight) {
      return fresh ? e.inFlight.catch(() => undefined).then(() => this.refresh(serverId, true)) : e.inFlight;
    }
    const p = (async () => {
      const certs = Date.now() - e.certsAt > CERT_EVERY_MS;
      try {
        const r = await this.connections.run(serverId, OP_H_MONITOR, [certs ? '1' : '0']);
        const reply = helperReply(r.stdout) as (MonitorSnapshot & { ok: boolean; message?: string }) | undefined;
        if (!reply?.ok || !reply.host) {
          throw new BaronError('Remote', `Monitoring unavailable: ${reply?.message ?? `exit ${r.code}`}`);
        }
        const snap: MonitorSnapshot = { at: reply.at, host: reply.host, containers: reply.containers ?? [], sites: reply.sites ?? [] };
        if (certs) {
          e.certsAt = Date.now();
          e.certs = new Map(snap.sites.map((s) => [s.site, s.certificate]));
        } else {
          for (const s of snap.sites) {
            s.certificate = e.certs.get(s.site);
          }
        }
        const before = e.alerts;
        e.alerts = evaluateAlerts(snap, this.thresholds(), Date.now(), e.snapshot);
        e.history.add(snap);
        e.snapshot = snap;
        e.error = undefined;
        const fresh = newAlerts(e.alerts, before);
        if (fresh.length) {
          for (const a of fresh) {
            this.logger.warn(`Alert on "${this.store.get(serverId)?.name ?? serverId}": ${a.message}`);
          }
          this.notify(serverId, fresh);
        }
        return snap;
      } catch (err) {
        e.error = err instanceof Error ? err.message : String(err);
        throw err;
      } finally {
        this.emit(serverId);
      }
    })().finally(() => {
      e.inFlight = undefined;
    });
    e.inFlight = p;
    return p;
  }

  /** The periodic alert check: every connected server with a verified helper. */
  start(): void {
    this.stop();
    this.timer = setInterval(() => void this.checkAll(), this.checkMs);
  }

  /** Phase 9: a backup server has no Docker — its check is the disk of the backup storage. */
  async checkVault(serverId: string): Promise<Alert[]> {
    const e = this.entry(serverId);
    try {
      const r = await this.connections.run(serverId, OP_H_VAULT_STATUS, []);
      const reply = helperReply(r.stdout) as { ok?: boolean; free?: number; total?: number; message?: string } | undefined;
      if (!reply?.ok) {
        throw new BaronError('Remote', `Backup server status unavailable: ${reply?.message ?? `exit ${r.code}`}`);
      }
      const before = e.alerts;
      e.alerts = vaultAlerts(reply, this.thresholds());
      e.error = undefined;
      const fresh = newAlerts(e.alerts, before);
      if (fresh.length) {
        this.notify(serverId, fresh);
      }
      return e.alerts;
    } catch (err) {
      e.error = err instanceof Error ? err.message : String(err);
      throw err;
    } finally {
      this.emit(serverId);
    }
  }

  async checkAll(): Promise<void> {
    for (const s of this.store.list()) {
      try {
        if (s.role === 'backup') {
          if (await this.available(s.id)) {
            await this.checkVault(s.id);
          }
          continue;
        }
        if (await this.available(s.id)) {
          await this.refresh(s.id);
        }
      } catch {
        /* recorded in error(); the next check retries */
      }
    }
  }

  /** Forget a server's data (disconnect / removal): its alerts disappear with it. */
  forget(serverId: string): void {
    if (this.servers.delete(serverId)) {
      this.emit(serverId);
    }
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
  }

  dispose(): void {
    this.stop();
    this.listeners.clear();
  }
}
