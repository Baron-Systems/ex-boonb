import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import {
  OP_CONTAINER_RESTART,
  OP_CONTAINER_RM,
  OP_CONTAINER_START,
  OP_CONTAINER_STOP,
  OP_DOCKER_EVENTS,
  OP_DOCKER_INVENTORY,
  OP_H_CONTAINER_RESTART,
  OP_H_CONTAINER_RM,
  OP_H_CONTAINER_START,
  OP_H_CONTAINER_STOP,
  OP_H_EVENTS,
  OP_H_IMAGE_RM,
  OP_H_INVENTORY,
  OP_H_NETWORK_RM,
  OP_H_VOLUME_RM,
  OP_IMAGE_RM,
  OP_NETWORK_RM,
  OP_VOLUME_RM,
  OpSpec,
} from '../ops/catalog';
import { Approval } from '../ops/approval';
import { ProcResult } from '../transport/ssh/process';
import { SafetyGate } from '../ops/safety';
import { ConnectionManager } from '../transport/ConnectionManager';
import { CancelToken } from '../transport/ssh/process';
import { containerActionImpact, Impact, imageRemoveImpact, networkRemoveImpact, volumeRemoveImpact } from './impact';
import { ContainerInfo, DockerInventory, parseInventory } from './inventory';

/** Minimal cancellation source usable outside VS Code. */
export class TokenSource implements CancelToken {
  private cancelled = false;
  private readonly listeners = new Set<() => void>();
  get isCancellationRequested(): boolean {
    return this.cancelled;
  }
  onCancellationRequested(l: () => void): { dispose(): void } {
    this.listeners.add(l);
    return { dispose: () => this.listeners.delete(l) };
  }
  cancel(): void {
    if (!this.cancelled) {
      this.cancelled = true;
      this.listeners.forEach((l) => l());
    }
  }
}

export type ContainerAction = 'start' | 'stop' | 'restart' | 'rm';
/** Legacy (docker group) ops: kept for reference/tests; never used for changes since Phase 4d.0 (D2: read-only). */
export const LEGACY_ACTION_OPS: Record<ContainerAction, OpSpec> = {
  start: OP_CONTAINER_START,
  stop: OP_CONTAINER_STOP,
  restart: OP_CONTAINER_RESTART,
  rm: OP_CONTAINER_RM,
};
export const LEGACY_REMOVE_OPS = { image: OP_IMAGE_RM, network: OP_NETWORK_RM, volume: OP_VOLUME_RM } as const;
const ACTION_OPS: Record<ContainerAction, OpSpec> = {
  start: OP_H_CONTAINER_START,
  stop: OP_H_CONTAINER_STOP,
  restart: OP_H_CONTAINER_RESTART,
  rm: OP_H_CONTAINER_RM,
};

/**
 * Docker access policy for a server (implemented by HelperService). Reads use the helper when verified, otherwise the
 * docker group read-only; every change needs a verified helper and a signed approval.
 */
export interface DockerAccessPort {
  readVia(serverId: string): Promise<'helper' | 'group' | 'none'>;
  assertCanManage(serverId: string): Promise<void>;
  runSigned(serverId: string, op: OpSpec, args: readonly string[], approval: Approval, opts?: { token?: CancelToken }): Promise<ProcResult>;
}

interface LiveState {
  source: TokenSource;
  debounce?: NodeJS.Timeout;
  poll?: NodeJS.Timeout;
  retry?: NodeJS.Timeout;
}

/**
 * Per-server Docker inventory with live updates (docker events → debounced refresh, plus a periodic refresh for stats),
 * and approved container / resource actions with impact analysis.
 */
export class DockerService {
  private readonly cache = new Map<string, DockerInventory>();
  private readonly live = new Map<string, LiveState>();
  private readonly listeners = new Set<(serverId: string) => void>();
  private readonly refreshing = new Map<string, Promise<DockerInventory>>();

  constructor(
    private readonly store: ServerStore,
    private readonly connections: ConnectionManager,
    private readonly gate: SafetyGate,
    private readonly logger: Logger,
    private readonly pollIntervalSec: () => number,
    private readonly access: DockerAccessPort,
    private readonly debounceMs = 1500,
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

  get(serverId: string): DockerInventory | undefined {
    return this.cache.get(serverId);
  }

  isLive(serverId: string): boolean {
    return this.live.has(serverId);
  }

  forget(serverId: string): void {
    this.stopLive(serverId);
    this.cache.delete(serverId);
  }

  /** Refresh inventory (coalesces concurrent calls). */
  refresh(serverId: string, token?: CancelToken): Promise<DockerInventory> {
    const running = this.refreshing.get(serverId);
    if (running) {
      return running;
    }
    const p = (async () => {
      const via = await this.access.readVia(serverId);
      if (via === 'none') {
        const inv: DockerInventory = {
          collectedAt: new Date().toISOString(), accessible: false, containers: [], images: [], networks: [], volumes: [],
          error: 'No Docker access for this account. Install Baron Helper ("Baron: Install Baron Helper…").',
        };
        this.cache.set(serverId, inv);
        this.emit(serverId);
        return inv;
      }
      const r = await this.connections.run(serverId, via === 'helper' ? OP_H_INVENTORY : OP_DOCKER_INVENTORY, [], { token });
      const inv = parseInventory(r.stdout);
      this.cache.set(serverId, inv);
      this.emit(serverId);
      return inv;
    })().finally(() => this.refreshing.delete(serverId));
    this.refreshing.set(serverId, p);
    return p;
  }

  /** Start live updates for a connected server. Idempotent. */
  startLive(serverId: string): void {
    if (this.live.has(serverId)) {
      return;
    }
    const st: LiveState = { source: new TokenSource() };
    this.live.set(serverId, st);
    const schedule = () => {
      if (st.debounce) {
        clearTimeout(st.debounce);
      }
      st.debounce = setTimeout(() => {
        void this.refresh(serverId).catch((e) => this.logger.debug(`live refresh failed: ${String(e)}`));
      }, this.debounceMs);
    };
    const runEvents = () => {
      if (st.source.isCancellationRequested) {
        return;
      }
      this.access
        .readVia(serverId)
        .then((via) =>
          via === 'none'
            ? undefined
            : this.connections.run(serverId, via === 'helper' ? OP_H_EVENTS : OP_DOCKER_EVENTS, [], {
                token: st.source,
                onStdout: (chunk) => (chunk.includes('{') ? schedule() : undefined),
              }),
        )
        .then(
          () => undefined,
          (e) => this.logger.debug(`docker events stream ended: ${String(e)}`),
        )
        .finally(() => {
          // Stream ended (daemon restart, network blip). Retry while live is still wanted.
          if (!st.source.isCancellationRequested) {
            st.retry = setTimeout(runEvents, 15_000);
          }
        });
    };
    runEvents();
    const interval = Math.max(5, this.pollIntervalSec()) * 1000;
    st.poll = setInterval(() => void this.refresh(serverId).catch(() => undefined), interval);
    void this.refresh(serverId).catch((e) => this.logger.warn(`docker inventory failed for ${serverId}`, e));
    this.emit(serverId);
  }

  stopLive(serverId: string): void {
    const st = this.live.get(serverId);
    if (!st) {
      return;
    }
    st.source.cancel();
    [st.debounce, st.retry].forEach((t) => t && clearTimeout(t));
    if (st.poll) {
      clearInterval(st.poll);
    }
    this.live.delete(serverId);
    this.emit(serverId);
  }

  stopAll(): void {
    [...this.live.keys()].forEach((id) => this.stopLive(id));
  }

  private inventory(serverId: string): DockerInventory {
    const inv = this.cache.get(serverId);
    if (!inv || !inv.accessible) {
      throw new BaronError('Validation', 'Docker inventory is not available. Connect and refresh first.');
    }
    return inv;
  }

  findContainer(serverId: string, id: string): ContainerInfo {
    const c = this.inventory(serverId).containers.find((x) => x.id === id);
    if (!c) {
      throw new BaronError('NotFound', 'Container not found (it may have been removed). Refresh and try again.');
    }
    return c;
  }

  /** Impact for a container action, computed from fresh inventory. */
  async containerImpact(serverId: string, id: string, action: ContainerAction): Promise<{ c: ContainerInfo; impact: Impact }> {
    await this.refresh(serverId);
    const c = this.findContainer(serverId, id);
    const server = this.store.require(serverId);
    return { c, impact: containerActionImpact(this.inventory(serverId), c, action, server.environment === 'production') };
  }

  async containerAction(serverId: string, id: string, action: ContainerAction, token?: CancelToken): Promise<void> {
    await this.access.assertCanManage(serverId); // D2: read-only without a verified helper — refuse before any prompt
    const { c, impact } = await this.containerImpact(serverId, id, action);
    const server = this.store.require(serverId);
    const op = ACTION_OPS[action];
    const req = { server, op, args: [c.id], target: `container ${c.name} (${c.image})`, confirmName: c.name, impact };
    const approval = await this.gate.request(req);
    const r = await this.access.runSigned(serverId, op, [c.id], approval, { token });
    await this.finish(req, r.code === 0, r.stderr || r.stdout);
    await this.refresh(serverId).catch(() => undefined);
  }

  async removeImage(serverId: string, imageId: string): Promise<void> {
    await this.access.assertCanManage(serverId);
    await this.refresh(serverId);
    const inv = this.inventory(serverId);
    const img = inv.images.find((i) => i.id === imageId);
    if (!img) {
      throw new BaronError('NotFound', 'Image not found. Refresh and try again.');
    }
    const name = img.repoTags[0] ?? img.id.slice(7, 19);
    const req = { server: this.store.require(serverId), op: OP_H_IMAGE_RM, args: [img.id], target: `image ${name} (${img.size})`, confirmName: name, impact: imageRemoveImpact(inv, img) };
    await this.removeWith(serverId, req);
  }

  async removeNetwork(serverId: string, networkId: string): Promise<void> {
    await this.access.assertCanManage(serverId);
    await this.refresh(serverId);
    const inv = this.inventory(serverId);
    const net = inv.networks.find((n) => n.id === networkId);
    if (!net) {
      throw new BaronError('NotFound', 'Network not found. Refresh and try again.');
    }
    const req = { server: this.store.require(serverId), op: OP_H_NETWORK_RM, args: [net.id], target: `network ${net.name} (${net.driver})`, confirmName: net.name, impact: networkRemoveImpact(inv, net) };
    await this.removeWith(serverId, req);
  }

  async removeVolume(serverId: string, name: string): Promise<void> {
    await this.access.assertCanManage(serverId);
    await this.refresh(serverId);
    const inv = this.inventory(serverId);
    const vol = inv.volumes.find((v) => v.name === name);
    if (!vol) {
      throw new BaronError('NotFound', 'Volume not found. Refresh and try again.');
    }
    const req = { server: this.store.require(serverId), op: OP_H_VOLUME_RM, args: [vol.name], target: `volume ${vol.name} (${vol.driver})`, confirmName: vol.name, impact: volumeRemoveImpact(inv, vol) };
    await this.removeWith(serverId, req);
  }

  async removeContainer(serverId: string, id: string): Promise<void> {
    await this.containerAction(serverId, id, 'rm');
  }

  private async removeWith(serverId: string, req: Parameters<SafetyGate['request']>[0]): Promise<void> {
    const approval = await this.gate.request(req);
    const r = await this.access.runSigned(serverId, req.op, req.args, approval);
    await this.finish(req, r.code === 0, r.stderr || r.stdout);
    await this.refresh(serverId).catch(() => undefined);
  }

  private async finish(req: Parameters<SafetyGate['record']>[0], ok: boolean, output: string): Promise<void> {
    await this.gate.record(req, ok ? 'succeeded' : 'failed', output.trim());
    if (!ok) {
      throw new BaronError('Remote', `${req.op.title} failed: ${output.trim().split('\n').slice(-2).join(' ') || 'unknown error'}`);
    }
    this.logger.info(`${req.op.id} succeeded on "${req.server.name}": ${req.target}`);
  }
}
