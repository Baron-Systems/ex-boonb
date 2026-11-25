import { ChildProcess, spawn } from 'node:child_process';
import * as net from 'node:net';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { ConnectionManager } from '../transport/ConnectionManager';
import { tunnelArgs } from '../transport/ssh/sshArgs';

interface Tunnel {
  proc: ChildProcess;
  localPort: number;
  remotePort: number;
}

/** "Open Site" tunnels: one ssh -N -L process per site, reused while alive, all stopped when the extension stops. */
export class TunnelManager {
  private readonly tunnels = new Map<string, Tunnel>();

  constructor(
    private readonly connections: ConnectionManager,
    private readonly sshPath: () => string,
    private readonly logger: Logger,
  ) {}

  /** Local URL for the site (http://127.0.0.1:<port>), starting the tunnel when needed. */
  async open(serverId: string, site: string, remotePort: number): Promise<string> {
    const key = `${serverId}:${site}`;
    const t = this.tunnels.get(key);
    if (t && t.proc.exitCode === null && t.remotePort === remotePort && (await reachable(t.localPort))) {
      return `http://127.0.0.1:${t.localPort}`;
    }
    this.close(key);
    const { server, paths, tuning } = this.connections.assertUsable(serverId);
    const localPort = await freePort();
    const { args, destination } = tunnelArgs(server, paths, tuning, localPort, remotePort);
    const proc = spawn(this.sshPath(), [...args, '--', destination], { stdio: ['ignore', 'ignore', 'pipe'] });
    let err = '';
    proc.stderr?.on('data', (d: Buffer) => (err += d.toString()).length > 4000 && (err = err.slice(-4000)));
    this.tunnels.set(key, { proc, localPort, remotePort });
    proc.on('exit', (code) => {
      this.logger.info(`tunnel for ${site} on "${server.name}" ended (${code ?? 'signal'})`);
      if (this.tunnels.get(key)?.proc === proc) {
        this.tunnels.delete(key);
      }
    });
    const start = Date.now();
    while (Date.now() - start < 20_000) {
      if (proc.exitCode !== null) {
        throw new BaronError('Connection', `The SSH tunnel to ${site} could not be opened: ${err.trim() || `ssh exited ${proc.exitCode}`}`);
      }
      if (await reachable(localPort)) {
        this.logger.info(`tunnel 127.0.0.1:${localPort} → "${server.name}" 127.0.0.1:${remotePort} (${site})`);
        return `http://127.0.0.1:${localPort}`;
      }
      await new Promise((r) => setTimeout(r, 250));
    }
    this.close(key);
    throw new BaronError('Connection', `The SSH tunnel to ${site} did not open in time.`);
  }

  isOpen(serverId: string, site: string): number | undefined {
    const t = this.tunnels.get(`${serverId}:${site}`);
    return t && t.proc.exitCode === null ? t.localPort : undefined;
  }

  close(key: string): void {
    const t = this.tunnels.get(key);
    if (t) {
      this.tunnels.delete(key);
      t.proc.kill();
    }
  }

  closeServer(serverId: string): void {
    for (const k of [...this.tunnels.keys()].filter((k) => k.startsWith(`${serverId}:`))) {
      this.close(k);
    }
  }

  dispose(): void {
    for (const k of [...this.tunnels.keys()]) {
      this.close(k);
    }
  }
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
  });
}

function reachable(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const c = net.connect({ host: '127.0.0.1', port });
    c.setTimeout(1000);
    c.once('connect', () => (c.destroy(), resolve(true)));
    c.once('error', () => resolve(false));
    c.once('timeout', () => (c.destroy(), resolve(false)));
  });
}
