import { BaronError } from '../core/errors';
import { required } from '../core/required';
import type { ServerRecord } from '../core/model/server';
import type { Prompter } from '../ui/prompter';

/** Where the choice is kept: VS Code's global state of this computer (the user's own choice, not a server fact). */
export interface Memento {
  get<T>(key: string): T | undefined;
  update(key: string, value: unknown): Thenable<void>;
}

const KEY = 'baron.buildServerId';

/**
 * Phase 11 (1.1.0): the ONE server where Framework Profiles live and images are built. Every other server gets images by
 * transfer (same bytes, no build there). The owner chooses it — there is no default — and may change it at any time.
 */
export class BuildServer {
  private readonly listeners: Array<() => void> = [];

  constructor(
    private readonly state: Memento,
    private readonly servers: { list(): ServerRecord[]; get(id: string): ServerRecord | undefined },
  ) {}

  /** The chosen build server, if it is still registered. */
  get id(): string | undefined {
    const id = this.state.get<string>(KEY);
    return id && this.servers.get(id) ? id : undefined;
  }

  get server(): ServerRecord | undefined {
    const id = this.id;
    return id ? this.servers.get(id) : undefined;
  }

  onDidChange(f: () => void): { dispose(): void } {
    this.listeners.push(f);
    return { dispose: () => this.listeners.splice(this.listeners.indexOf(f) >>> 0, 1) };
  }

  /** Servers that can build: verified host key, not a backup server. */
  candidates(): ServerRecord[] {
    return this.servers.list().filter((s) => s.status === 'verified' && s.role !== 'backup');
  }

  async set(id: string): Promise<ServerRecord> {
    const s = this.servers.get(id);
    if (!s) {
      throw new BaronError('NotFound', 'Server not found.');
    }
    if (s.role === 'backup') {
      throw new BaronError('Validation', `"${s.name}" is a backup server; it cannot build images.`);
    }
    if (s.status !== 'verified') {
      throw new BaronError('Validation', `Verify the host key of "${s.name}" first.`);
    }
    await this.state.update(KEY, id);
    this.listeners.forEach((f) => f());
    return s;
  }

  /** The build server; asks once (and remembers) when none is chosen yet. */
  async require(prompter: Prompter): Promise<string> {
    const id = this.id;
    if (id) {
      return id;
    }
    const list = this.candidates();
    if (!list.length) {
      throw new BaronError('NotFound', 'No server with a verified host key to build on.');
    }
    const picked = required(await prompter.pick(
      list.map((s) => ({ label: s.name, description: `${s.username}@${s.host} · ${s.environment}`, detail: s.environment === 'production' ? 'Builds use CPU, memory and about 15 GB of disk: a test or staging server is usually better.' : undefined, value: s.id })),
      { title: 'Choose the Build Server: Framework Profiles live there and every image is built there (change it later with "Set as Build Server")' },
    ));
    const s = await this.set(picked);
    prompter.info(`"${s.name}" is now the Build Server. Other servers receive its images by transfer (no build there).`);
    return picked;
  }
}
