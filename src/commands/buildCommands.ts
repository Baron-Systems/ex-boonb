import type { BuildServer } from '../build/BuildServer';
import { BuildService, BuildStatus, FINAL_BUILD_STATES, hash12Of, renderManifest } from '../build/BuildService';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { required } from '../core/required';
import { ProfileRevision } from '../profiles/model';
import { ProfileService } from '../profiles/ProfileService';
import { TokenSource } from '../docker/DockerService';
import { DocProvider } from '../ui/docs';
import type { Prompter } from '../ui/prompter';

export interface BuildCommandDeps {
  servers: ServerStore;
  profiles: ProfileService;
  build: BuildService;
  docs: DocProvider;
  prompter: () => Prompter;
  output: { append(s: string): void; show(preserveFocus?: boolean): void };
  syncKnownHosts: () => Promise<void>;
  /** Phase 11: images are built on the Build Server (asked once when none is chosen) */
  buildServer?: BuildServer;
}

interface BuildArgs {
  serverId?: string;
  profileId?: string;
  revision?: number;
  /** tests: do not wait for the build to finish */
  noWait?: boolean;
}

function args(a: unknown): BuildArgs {
  const o = (a && typeof a === 'object' ? a : {}) as BuildArgs & { p?: { id?: string } };
  return o.p?.id ? { ...o, profileId: o.p.id } : o;
}

async function serverOf(d: BuildCommandDeps, a: BuildArgs, title: string): Promise<string> {
  if (a.serverId) {
    d.servers.require(a.serverId);
    return a.serverId;
  }
  if (d.buildServer) {
    return d.buildServer.require(d.prompter());
  }
  const list = d.servers.list().filter((s) => s.status === 'verified');
  if (!list.length) {
    throw new BaronError('NotFound', 'No server with a verified host key.');
  }
  return required(await d.prompter().pick(list.map((s) => ({ label: s.name, description: s.host, value: s.id })), { title }));
}

async function revisionOf(d: BuildCommandDeps, serverId: string, a: BuildArgs, title: string): Promise<ProfileRevision> {
  const list = await d.profiles.list(serverId);
  const id = a.profileId ?? required(await d.prompter().pick(list.map((x) => ({ label: x.latest?.name ?? x.id, description: `rev ${x.revisions.at(-1)}`, value: x.id })), { title }));
  const s = list.find((x) => x.id === id);
  if (!s?.latest) {
    throw new BaronError('NotFound', `Profile ${id} not found on the server.`);
  }
  const broken = Object.entries(s.integrity).filter(([, p]) => p.length);
  if (broken.length) {
    throw new BaronError('Validation', `Profile ${id} has integrity problems (${broken.map(([n, p]) => `rev ${n}: ${p.join(', ')}`).join('; ')}). Nothing is built from it.`);
  }
  return d.profiles.read(serverId, s.id, a.revision ?? s.revisions.at(-1)!);
}

/** Build an image from a profile revision (latest by default), then follow the log until it finishes. */
export async function buildImage(d: BuildCommandDeps, arg: unknown): Promise<BuildStatus | { hash12: string; state: 'started' }> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Build Frappe image — server');
  await d.syncKnownHosts();
  const server = d.servers.require(serverId);
  const rev = await revisionOf(d, serverId, a, 'Build Frappe image — profile');
  const sources = d.build.effectiveSources();
  await d.docs.show(`Build plan — ${rev.name} rev ${rev.revision}`, d.build.planText(server.name, rev, sources));
  const started = await d.build.start(serverId, rev, sources);
  const h = started.hash12;
  if (started.state === 'exists') {
    const st = await d.build.status(serverId, h);
    d.prompter().info(`baron/frappe:${h} already exists on "${server.name}" — reused, nothing was built.`);
    if (st) {
      await d.docs.show(`Image ${h}`, renderManifest(st));
      return st;
    }
    return { hash12: h, state: 'exists', profile: rev.profileId, rev: rev.revision };
  }
  if (a.noWait) {
    return { hash12: h, state: 'started' };
  }
  d.output.show(true);
  d.output.append(`\n===== Build baron/frappe:${h} — ${rev.name} rev ${rev.revision} on ${server.name} =====\n`);
  const watch = new TokenSource();
  await d.prompter().progress(`Baron: building baron/frappe:${h} on ${server.name} (closing this only stops watching)`, async (token) => {
    token.onCancellationRequested(() => watch.cancel());
    await d.build.follow(serverId, h, (chunk) => d.output.append(chunk), watch).catch(() => undefined);
  });
  const st = await d.build.status(serverId, h);
  if (!st) {
    throw new BaronError('Remote', `Build ${h}: no status on the server.`);
  }
  if (!FINAL_BUILD_STATES.includes(st.state)) {
    d.prompter().info(`Build ${h} continues on the server (${st.step ?? st.state}). Use "Show Build Status" or "Cancel Build".`);
    return st;
  }
  if (st.state === 'done') {
    d.prompter().info(`baron/frappe:${h} built and verified on "${server.name}".`);
    await d.docs.show(`Image ${h}`, renderManifest(st));
  } else {
    d.prompter().warn(`Build ${h} ${st.state}${st.message ? `: ${st.message}` : ''}. The build log is in the "Baron Build" output.`);
  }
  return st;
}

export async function showBuildStatus(d: BuildCommandDeps, arg: unknown): Promise<BuildStatus | undefined> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Build status — server');
  const rev = await revisionOf(d, serverId, a, 'Build status — profile');
  const st = await d.build.status(serverId, hash12Of(rev));
  await d.docs.show(`Image ${hash12Of(rev)}`, st ? renderManifest(st) : `# Image baron/frappe:${hash12Of(rev)}\n\nNo build of this profile revision on the server yet.\n`);
  return st;
}

export async function showBuildLog(d: BuildCommandDeps, arg: unknown): Promise<string> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Build log — server');
  const rev = await revisionOf(d, serverId, a, 'Build log — profile');
  const text = await d.build.log(serverId, hash12Of(rev));
  await d.docs.show(`Build log ${hash12Of(rev)}`, text || '(no log)', 'log');
  return text;
}

export async function cancelBuild(d: BuildCommandDeps, arg: unknown): Promise<string> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Cancel build — server');
  const rev = await revisionOf(d, serverId, a, 'Cancel build — profile');
  const state = await d.build.cancel(serverId, hash12Of(rev));
  d.prompter().info(`Build ${hash12Of(rev)}: ${state}.`);
  return state;
}

export async function pruneBuilder(d: BuildCommandDeps, arg: unknown): Promise<string> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Clear build cache — server');
  const out = await d.build.prune(serverId);
  d.prompter().info(`Build cache cleared on "${d.servers.require(serverId).name}".`);
  return out;
}
