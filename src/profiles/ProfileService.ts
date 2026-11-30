import { AppAccessService, CheckRecord } from '../apps/AppAccessService';
import { AppStore } from '../apps/AppStore';
import { AppDefinition, parseGitUrl } from '../apps/model';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { Approval } from '../ops/approval';
import { OP_BUILDER_RESOLVE, OP_BUILDER_RESOLVE_H, OP_H_IMAGETOOLS, OP_PROFILE_READ, OP_PROFILE_SAVE, OP_PROFILES_LIST, OpSpec } from '../ops/catalog';
import { helperReply } from '../helper/protocol';
import { ProcResult } from '../transport/ssh/process';
import { SafetyGate } from '../ops/safety';
import { ConnectionManager } from '../transport/ConnectionManager';
import { BuildSources, DEFAULT_SOURCES } from '../core/config/sources';
import { baseImageFor, BuilderResolution, parseBuilderResolve } from './builder';
import { CompatResult, evaluateCompat } from './compat';
import {
  BUILDER_VERSION,
  canonicalJson,
  DEFAULT_NODE_MAJOR,
  DEFAULT_PYTHON,
  hashInput,
  PROFILE_ID_RE,
  ProfileApp,
  profileHash,
  ProfileRevision,
  validateRevision,
} from './model';

export interface ProfileSummary {
  id: string;
  revisions: number[];
  /** problems per revision number ("" key list empty = intact) */
  integrity: Record<string, string[]>;
  latest?: ProfileRevision;
}

export interface FrameworkSpec {
  repoUrl: string;
  branch: string;
  commit?: string;
}

export interface AppSpec {
  appId: string;
  branch?: string;
  commit?: string;
}

export interface ProfileSpec {
  name: string;
  profileId: string;
  revision: number;
  framework: FrameworkSpec;
  apps: AppSpec[];
  /**
   * Phase 11: keep the previous revision's base image and Node pins (same builder version only). A rebuild after one app
   * changed then reuses every cached layer before it; a newer Python base image would rebuild everything.
   */
  keepPins?: Pick<ProfileRevision, 'builder' | 'runtime'>;
}

export interface Assembly {
  draft?: ProfileRevision;
  /** Git-level failures per component (access/branch/commit/structure) — each names the component. */
  checkErrors: { app: string; message: string }[];
  compat?: CompatResult;
  builder: BuilderResolution;
  checks: Map<string, CheckRecord>;
}

export interface DriftItem {
  app: string;
  kind: 'registry-changed' | 'removed-from-registry' | 'unreachable' | 'ok';
  message: string;
}

/** Synthetic AppDefinition used to run git.check against the framework repository (never stored in the registry). */
export function frameworkAsApp(fw: FrameworkSpec): AppDefinition {
  return {
    id: 'app-framework00000000',
    name: 'frappe',
    variant: 'Framework',
    title: 'Frappe framework',
    repoUrl: fw.repoUrl,
    defaultBranch: fw.branch,
    ...(fw.commit ? { pinnedCommit: fw.commit } : {}),
    visibility: 'public',
    auth: 'none',
    createdAt: '',
    updatedAt: '',
  };
}

export function parseProfilesList(out: string): ProfileSummary[] {
  const res: ProfileSummary[] = [];
  for (const line of out.split('\n')) {
    const m = /^@@BARON@@ profile (\{.*\})$/.exec(line);
    if (!m) {
      continue;
    }
    try {
      const o = JSON.parse(m[1]) as ProfileSummary;
      if (PROFILE_ID_RE.test(o.id) && Array.isArray(o.revisions)) {
        // Second, independent integrity check in the extension.
        if (o.latest) {
          const local = validateRevision(o.latest);
          const key = String(o.revisions[o.revisions.length - 1]);
          o.integrity[key] = [...new Set([...(o.integrity[key] ?? []), ...local])];
        }
        res.push(o);
      }
    } catch {
      /* ignore malformed line */
    }
  }
  return res;
}

export function diffRevisions(a: ProfileRevision, b: ProfileRevision): string[] {
  const out: string[] = [];
  if (a.framework.commit !== b.framework.commit || a.framework.branch !== b.framework.branch || a.framework.repoUrl !== b.framework.repoUrl) {
    out.push(`framework: ${a.framework.branch}@${a.framework.commit.slice(0, 12)} → ${b.framework.branch}@${b.framework.commit.slice(0, 12)}`);
  }
  const names = [...new Set([...a.apps.map((x) => x.name), ...b.apps.map((x) => x.name)])];
  for (const n of names) {
    const x = a.apps.find((p) => p.name === n);
    const y = b.apps.find((p) => p.name === n);
    if (!x) {
      out.push(`+ ${n} ${y!.branch}@${y!.commit.slice(0, 12)}`);
    } else if (!y) {
      out.push(`- ${n}`);
    } else if (x.commit !== y.commit || x.branch !== y.branch || x.repoUrl !== y.repoUrl) {
      out.push(`${n}: ${x.branch}@${x.commit.slice(0, 12)} → ${y.branch}@${y.commit.slice(0, 12)}`);
    }
  }
  if (a.builder.baseImageDigest !== b.builder.baseImageDigest) {
    out.push(`base image: ${a.builder.baseImageDigest.slice(0, 19)} → ${b.builder.baseImageDigest.slice(0, 19)}`);
  }
  if (a.runtime.node !== b.runtime.node) {
    out.push(`node: ${a.runtime.node} → ${b.runtime.node}`);
  }
  if (a.builder.version !== b.builder.version) {
    out.push(`builder: ${a.builder.version} → ${b.builder.version}`);
  }
  return out;
}

export class ProfileService {
  private readonly cache = new Map<string, ProfileSummary[]>();
  /** Builder pins per (server, image, node major): successful resolutions are reused for BUILDER_CACHE_MS. */
  private readonly builderCache = new Map<string, { at: number; value: BuilderResolution }>();
  static BUILDER_CACHE_MS = 15 * 60 * 1000;
  private readonly listeners = new Set<() => void>();

  constructor(
    private readonly servers: ServerStore,
    private readonly apps: AppStore,
    private readonly access: AppAccessService,
    private readonly connections: ConnectionManager,
    private readonly gate: SafetyGate,
    private readonly logger: Logger,
    private readonly writer: string,
    private readonly sources: () => { sources: BuildSources; errors: string[] } = () => ({ sources: { ...DEFAULT_SOURCES }, errors: [] }),
    /** Phase 4d.0: Docker reads go through baron-helper when it is verified, else the docker group (read-only). */
    private readonly dockerVia: (serverId: string) => Promise<'helper' | 'group' | 'none'> = async () => 'group',
    /** Helper reads that are not plain catalog runs (kept as a seam for tests). */
    private readonly helperRead?: (serverId: string, op: OpSpec, args: readonly string[]) => Promise<ProcResult>,
  ) {}

  onDidChange(l: () => void): { dispose(): void } {
    this.listeners.add(l);
    return { dispose: () => this.listeners.delete(l) };
  }

  get(serverId: string): ProfileSummary[] | undefined {
    return this.cache.get(serverId);
  }

  forget(serverId: string): void {
    this.cache.delete(serverId);
    for (const k of [...this.builderCache.keys()]) {
      if (k.startsWith(`${serverId}|`)) {
        this.builderCache.delete(k);
      }
    }
    this.listeners.forEach((l) => l());
  }

  async list(serverId: string): Promise<ProfileSummary[]> {
    const r = await this.connections.run(serverId, OP_PROFILES_LIST, []);
    if (/^@@BARON@@ not-prepared/m.test(r.stdout)) {
      throw new BaronError('Validation', 'The server is not prepared for Baron (Phase 4a).');
    }
    const list = parseProfilesList(r.stdout);
    this.cache.set(serverId, list);
    this.listeners.forEach((l) => l());
    return list;
  }

  async read(serverId: string, profileId: string, revision: number): Promise<ProfileRevision> {
    const r = await this.connections.run(serverId, OP_PROFILE_READ, [profileId, String(revision)]);
    if (/^@@BARON@@ missing/m.test(r.stdout)) {
      throw new BaronError('NotFound', `Profile ${profileId} revision ${revision} does not exist on the server.`);
    }
    const rev = JSON.parse(r.stdout) as ProfileRevision;
    const problems = validateRevision(rev);
    if (problems.length) {
      throw new BaronError('Validation', `Profile ${profileId} rev ${revision} failed integrity checks: ${problems.join('; ')}`);
    }
    return rev;
  }

  /**
   * Resolve builder pins. Successful results are cached for 15 minutes per server (fewer registry requests — Docker Hub
   * rate-limits anonymous clients); failures are never cached. `fresh` bypasses the cache.
   */
  async resolveBuilder(serverId: string, python = DEFAULT_PYTHON, nodeMajor = DEFAULT_NODE_MAJOR, fresh = false): Promise<BuilderResolution> {
    const { sources, errors } = this.sources();
    if (errors.length) {
      throw new BaronError('Validation', `Invalid build sources in settings — nothing was resolved:\n${errors.join('\n')}`);
    }
    const base = baseImageFor(python);
    const key = `${serverId}|${base}|${nodeMajor}|${sources.imageRegistry}|${sources.nodeDistUrl}`;
    const hit = this.builderCache.get(key);
    if (!fresh && hit && Date.now() - hit.at < ProfileService.BUILDER_CACHE_MS) {
      return hit.value;
    }
    const via = await this.dockerVia(serverId);
    let out: string;
    if (via === 'helper') {
      if (!this.helperRead) {
        throw new BaronError('Internal', 'helper reads are not wired');
      }
      const img = await this.helperRead(serverId, OP_H_IMAGETOOLS, [sources.imageRegistry, base]);
      const node = await this.connections.run(serverId, OP_BUILDER_RESOLVE_H, [nodeMajor, sources.nodeDistUrl]);
      const helperMsg = helperReply(img.stdout);
      const imageText = helperMsg && helperMsg.ok === false ? `${helperMsg.message ?? ''} (${helperMsg.code ?? img.code})` : (img.stdout + img.stderr);
      out = `${node.stdout}\n@@BARON@@ image ${imageText.replace(/[\r\n]+/g, ' ').trim().slice(0, 400)}\n`;
    } else {
      out = (await this.connections.run(serverId, OP_BUILDER_RESOLVE, [base, nodeMajor, sources.imageRegistry, sources.nodeDistUrl])).stdout;
    }
    const value = parseBuilderResolve(out, base, nodeMajor, sources);
    if (!value.errors.length) {
      this.builderCache.set(key, { at: Date.now(), value });
    }
    return value;
  }

  /**
   * Read-only: check the framework and every app on the server, resolve exact commits, resolve builder pins, evaluate
   * compatibility, and produce a draft revision. Nothing is written.
   */
  async assemble(serverId: string, spec: ProfileSpec, onStep?: (s: string) => void): Promise<Assembly> {
    if (!PROFILE_ID_RE.test(spec.profileId)) {
      throw new BaronError('Validation', 'Invalid profile id.');
    }
    const fwUrl = parseGitUrl(spec.framework.repoUrl);
    if ('error' in fwUrl) {
      throw new BaronError('Validation', `Framework repository: ${fwUrl.error}`);
    }
    if (fwUrl.transport !== 'https') {
      throw new BaronError('Validation', 'The framework repository must be a public https repository in this version.');
    }
    const checkErrors: Assembly['checkErrors'] = [];
    const checks = new Map<string, CheckRecord>();

    onStep?.('framework');
    const fw = await this.access.check(serverId, frameworkAsApp(spec.framework), { branch: spec.framework.branch, commit: spec.framework.commit ?? '' });
    checks.set('frappe', fw);
    fw.errors.forEach((e) => checkErrors.push({ app: 'frappe', message: `${e.code}: ${e.message}` }));

    const defs: { def: AppDefinition; spec: AppSpec }[] = [];
    for (const a of spec.apps) {
      const def = this.apps.get(a.appId);
      if (!def) {
        checkErrors.push({ app: a.appId, message: 'not in the Applications registry' });
        continue;
      }
      defs.push({ def, spec: a });
      onStep?.(def.name);
      const c = await this.access.check(serverId, def, { branch: a.branch ?? def.defaultBranch, commit: a.commit ?? '' });
      checks.set(def.name, c);
      c.errors.forEach((e) => checkErrors.push({ app: def.name, message: `${e.code}: ${e.message}` }));
    }

    onStep?.('builder');
    // the base image and Node pins are the same for the layered builders (/3 → /4 adds yarn to the runtime stage only), so
    // a revision moving from /3 to /4 keeps them and its build stage stays cached
    const kept = /^baron-builder\/[34]$/.test(spec.keepPins?.builder.version ?? '') ? spec.keepPins : undefined;
    const builder: BuilderResolution = kept
      ? {
        errors: [],
        arch: kept.builder.arch,
        baseImage: kept.builder.baseImage,
        baseImageDigest: kept.builder.baseImageDigest,
        nodeFile: kept.builder.nodeTarball.file,
        nodeSha256: kept.builder.nodeTarball.sha256,
        nodeVersion: kept.runtime.node,
        resolvedFrom: kept.builder.resolvedFrom ?? { imageRegistry: this.sources().sources.imageRegistry, nodeDistUrl: this.sources().sources.nodeDistUrl },
      }
      : await this.resolveBuilder(serverId);
    builder.errors.forEach((e) => checkErrors.push({ app: 'builder', message: e }));

    if (checkErrors.length || !fw.target || !builder.baseImageDigest || !builder.nodeSha256 || !builder.nodeVersion || !builder.arch) {
      return { checkErrors, builder, checks };
    }

    const appEntries: ProfileApp[] = defs.map(({ def, spec: s }) => {
      const c = checks.get(def.name)!;
      const m = c.metadata;
      return {
        appId: def.id,
        name: def.name,
        variant: def.variant,
        repoUrl: def.repoUrl,
        branch: s.branch ?? def.defaultBranch,
        commit: c.target!,
        auth: def.auth,
        ...(m?.version ? { version: m.version } : {}),
        ...(m?.requiresPython ? { requiresPython: m.requiresPython } : {}),
        frappeDependencies: m?.frappeDependencies ?? {},
        requiredApps: m?.requiredApps ?? [],
      };
    });
    const runtime = { python: DEFAULT_PYTHON, node: builder.nodeVersion };
    const compat = evaluateCompat(
      { version: fw.metadata?.version, requiresPython: fw.metadata?.requiresPython, nodeEngine: fw.metadata?.nodeEngine },
      appEntries,
      runtime,
    );
    if (!compat.ok) {
      return { checkErrors, compat, builder, checks };
    }
    const ordered = compat.order.map((n) => appEntries.find((a) => a.name === n)!);
    const body = {
      framework: {
        repoUrl: spec.framework.repoUrl,
        branch: spec.framework.branch,
        commit: fw.target,
        ...(fw.metadata?.version ? { version: fw.metadata.version } : {}),
        ...(fw.metadata?.requiresPython ? { requiresPython: fw.metadata.requiresPython } : {}),
        ...(fw.metadata?.nodeEngine ? { nodeEngine: fw.metadata.nodeEngine } : {}),
      },
      apps: ordered,
      runtime,
      builder: {
        version: BUILDER_VERSION,
        arch: builder.arch,
        baseImage: builder.baseImage,
        baseImageDigest: builder.baseImageDigest,
        nodeTarball: { file: builder.nodeFile!, sha256: builder.nodeSha256 },
        resolvedFrom: builder.resolvedFrom,
      },
    };
    const draft: ProfileRevision = {
      schema: 1,
      profileId: spec.profileId,
      name: spec.name,
      revision: spec.revision,
      createdAt: new Date().toISOString(),
      createdBy: this.writer,
      ...body,
      validation: { checkedAt: new Date().toISOString(), warnings: compat.warnings.map((w) => `${w.app}: ${w.message}`) },
      hashInput: hashInput(body),
      hash: profileHash(body),
    };
    const problems = validateRevision(draft);
    if (problems.length) {
      throw new BaronError('Internal', `Assembled profile failed validation: ${problems.join('; ')}`);
    }
    return { draft, checkErrors, compat, builder, checks };
  }

  async save(serverId: string, draft: ProfileRevision, approval: Approval): Promise<void> {
    const args = [draft.profileId, String(draft.revision), Buffer.from(JSON.stringify(draft), 'utf8').toString('base64')];
    const r = await this.connections.run(serverId, OP_PROFILE_SAVE, args, { approval });
    if (r.code !== 0 || !/^@@BARON@@ saved /m.test(r.stdout)) {
      const err = /^@@BARON@@ error (.*)$/m.exec(r.stdout)?.[1] ?? `exit ${r.code}`;
      throw new BaronError('Remote', err.startsWith('exists') || err.startsWith('revision-conflict')
        ? `Revision ${draft.revision} of ${draft.profileId} already exists or another revision was saved meanwhile (${err}). Profiles are immutable; nothing was overwritten.`
        : `The server refused the profile: ${err}`);
    }
    this.logger.info(`profile ${draft.profileId} rev ${draft.revision} saved (hash ${draft.hash.slice(0, 12)})`);
    await this.list(serverId);
  }

  saveArgs(draft: ProfileRevision): string[] {
    return [draft.profileId, String(draft.revision), Buffer.from(JSON.stringify(draft), 'utf8').toString('base64')];
  }

  /** Gate + save. */
  async approveAndSave(serverId: string, draft: ProfileRevision, effects: string[]): Promise<void> {
    const server = this.servers.require(serverId);
    const args = this.saveArgs(draft);
    const req = { server, op: OP_PROFILE_SAVE, args, target: `profile ${draft.name} rev ${draft.revision}`, confirmName: draft.name };
    const approval = await this.gate.request({
      ...req,
      impact: { level: 'isolated', blockers: [], effects, affectedGroups: [], requireTypedConfirmation: false },
      details: ['The full profile (commits, versions, digests, hash) is open in the editor.'],
    });
    try {
      await this.save(serverId, draft, approval);
      await this.gate.record(req, 'succeeded', `hash ${draft.hash}`);
    } catch (e) {
      await this.gate.record(req, 'failed', e instanceof Error ? e.message : String(e));
      throw e;
    }
  }

  /**
   * Read-only drift report: compares a saved revision with the CURRENT registry and re-checks that every pinned commit
   * is still reachable. Never changes the profile.
   */
  async drift(serverId: string, rev: ProfileRevision): Promise<DriftItem[]> {
    const items: DriftItem[] = [];
    const fw = await this.access.check(serverId, frameworkAsApp({ repoUrl: rev.framework.repoUrl, branch: rev.framework.branch }), { branch: rev.framework.branch, commit: rev.framework.commit });
    items.push(fw.ok ? { app: 'frappe', kind: 'ok', message: `pinned ${rev.framework.commit.slice(0, 12)} still on ${rev.framework.branch}${fw.branchHead && fw.branchHead !== rev.framework.commit ? ` (branch head is now ${fw.branchHead.slice(0, 12)})` : ''}` } : { app: 'frappe', kind: 'unreachable', message: fw.errors.map((e) => e.message).join(' ') });
    for (const a of rev.apps) {
      const def = this.apps.get(a.appId);
      if (!def) {
        items.push({ app: a.name, kind: 'removed-from-registry', message: 'no longer in the local registry — the profile keeps its own copy and is unaffected.' });
      } else if (def.repoUrl !== a.repoUrl || def.defaultBranch !== a.branch || (def.pinnedCommit && def.pinnedCommit !== a.commit)) {
        items.push({ app: a.name, kind: 'registry-changed', message: `registry now: ${def.repoUrl} ${def.defaultBranch}${def.pinnedCommit ? `@${def.pinnedCommit.slice(0, 12)}` : ''}; profile keeps ${a.branch}@${a.commit.slice(0, 12)}. Create a new revision to adopt it.` });
      }
      const probe: AppDefinition = def ?? { id: a.appId, name: a.name, variant: a.variant ?? 'Default', title: a.name, repoUrl: a.repoUrl, defaultBranch: a.branch, visibility: a.auth === 'deployKey' ? 'private' : 'public', auth: a.auth, createdAt: '', updatedAt: '' };
      const c = await this.access.check(serverId, { ...probe, repoUrl: a.repoUrl }, { branch: a.branch, commit: a.commit });
      items.push(c.ok ? { app: a.name, kind: 'ok', message: `pinned ${a.commit.slice(0, 12)} reachable on ${a.branch}` } : { app: a.name, kind: 'unreachable', message: c.errors.map((e) => e.message).join(' ') });
    }
    return items;
  }

  static sameContent(a: ProfileRevision, b: ProfileRevision): boolean {
    return canonicalJson(a.hashInput) === canonicalJson(b.hashInput);
  }
}
