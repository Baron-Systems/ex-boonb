import type { BuildServer } from '../build/BuildServer';
import { AppStore } from '../apps/AppStore';
import { appLabel, checkBranch, checkCommit, parseGitUrl } from '../apps/model';
import { BaronStateService } from '../baron/BaronStateService';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { required } from '../core/required';
import { DEFAULT_FRAMEWORK, PROFILE_NAME_RE, profileIdFor, ProfileRevision } from '../profiles/model';
import { Assembly, AppSpec, diffRevisions, FrameworkSpec, ProfileService, ProfileSpec } from '../profiles/ProfileService';
import { DocProvider } from '../ui/docs';
import type { Prompter } from '../ui/prompter';

export interface ProfileCommandDeps {
  servers: ServerStore;
  apps: AppStore;
  profiles: ProfileService;
  baron: BaronStateService;
  docs: DocProvider;
  prompter: () => Prompter;
  syncKnownHosts: () => Promise<void>;
  /** Phase 11: profiles live on the Build Server (asked once when none is chosen) */
  buildServer?: BuildServer;
}

/** Arguments that tests/automation may pass to skip pickers. */
export interface ProfileArgs {
  serverId?: string;
  profileId?: string;
  revision?: number;
}

function args(a: unknown): ProfileArgs {
  return (a && typeof a === 'object' ? a : {}) as ProfileArgs;
}

async function serverOf(d: ProfileCommandDeps, a: ProfileArgs): Promise<string> {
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
  return required(await d.prompter().pick(list.map((s) => ({ label: s.name, description: s.host, value: s.id })), { title: 'Framework Profiles — server' }));
}

async function ensurePrepared(d: ProfileCommandDeps, serverId: string): Promise<void> {
  await d.syncKnownHosts();
  const st = await d.baron.inspect(serverId);
  if (!st.prepared) {
    throw new BaronError('Validation', `"${d.servers.require(serverId).name}" is not prepared for Baron. Run "Prepare Server for Baron" first.`);
  }
}

export function renderProfile(rev: ProfileRevision, extra: string[] = []): string {
  return [
    `# Framework Profile: ${rev.name} — revision ${rev.revision}`,
    '',
    `- Profile id: \`${rev.profileId}\` · hash \`${rev.hash}\``,
    `- Created ${rev.createdAt} by ${rev.createdBy}`,
    '',
    '## Framework (separate from Applications)',
    `- ${rev.framework.repoUrl} · branch \`${rev.framework.branch}\` · commit \`${rev.framework.commit}\``,
    `- version ${rev.framework.version ?? '?'} · requires-python ${rev.framework.requiresPython ?? '?'} · engines.node ${rev.framework.nodeEngine ?? '?'}`,
    '',
    `## Applications (install order)${rev.apps.length ? '' : ' — none'}`,
    ...rev.apps.map((a, i) => `${i + 1}. **${a.name}**${a.variant ? ` (${a.variant})` : ''} ${a.version ?? ''} — ${a.repoUrl} · \`${a.branch}\` @ \`${a.commit}\` · ${a.auth === 'deployKey' ? 'deploy key' : 'public'}` +
      `\n   - requires-python ${a.requiresPython ?? '—'} · frappe-dependencies ${Object.entries(a.frappeDependencies).map(([k, v]) => `${k} ${v}`).join(', ') || '—'} · required_apps ${a.requiredApps.join(', ') || '—'}`),
    '',
    '## Runtime and builder (pinned)',
    `- Python ${rev.runtime.python} · Node ${rev.runtime.node}`,
    `- ${rev.builder.version} · ${rev.builder.arch}`,
    `- Base image ${rev.builder.baseImage}@${rev.builder.baseImageDigest}`,
    `- ${rev.builder.nodeTarball.file} sha256 ${rev.builder.nodeTarball.sha256}`,
    ...(rev.builder.resolvedFrom ? [`- Resolved from: images \`${rev.builder.resolvedFrom.imageRegistry}\` · Node \`${rev.builder.resolvedFrom.nodeDistUrl}\` (sources are configurable; identity is the digest/sha256)`] : []),
    ...(rev.validation.warnings.length ? ['', '## Warnings', ...rev.validation.warnings.map((w) => `- ${w}`)] : []),
    '',
    'Immutable: this revision is never modified. Changes create a new revision. No credentials are stored in profiles.',
    ...extra,
    '',
  ].join('\n');
}

function renderFailure(name: string, as: Assembly): string {
  return [
    `# Profile "${name}" cannot be saved`,
    '',
    ...(as.checkErrors.length ? ['## Repository / builder checks', ...as.checkErrors.map((e) => `- **${e.app}** — ${e.message}`)] : []),
    ...(as.compat && !as.compat.ok ? ['', '## Compatibility', ...as.compat.errors.map((e) => `- **${e.app}** — ${e.message}`)] : []),
    ...(as.compat?.warnings.length ? ['', '## Warnings', ...as.compat.warnings.map((w) => `- ${w.app}: ${w.message}`)] : []),
    '',
    'Nothing was written to the server.',
    '',
  ].join('\n');
}

async function frameworkSpec(p: Prompter, current?: FrameworkSpec): Promise<FrameworkSpec> {
  const base = current ?? { repoUrl: DEFAULT_FRAMEWORK.repoUrl, branch: DEFAULT_FRAMEWORK.branch };
  const choice = required(await p.pick<'head' | 'pin' | 'custom' | 'keep'>(
    [
      ...(current?.commit ? [{ label: `Keep framework commit ${current.commit.slice(0, 12)}`, detail: `${current.repoUrl} ${current.branch}`, value: 'keep' as const }] : []),
      { label: `${base.repoUrl} · ${base.branch} — branch head now`, description: current ? '' : 'Default', value: 'head' },
      { label: `${base.repoUrl} · ${base.branch} — pin a specific commit…`, value: 'pin' },
      { label: 'Other framework repository / branch…', value: 'custom' },
    ],
    { title: 'Framework (the Frappe repository is chosen here, not in Applications)' },
  ));
  if (choice === 'keep') {
    return { ...current! };
  }
  if (choice === 'head') {
    return { repoUrl: base.repoUrl, branch: base.branch };
  }
  if (choice === 'pin') {
    return { repoUrl: base.repoUrl, branch: base.branch, commit: required(await p.input({ title: 'Framework commit', prompt: 'Full 40-character SHA on the branch', validate: (v) => (v.trim() ? checkCommit(v) : 'Required') })).trim() };
  }
  const repoUrl = required(await p.input({ title: 'Framework repository', prompt: 'Public https URL', value: base.repoUrl, validate: (v) => { const u = parseGitUrl(v); return 'error' in u ? u.error : u.transport !== 'https' ? 'Use a public https URL.' : undefined; } })).trim();
  const branch = required(await p.input({ title: 'Framework branch', prompt: 'Branch', value: base.branch, validate: checkBranch })).trim();
  const commit = required(await p.input({ title: 'Framework commit (optional)', prompt: 'Full SHA, or empty for the branch head', value: '', validate: checkCommit })).trim();
  return { repoUrl, branch, ...(commit ? { commit } : {}) };
}

async function appVersionSpec(d: ProfileCommandDeps, p: Prompter, appId: string, current?: { branch: string; commit: string }): Promise<AppSpec> {
  const a = d.apps.require(appId);
  const choice = required(await p.pick<'keep' | 'head' | 'pinned' | 'commit' | 'branch'>(
    [
      ...(current ? [{ label: `Keep ${current.branch}@${current.commit.slice(0, 12)}`, detail: 'Same commit as the previous revision', value: 'keep' as const }] : []),
      { label: `Branch ${a.defaultBranch} — head now`, value: 'head' },
      ...(a.pinnedCommit ? [{ label: `Registry pinned commit ${a.pinnedCommit.slice(0, 12)}`, value: 'pinned' as const }] : []),
      { label: 'Specific commit…', value: 'commit' },
      { label: 'Other branch…', value: 'branch' },
    ],
    { title: `${appLabel(a)} — version for this profile` },
  ));
  switch (choice) {
    case 'keep':
      return { appId, branch: current!.branch, commit: current!.commit };
    case 'head':
      return { appId, branch: a.defaultBranch };
    case 'pinned':
      return { appId, branch: a.defaultBranch, commit: a.pinnedCommit };
    case 'commit':
      return { appId, branch: a.defaultBranch, commit: required(await p.input({ title: `${a.name} commit`, prompt: `Full SHA on ${a.defaultBranch}`, validate: (v) => (v.trim() ? checkCommit(v) : 'Required') })).trim() };
    default: {
      const branch = required(await p.input({ title: `${a.name} branch`, prompt: 'Branch', value: a.defaultBranch, validate: checkBranch })).trim();
      return { appId, branch };
    }
  }
}

async function assembleWithProgress(d: ProfileCommandDeps, serverId: string, spec: ProfileSpec): Promise<Assembly> {
  return d.prompter().progress(`Baron: checking framework, applications and builder pins on ${d.servers.require(serverId).name} (read-only)…`, () =>
    d.profiles.assemble(serverId, spec),
  );
}

export async function newProfile(d: ProfileCommandDeps, arg: unknown): Promise<ProfileRevision> {
  const a = args(arg);
  const serverId = await serverOf(d, a);
  await ensurePrepared(d, serverId);
  const existing = await d.profiles.list(serverId);
  const p = d.prompter();
  const name = required(await p.input({
    title: 'New Framework Profile (1/3)',
    prompt: 'Profile name',
    placeHolder: 'e.g. v16 standard',
    validate: (v) => (!PROFILE_NAME_RE.test(v.trim()) ? '3–60 characters: letters, digits, space, ".", "_", "-"' : existing.some((x) => x.id === profileIdFor(v.trim())) ? 'A profile with this name already exists on the server (create a new revision instead).' : undefined),
  })).trim();
  const framework = await frameworkSpec(p);
  const registry = d.apps.list();
  const picked = registry.length
    ? required(await p.pickMany(registry.map((x) => ({ label: appLabel(x), description: `${x.visibility} · ${x.defaultBranch}`, detail: x.repoUrl, value: x.id })), { title: 'New Framework Profile (3/3): applications from the registry (one variant per application)' }))
    : [];
  const appSpecs: AppSpec[] = [];
  for (const id of picked) {
    appSpecs.push(await appVersionSpec(d, p, id));
  }
  const spec: ProfileSpec = { name, profileId: profileIdFor(name), revision: 1, framework, apps: appSpecs };
  const as = await assembleWithProgress(d, serverId, spec);
  if (!as.draft) {
    await d.docs.show(`Profile ${name} — not saved`, renderFailure(name, as));
    const first = [...as.checkErrors, ...(as.compat?.errors ?? [])][0];
    throw new BaronError('Validation', `Profile "${name}" was not saved: ${first ? `${first.app} — ${first.message}` : 'validation failed'} (details in the editor).`);
  }
  await d.docs.show(`Profile ${name} rev 1`, renderProfile(as.draft));
  await d.profiles.approveAndSave(serverId, as.draft, [
    `Creates ${as.draft.profileId}/rev-1.json (immutable). Hash ${as.draft.hash.slice(0, 16)}…`,
    `${as.draft.apps.length} application(s); framework ${as.draft.framework.branch}@${as.draft.framework.commit.slice(0, 12)}.`,
    ...(as.draft.validation.warnings.length ? [`${as.draft.validation.warnings.length} warning(s) — see the document.`] : []),
  ]);
  d.prompter().info(`Profile "${name}" saved as revision 1.`);
  return as.draft;
}

async function pickProfile(d: ProfileCommandDeps, a: ProfileArgs, serverId: string, title: string) {
  const list = await d.profiles.list(serverId);
  const id = a.profileId ?? required(await d.prompter().pick(list.map((x) => ({ label: x.latest?.name ?? x.id, description: `rev ${x.revisions.at(-1)}`, value: x.id })), { title }));
  const s = list.find((x) => x.id === id);
  if (!s?.latest) {
    throw new BaronError('NotFound', `Profile ${id} not found on the server.`);
  }
  return s;
}

export async function showProfile(d: ProfileCommandDeps, arg: unknown): Promise<ProfileRevision> {
  const a = args(arg);
  const serverId = await serverOf(d, a);
  const s = await pickProfile(d, a, serverId, 'Show Framework Profile');
  const rev = await d.profiles.read(serverId, s.id, a.revision ?? s.revisions.at(-1)!);
  await d.docs.show(`Profile ${rev.name} rev ${rev.revision}`, renderProfile(rev, [`Revisions on the server: ${s.revisions.join(', ')}`]));
  return rev;
}

export async function validateProfile(d: ProfileCommandDeps, arg: unknown) {
  const a = args(arg);
  const serverId = await serverOf(d, a);
  const s = await pickProfile(d, a, serverId, 'Validate Framework Profile');
  const integrity = Object.entries(s.integrity).filter(([, p]) => p.length);
  const rev = s.latest!;
  const drift = await d.prompter().progress(`Baron: re-checking ${rev.name} (read-only)…`, () => d.profiles.drift(serverId, rev));
  await d.docs.show(`Validate ${rev.name}`, [
    `# Validation of ${rev.name} (rev ${rev.revision}) — read-only, nothing was changed`,
    '',
    '## Integrity (server + extension)',
    ...(integrity.length ? integrity.map(([n, p]) => `- rev ${n}: **${p.join(', ')}**`) : [`- all ${s.revisions.length} revision(s) intact`]),
    '',
    '## Pinned commits and registry drift',
    ...drift.map((x) => `- **${x.app}** [${x.kind}] ${x.message}`),
    '',
  ].join('\n'));
  return { integrity, drift };
}

export async function newRevision(d: ProfileCommandDeps, arg: unknown): Promise<ProfileRevision> {
  const a = args(arg);
  const serverId = await serverOf(d, a);
  await ensurePrepared(d, serverId);
  const s = await pickProfile(d, a, serverId, 'New Profile Revision');
  const prev = await d.profiles.read(serverId, s.id, s.revisions.at(-1)!);
  const p = d.prompter();
  const framework = await frameworkSpec(p, { repoUrl: prev.framework.repoUrl, branch: prev.framework.branch, commit: prev.framework.commit });
  const registry = d.apps.list();
  const keepIds = prev.apps.map((x) => x.appId).filter((id) => registry.some((r) => r.id === id));
  const picked = required(await p.pickMany(registry.map((x) => ({ label: `${keepIds.includes(x.id) ? '● ' : ''}${appLabel(x)}`, description: x.defaultBranch, value: x.id })), { title: `${prev.name}: applications for revision ${prev.revision + 1}` }));
  const specs: AppSpec[] = [];
  for (const id of picked) {
    const old = prev.apps.find((x) => x.appId === id);
    specs.push(await appVersionSpec(d, p, id, old ? { branch: old.branch, commit: old.commit } : undefined));
  }
  const as = await assembleWithProgress(d, serverId, { name: prev.name, profileId: prev.profileId, revision: prev.revision + 1, framework, apps: specs });
  if (!as.draft) {
    await d.docs.show(`Profile ${prev.name} — revision not saved`, renderFailure(prev.name, as));
    throw new BaronError('Validation', `New revision of "${prev.name}" was not saved (details in the editor).`);
  }
  const changes = diffRevisions(prev, as.draft);
  if (!changes.length) {
    d.prompter().info(`No change compared with revision ${prev.revision}; nothing saved.`);
    return prev;
  }
  await d.docs.show(`Profile ${prev.name} rev ${as.draft.revision}`, renderProfile(as.draft, ['', `## Changes from revision ${prev.revision}`, ...changes.map((c) => `- ${c}`)]));
  await d.profiles.approveAndSave(serverId, as.draft, [`Creates revision ${as.draft.revision}; revision ${prev.revision} stays unchanged.`, ...changes]);
  d.prompter().info(`Profile "${prev.name}" revision ${as.draft.revision} saved.`);
  return as.draft;
}
