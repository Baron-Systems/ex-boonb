import { AppStore } from '../apps/AppStore';
import { appLabel } from '../apps/model';
import type { AppDefinition } from '../apps/model';
import type { BuildServer } from '../build/BuildServer';
import { BuildService, FINAL_BUILD_STATES, buildArgs, hash12Of } from '../build/BuildService';
import { supplyImage, transferSteps } from '../build/imageSupply';
import type { ImageTransfer } from '../build/ImageTransfer';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import type { ServerRecord } from '../core/model/server';
import { required } from '../core/required';
import { OP_H_BUILD_START, OP_H_SITE_APP_INSTALL, OP_H_SITE_UPDATE, OP_PROFILE_SAVE } from '../ops/catalog';
import { PlanApproval, PlanStep, SafetyGate } from '../ops/safety';
import type { ProfileRevision } from '../profiles/model';
import { AppSpec, ProfileService } from '../profiles/ProfileService';
import type { SiteRecord } from '../sites/model';
import { SiteService } from '../sites/SiteService';
import { DocProvider } from '../ui/docs';
import type { Prompter } from '../ui/prompter';

/**
 * Phase 11 (1.1.0): "Add App to Site…" and "Update App…" — the Revision → Build → Update → Install chain as ONE command
 * with ONE confirmation. Profiles live on the Build Server; images are built there once and copied (byte-identical) to
 * the other servers. Images stay immutable: a failure before a site's update leaves it untouched, and Rollback Update…
 * works as for any update.
 */
export interface RolloutDeps {
  servers: ServerStore;
  sites: SiteService;
  profiles: ProfileService;
  build: BuildService;
  apps: AppStore;
  gate: SafetyGate;
  docs: DocProvider;
  prompter: () => Prompter;
  output: { append(s: string): void; show(preserveFocus?: boolean): void };
  buildServer: BuildServer;
  images: ImageTransfer;
  /** tests: short polling */
  pollMs?: number;
}

interface A {
  serverId?: string;
  site?: string;
  /** Add App: registry ids; Update App: the application name */
  appIds?: string[];
  app?: string;
  /** tests / automation: the sites to update (server id|site) and the answer at the production pause */
  sites?: string[];
}

function A(a: unknown): A {
  const o = (a && typeof a === 'object' ? a : {}) as A & { s?: SiteRecord; app?: unknown };
  const app = o.app && typeof o.app === 'object' ? (o.app as AppDefinition).name : o.app;
  return { ...o, app: app as string | undefined, ...(o.s?.site ? { site: o.s.site } : {}) };
}

const isProduction = (s: ServerRecord) => s.environment === 'production';

async function waitBuild(d: RolloutDeps, serverId: string, h: string): Promise<void> {
  let last = '';
  for (;;) {
    const st = await d.build.status(serverId, h);
    const step = `${st?.state ?? '?'}${st && 'step' in st && st.step ? ` · ${String(st.step)}` : ''}`;
    if (step !== last) {
      d.output.append(`  build ${h}: ${step}\n`);
      last = step;
    }
    if (st && (FINAL_BUILD_STATES as readonly string[]).includes(st.state)) {
      if (st.state !== 'done' && st.state !== 'exists') {
        throw new BaronError('Remote', `The build of ${h} ended ${st.state} (Show Build Log on the Build Server).`);
      }
      return;
    }
    await new Promise((r) => setTimeout(r, d.pollMs ?? 10_000));
  }
}

/** The profile revision a site runs, read from the Build Server (where profiles live from 1.1.0). */
async function originOf(d: RolloutDeps, serverId: string, s: SiteRecord, bs: string): Promise<ProfileRevision> {
  const st = await d.build.status(serverId, s.hash12).catch(() => undefined);
  const prof = st?.manifest?.profile;
  if (!prof) {
    throw new BaronError('Validation', `The image of ${s.site} has no profile record (${s.hash12}).`);
  }
  const rev = await d.profiles.read(bs, prof.id, Number(prof.revision)).catch(() => undefined);
  if (!rev) {
    const bsName = d.servers.require(bs).name;
    throw new BaronError('Validation', `The profile ${prof.id} of ${s.site} is not on the Build Server ${bsName}. Use "Move Profiles to Build Server…" on ${d.servers.require(serverId).name} first.`);
  }
  return rev;
}

async function nextRevision(d: RolloutDeps, bs: string, profileId: string): Promise<number> {
  const all = (await d.profiles.list(bs)).find((x) => x.id === profileId);
  return Math.max(0, ...(all?.revisions ?? [])) + 1;
}

/** Assemble (read-only) a new revision on the Build Server, keeping the base image / Node pins of `rev`. */
async function assembleNext(d: RolloutDeps, bs: string, rev: ProfileRevision, apps: AppSpec[], what: string): Promise<ProfileRevision> {
  const spec = {
    name: rev.name,
    profileId: rev.profileId,
    revision: await nextRevision(d, bs, rev.profileId),
    framework: { repoUrl: rev.framework.repoUrl, branch: rev.framework.branch, commit: rev.framework.commit },
    apps,
    keepPins: { builder: rev.builder, runtime: rev.runtime },
  };
  const as = await d.prompter().progress(`Baron: resolving ${what} (read-only)`, () => d.profiles.assemble(bs, spec));
  if (!as.draft) {
    const why = [...as.checkErrors.map((e) => `${e.app}: ${e.message}`), ...(as.compat?.errors ?? []).map((e) => `${e.app}: ${e.message}`)];
    throw new BaronError('Validation', `${what}: the new revision could not be assembled — ${why.join('; ') || 'see the profile checks'}`);
  }
  return as.draft;
}

/** A saved revision with exactly this content (same hash): reused instead of saving a duplicate. */
async function sameRevision(d: RolloutDeps, bs: string, draft: ProfileRevision): Promise<ProfileRevision | undefined> {
  const all = (await d.profiles.list(bs)).find((x) => x.id === draft.profileId);
  for (const n of [...(all?.revisions ?? [])].reverse()) {
    const r = await d.profiles.read(bs, draft.profileId, n).catch(() => undefined);
    if (r?.hash === draft.hash) {
      return r;
    }
  }
  return undefined;
}

/** The new revision as an image to build: an identical saved revision is reused (not saved again). */
async function imageFor(d: RolloutDeps, bs: string, assembled: ProfileRevision): Promise<NewImage> {
  const existing = await sameRevision(d, bs, assembled);
  const draft = existing ?? assembled;
  const h = hash12Of(draft);
  return { draft, h, saved: !!existing, exists: (await d.build.status(bs, h).catch(() => undefined))?.state === 'done' };
}

interface Job {
  server: ServerRecord;
  site: string;
  from: string;
  hash12: string;
  label: string;
  install: string[];
}

interface NewImage {
  draft: ProfileRevision;
  h: string;
  /** the revision is saved already (same content): not saved again */
  saved: boolean;
  exists: boolean;
}

/** Plan steps: save + build each new revision on the Build Server, copy images, update (and install) every site. */
function planSteps(d: RolloutDeps, bsRec: ServerRecord, images: NewImage[], jobs: Job[], present: Set<string>): PlanStep[] {
  const steps: PlanStep[] = [];
  for (const x of images) {
    if (!x.saved) {
      steps.push({ server: bsRec, op: OP_PROFILE_SAVE, args: d.profiles.saveArgs(x.draft), target: `profile ${x.draft.name} rev ${x.draft.revision}` });
    }
    if (!x.exists) {
      steps.push({ server: bsRec, op: OP_H_BUILD_START, args: buildArgs(x.draft, d.build.effectiveSources()), target: `image ${x.h} on the Build Server` });
    }
  }
  const copies = new Set<string>();
  for (const j of jobs) {
    const key = `${j.server.id}|${j.hash12}`;
    if (j.server.id !== bsRec.id && !present.has(key) && !copies.has(key)) {
      copies.add(key);
      steps.push(...transferSteps(d, { hash12: j.hash12, label: j.label, apps: [], from: bsRec.id }, j.server.id));
    }
    if (j.hash12 !== j.from) {
      steps.push({ server: j.server, op: OP_H_SITE_UPDATE, args: [j.site, j.hash12, '0'], target: `${j.site} → ${j.hash12}` });
    }
    for (const app of j.install) {
      steps.push({ server: j.server, op: OP_H_SITE_APP_INSTALL, args: [j.site, app], target: `install ${app} on ${j.site}` });
    }
  }
  return steps;
}

type Row = { server: string; site: string; result: 'done' | 'failed' | 'not started' | 'skipped'; message: string };

/** Runs one site: copy its image if needed, update, install. Throws on the first problem. */
async function runJob(d: RolloutDeps, plan: PlanApproval, bs: string, j: Job): Promise<void> {
  const out = d.output;
  out.append(`▶ ${j.server.name} · ${j.site}\n`);
  await supplyImage(d, { hash12: j.hash12, label: j.label, apps: [], from: j.server.id === bs ? undefined : bs }, j.server.id, plan);
  if (j.hash12 !== j.from) {
    const args = [j.site, j.hash12, '0'];
    await d.sites.runApproved(j.server.id, OP_H_SITE_UPDATE, args, plan.approve(OP_H_SITE_UPDATE, j.server.id, args));
    const st = await d.sites.waitIdle(j.server.id, j.site, 3 * 3600_000, d.pollMs ?? 5000, (m) => out.append(`  … ${m}\n`));
    if (st.state !== 'ready') {
      throw new BaronError('Remote', `update ${st.state}: ${st.message ?? ''} — "Rollback Update…" is available`);
    }
    out.append(`  ✔ updated to ${j.hash12}\n`);
  }
  for (const app of j.install) {
    const args = [j.site, app];
    await d.sites.runApproved(j.server.id, OP_H_SITE_APP_INSTALL, args, plan.approve(OP_H_SITE_APP_INSTALL, j.server.id, args));
    const st = await d.sites.waitIdle(j.server.id, j.site, 3 * 3600_000, d.pollMs ?? 5000, (m) => out.append(`  … ${m}\n`));
    if (st.state !== 'ready') {
      throw new BaronError('Remote', `install ${app} ${st.state}: ${st.message ?? ''}`);
    }
    out.append(`  ✔ ${app} installed\n`);
  }
}

/** Saves and builds the new revisions on the Build Server (each build waited for). */
async function buildAll(d: RolloutDeps, plan: PlanApproval, bs: string, images: NewImage[]): Promise<void> {
  for (const x of images) {
    if (!x.saved) {
      const saveArgs = d.profiles.saveArgs(x.draft);
      await d.profiles.save(bs, x.draft, plan.approve(OP_PROFILE_SAVE, bs, saveArgs));
      d.output.append(`✔ profile ${x.draft.name} revision ${x.draft.revision} saved on the Build Server\n`);
    }
    if (!x.exists) {
      const bArgs = buildArgs(x.draft, d.build.effectiveSources());
      const t0 = Date.now();
      await d.build.start(bs, x.draft, d.build.effectiveSources(), plan.approve(OP_H_BUILD_START, bs, bArgs));
      await waitBuild(d, bs, x.h);
      d.output.append(`✔ image ${x.h} built in ${((Date.now() - t0) / 60000).toFixed(1)} min\n`);
    }
  }
}

function report(title: string, rows: Row[]): string {
  return [
    `# ${title}`,
    '',
    '| Server | Site | Result | Message |',
    '|---|---|---|---|',
    ...rows.map((r) => `| ${r.server} | ${r.site} | ${r.result === 'done' ? '✔ done' : r.result === 'failed' ? '✖ FAILED' : r.result} | ${r.message.replace(/\|/g, '/')} |`),
    '',
  ].join('\n');
}

// ---------------------------------------------------------------- Add App to Site…

/**
 * Add App to Site…: chosen applications (Applications view) on one site. A new revision of the site's profile with
 * them (newest commit of their branch; the other pins unchanged) is saved and built on the Build Server, the image copied
 * to the site's server when needed, the site updated (backup, stop, migrate, check) and the applications installed.
 * An application that is already in the site's image is only installed.
 */
export async function addAppToSite(d: RolloutDeps, arg: unknown): Promise<SiteRecord> {
  const a = A(arg);
  const p = d.prompter();
  const servers = d.servers.list().filter((x) => x.status === 'verified' && x.role !== 'backup');
  const serverId = a.serverId ?? required(await p.pick(servers.map((x) => ({ label: x.name, description: x.host, value: x.id })), { title: 'Add App to Site — server' }));
  const server = d.servers.require(serverId);
  const list = await d.sites.list(serverId);
  const siteName = a.site ?? required(await p.pick(list.filter((x) => x.state === 'ready').map((x) => ({ label: x.site, description: ['frappe', ...x.apps].join(', '), value: x.site })), { title: 'Add App to Site — site' }));
  const s = list.find((x) => x.site === siteName);
  if (!s || s.state !== 'ready') {
    throw new BaronError('Validation', `${siteName} is ${s?.state ?? 'not found'}; Add App needs a ready site.`);
  }
  const bs = await d.buildServer.require(p);
  const bsRec = d.servers.require(bs);
  const rev = await originOf(d, serverId, s, bs);
  const inImage = new Set(['frappe', ...rev.apps.map((x) => x.name)]);
  const choices = d.apps.list().filter((x) => !s.apps.includes(x.name) && x.name !== 'frappe');
  if (!choices.length) {
    throw new BaronError('Validation', 'Every application of the Applications view is on this site already. Add one there first ("Add Application…" or "New App (GitHub)…").');
  }
  const ids = a.appIds ?? required(await p.pickMany(choices.map((x) => ({ label: appLabel(x), description: inImage.has(x.name) ? 'in the image already: install only' : `${x.defaultBranch} (newest commit)`, value: x.id })), { title: `Add to ${s.site} — which applications?` }));
  if (!ids.length) {
    throw new BaronError('Cancelled', 'No application chosen.');
  }
  const picked = ids.map((id) => d.apps.require(id));
  const dup = picked.find((x) => picked.filter((y) => y.name === x.name).length > 1);
  if (dup) {
    throw new BaronError('Validation', `${dup.name} is chosen twice (two variants of one application).`);
  }
  const toBuild = picked.filter((x) => !inImage.has(x.name));
  let image: NewImage | undefined;
  if (toBuild.length) {
    const apps: AppSpec[] = [...rev.apps.map((x) => ({ appId: x.appId, branch: x.branch, commit: x.commit })), ...toBuild.map((x) => ({ appId: x.id, branch: x.defaultBranch }))];
    image = await imageFor(d, bs, await assembleNext(d, bs, rev, apps, `${rev.name} + ${toBuild.map((x) => x.name).join(', ')}`));
  }
  const h = image?.h ?? s.hash12;
  // install order: the profile's order (required apps first)
  const order = image ? image.draft.apps.map((x) => x.name) : rev.apps.map((x) => x.name);
  const install = picked.map((x) => x.name).sort((x, y) => order.indexOf(x) - order.indexOf(y));
  const present = new Set((await d.build.status(serverId, h).catch(() => undefined))?.state === 'done' ? [`${serverId}|${h}`] : []);
  const job: Job = { server, site: s.site, from: s.hash12, hash12: h, label: image ? `${image.draft.name} rev ${image.draft.revision}` : 'current image', install };
  await d.docs.show(`Add App — ${s.site}`, [
    `# Add ${install.join(', ')} to ${s.site}`,
    '',
    ...(image ? [
      `1. Profile **${rev.name}**: revision ${image.draft.revision}${image.saved ? ' (saved already, same content: reused)' : ''} = revision ${rev.revision} + ${toBuild.map((x) => `**${x.name}** (${x.defaultBranch}@${image!.draft.apps.find((y) => y.name === x.name)!.commit.slice(0, 12)})`).join(', ')}. Every other commit, the base image and Node stay as they are.`,
      `2. Image \`baron/frappe:${h}\` ${image.exists ? 'exists already on the Build Server (reused)' : `is built on the Build Server **${bsRec.name}** (cached layers reused: only the new application and what follows it is built)`}.`,
      serverId === bs || present.size ? `3. The image is on ${server.name} already.` : `3. The image is copied to **${server.name}** (byte-identical, sha256 checked on both sides).`,
      `4. **${s.site} is updated**: full backup → stopped → migrate → started and checked. If that fails, the site stays stopped and "Rollback Update…" is offered.`,
    ] : ['The applications are in the site\'s image already: no build, no update.']),
    `${image ? '5' : '-'}. **Installed**: ${install.join(', ')} (each with a backup first).`,
    '',
    'Other sites of this profile keep their image: nothing changes for them.',
    '',
  ].join('\n'));
  const plan = await d.gate.requestPlan({
    title: `Add ${install.join(', ')} to ${s.site}`,
    summary: [
      image ? `New revision ${image.draft.revision} of ${rev.name}, image ${h}${image.exists ? ' (exists)' : ` built on ${bsRec.name}`}; ${s.site} updated, then ${install.join(', ')} installed.` : `${install.join(', ')} installed on ${s.site} (already in its image).`,
      'Backups are taken before the update and before each installation.',
    ],
    steps: planSteps(d, bsRec, image ? [image] : [], [job], present),
    confirmName: s.site,
    typed: isProduction(server),
    ttlMs: 24 * 3600_000,
  });
  d.output.show(true);
  d.output.append(`\n===== add ${install.join(', ')} → ${s.site} (${server.name}) =====\n`);
  await p.progress(`Baron: adding ${install.join(', ')} to ${s.site}`, async () => {
    await buildAll(d, plan, bs, image ? [image] : []);
    await runJob(d, plan, bs, job);
  });
  const st = (await d.sites.list(serverId)).find((x) => x.site === s.site)!;
  p.info(`${install.join(', ')} ${install.length === 1 ? 'is' : 'are'} installed on ${s.site}${image ? ` (image ${h}, ${image.draft.name} rev ${image.draft.revision})` : ''}.`);
  return st;
}

// ---------------------------------------------------------------- Update App…

export interface UpdateAppReport {
  app: string;
  commit: string;
  rows: Row[];
}

/**
 * Update App…: the newest commit of one application's branch, on every site that runs it — on every server. One new
 * revision per profile involved (only that application's commit changes; base image and Node kept) is built once on the
 * Build Server. Test and staging sites are updated first; then the run PAUSES and asks before production (typed word),
 * and production sites follow one after another. The first failure stops everything after it.
 */
export async function updateApp(d: RolloutDeps, arg: unknown): Promise<UpdateAppReport> {
  const a = A(arg);
  const p = d.prompter();
  const bs = await d.buildServer.require(p);
  const bsRec = d.servers.require(bs);
  const servers = d.servers.list().filter((x) => x.status === 'verified' && x.role !== 'backup');
  // every ready site and the profile revision it runs
  const found: Array<{ server: ServerRecord; s: SiteRecord; rev?: ProfileRevision; problem?: string }> = [];
  await p.progress('Baron: looking for the sites on every server (read-only)', async () => {
    for (const server of servers) {
      const sites = (await d.sites.list(server.id).catch(() => [] as SiteRecord[])).filter((x) => x.state === 'ready');
      for (const s of sites) {
        try {
          found.push({ server, s, rev: await originOf(d, server.id, s, bs) });
        } catch (e) {
          found.push({ server, s, problem: e instanceof Error ? e.message : String(e) });
        }
      }
    }
  });
  const names = [...new Set(found.flatMap((x) => x.rev ? x.rev.apps.map((y) => y.name).concat(['frappe']) : []))].sort();
  const app = a.app ?? required(await p.pick(names.map((n) => ({ label: n, description: `${found.filter((x) => x.rev && (n === 'frappe' || x.rev.apps.some((y) => y.name === n))).length} site(s)`, value: n })), { title: 'Update App — which application?' }));
  const using = found.filter((x) => x.rev && (app === 'frappe' || x.rev.apps.some((y) => y.name === app)));
  if (!using.length) {
    throw new BaronError('NotFound', `No ready site runs ${app}${found.some((x) => x.problem) ? ` (some sites could not be read: ${found.filter((x) => x.problem).map((x) => x.s.site).join(', ')})` : ''}.`);
  }
  // one new revision per profile: the newest revision of the profile with this application at the head of its branch
  const images = new Map<string, NewImage & { old: string }>();
  for (const profileId of [...new Set(using.map((x) => x.rev!.profileId))]) {
    const summary = (await d.profiles.list(bs)).find((x) => x.id === profileId)!;
    const latest = await d.profiles.read(bs, profileId, Math.max(...summary.revisions));
    const comp = app === 'frappe' ? latest.framework : latest.apps.find((y) => y.name === app);
    if (!comp) {
      continue; // the newest revision dropped the application: nothing to update in this profile
    }
    const apps = latest.apps.map((x) => (x.name === app ? { appId: x.appId, branch: x.branch } : { appId: x.appId, branch: x.branch, commit: x.commit }));
    const base = app === 'frappe' ? { ...latest, framework: { ...latest.framework, commit: undefined as unknown as string } } : latest;
    const draft = await assembleNext(d, bs, base, apps, `${latest.name}: ${app} ${comp.branch}`);
    const nowCommit = app === 'frappe' ? draft.framework.commit : draft.apps.find((y) => y.name === app)!.commit;
    if (nowCommit === comp.commit) {
      continue; // no new commit for this profile
    }
    images.set(profileId, { ...(await imageFor(d, bs, draft)), old: comp.commit });
  }
  if (!images.size) {
    p.info(`${app}: no new commit on its branch — every site is current.`);
    return { app, commit: '', rows: [] };
  }
  const commitOf = (x: NewImage) => (app === 'frappe' ? x.draft.framework.commit : x.draft.apps.find((y) => y.name === app)!.commit);
  let jobs: Job[] = using.filter((x) => images.has(x.rev!.profileId)).map((x) => {
    const img = images.get(x.rev!.profileId)!;
    return { server: x.server, site: x.s.site, from: x.s.hash12, hash12: img.h, label: `${img.draft.name} rev ${img.draft.revision}`, install: [] };
  }).filter((j) => j.from !== j.hash12);
  // test and staging first, production last; inside: by server then site
  const rank = (s: ServerRecord) => (isProduction(s) ? 1 : 0);
  jobs.sort((x, y) => rank(x.server) - rank(y.server) || x.server.name.localeCompare(y.server.name) || x.site.localeCompare(y.site));
  if (a.sites) {
    jobs = jobs.filter((j) => a.sites!.includes(`${j.server.id}|${j.site}`) || a.sites!.includes(j.site));
  } else {
    const picked = required(await p.pickMany(jobs.map((j) => ({ label: j.site, description: `${j.server.name} (${j.server.environment}) · ${j.from} → ${j.hash12}`, value: `${j.server.id}|${j.site}`, picked: true })), { title: `Update ${app} — which sites? (test/staging first, then a pause before production)` }));
    jobs = jobs.filter((j) => picked.includes(`${j.server.id}|${j.site}`));
  }
  if (!jobs.length) {
    throw new BaronError('Cancelled', 'No site chosen.');
  }
  const usedImages = [...images.values()].filter((x) => jobs.some((j) => j.hash12 === x.h));
  const present = new Set<string>();
  for (const j of jobs) {
    if ((await d.build.status(j.server.id, j.hash12).catch(() => undefined))?.state === 'done') {
      present.add(`${j.server.id}|${j.hash12}`);
    }
  }
  const first = jobs.filter((j) => !isProduction(j.server));
  const prod = jobs.filter((j) => isProduction(j.server));
  await d.docs.show(`Update ${app}`, [
    `# Update ${app}`,
    '',
    ...usedImages.map((x) => `- Profile **${x.draft.name}** revision ${x.draft.revision}: ${app} \`${(images.get(x.draft.profileId)!.old ?? '').slice(0, 12)}\` → \`${commitOf(x).slice(0, 12)}\` · image \`${x.h}\` ${x.exists ? '(exists)' : `built on ${bsRec.name}`}`),
    '',
    '## Sites, in this order',
    ...first.map((j, i) => `${i + 1}. ${j.site} — ${j.server.name} (${j.server.environment})`),
    ...(first.length && prod.length ? ['', `**⏸ Pause**: after these, Baron stops and asks before any production site (open them and check first).`, ''] : []),
    ...prod.map((j, i) => `${first.length + i + 1}. ${j.site} — ${j.server.name} (**production**)`),
    '',
    'Each site: image copied when needed → full backup → stopped → migrate → started and checked. The FIRST failure stops the run; that site stays stopped with "Rollback Update…" offered.',
    '',
    ...(found.some((x) => x.problem) ? ['## Not considered', ...found.filter((x) => x.problem).map((x) => `- ${x.s.site} (${x.server.name}): ${x.problem}`), ''] : []),
  ].join('\n'));
  const plan = await d.gate.requestPlan({
    title: `Update ${app} on ${jobs.length} site(s)`,
    summary: [
      `${usedImages.length} new image(s) built once on the Build Server ${bsRec.name}; copied to the other servers.`,
      first.length && prod.length ? `${first.length} test/staging site(s) first, then a PAUSE before ${prod.length} production site(s).` : `${jobs.length} site(s), one after another.`,
      'The first failure stops the run.',
    ],
    steps: planSteps(d, bsRec, usedImages, jobs, present),
    confirmName: app,
    typed: prod.length > 0,
    ttlMs: 48 * 3600_000,
  });
  const rows: Row[] = [];
  const out = d.output;
  out.show(true);
  out.append(`\n===== update ${app}: ${jobs.length} site(s) =====\n`);
  let stopped = false;
  const runAll = async (list: Job[]) => {
    for (const j of list) {
      if (stopped) {
        rows.push({ server: j.server.name, site: j.site, result: 'not started', message: 'stopped after a failure' });
        continue;
      }
      try {
        await runJob(d, plan, bs, j);
        rows.push({ server: j.server.name, site: j.site, result: 'done', message: `→ ${j.hash12}` });
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        rows.push({ server: j.server.name, site: j.site, result: 'failed', message: msg });
        out.append(`  ✖ ${msg}\n  the run stops here.\n`);
        stopped = true;
      }
    }
  };
  await p.progress(`Baron: updating ${app}`, async () => {
    try {
      await buildAll(d, plan, bs, usedImages);
    } catch (e) {
      stopped = true;
      const msg = e instanceof Error ? e.message : String(e);
      out.append(`✖ ${msg}\nno site was touched.\n`);
      jobs.forEach((j) => rows.push({ server: j.server.name, site: j.site, result: 'not started', message: `build: ${msg}` }));
      return;
    }
    await runAll(first);
  });
  if (!stopped && first.length && prod.length) {
    // ⏸ the pause: the owner checks the test/staging sites before any production site is touched
    const go = await p.input({
      title: `Update ${app}: ${first.length} test/staging site(s) updated — continue with ${prod.length} PRODUCTION site(s)?`,
      prompt: `Open ${first.map((j) => j.site).join(', ')} and check them. Type "production" to continue; Esc stops here (production sites stay as they are).`,
      validate: (v) => (v.trim() === 'production' ? undefined : 'Type production to continue, or press Esc to stop.'),
    });
    if (go?.trim() !== 'production') {
      stopped = true;
      prod.forEach((j) => rows.push({ server: j.server.name, site: j.site, result: 'skipped', message: 'stopped at the pause before production' }));
    }
  }
  if (!stopped || rows.length < jobs.length) {
    await p.progress(`Baron: updating ${app} (production)`, () => runAll(prod.filter((j) => !rows.some((r) => r.site === j.site && r.server === j.server.name))));
  }
  for (const id of new Set(jobs.map((j) => j.server.id))) {
    await d.sites.list(id).catch(() => undefined);
  }
  const commit = usedImages.map(commitOf)[0] ?? '';
  await d.docs.show(`Update ${app} — report`, report(`Update ${app} → ${commit.slice(0, 12)}`, rows));
  const failed = rows.find((r) => r.result === 'failed');
  if (failed) {
    p.warn(`Update ${app} STOPPED at ${failed.site} (${failed.server}): ${failed.message}`);
  } else if (rows.some((r) => r.result === 'skipped')) {
    p.info(`Update ${app}: test/staging sites updated; production was not touched (stopped at the pause).`);
  } else {
    p.info(`Update ${app}: ${rows.filter((r) => r.result === 'done').length} site(s) updated.`);
  }
  return { app, commit, rows };
}

// ---------------------------------------------------------------- Move Profiles to Build Server…

/**
 * Move Profiles to Build Server…: a server's own (pre-1.1.0) profile revisions are copied, unchanged and hash-verified,
 * to the Build Server, so its sites can use Add App / Update App. Nothing is deleted on the server; a revision that
 * exists on the Build Server with other content is reported, never overwritten.
 */
export async function moveProfiles(d: RolloutDeps, arg: unknown): Promise<{ copied: string[]; same: string[]; conflicts: string[] }> {
  const a = A(arg) as A & { id?: string; server?: ServerRecord };
  const p = d.prompter();
  const bs = await d.buildServer.require(p);
  const servers = d.servers.list().filter((x) => x.status === 'verified' && x.role !== 'backup' && x.id !== bs);
  const serverId = a.serverId ?? a.server?.id ?? required(await p.pick(servers.map((x) => ({ label: x.name, description: x.host, value: x.id })), { title: 'Move Profiles to Build Server — from which server?' }));
  if (serverId === bs) {
    throw new BaronError('Validation', 'This server is the Build Server.');
  }
  const src = d.servers.require(serverId);
  const bsRec = d.servers.require(bs);
  const there = await d.profiles.list(bs);
  const copy: ProfileRevision[] = [];
  const same: string[] = [];
  const conflicts: string[] = [];
  for (const prof of await d.profiles.list(serverId)) {
    // revisions are numbered in sequence: a profile whose history differs on the Build Server is not copied at all
    const mine: ProfileRevision[] = [];
    let conflict = false;
    for (const n of [...prof.revisions].sort((x, y) => x - y)) {
      const r = await d.profiles.read(serverId, prof.id, n);
      if (there.find((x) => x.id === prof.id)?.revisions.includes(n)) {
        const other = await d.profiles.read(bs, prof.id, n).catch(() => undefined);
        if (other?.hash === r.hash) {
          same.push(`${prof.id} rev ${n}`);
        } else {
          conflict = true;
        }
        continue;
      }
      mine.push(r);
    }
    if (conflict) {
      conflicts.push(prof.id);
    } else {
      copy.push(...mine);
    }
  }
  if (!copy.length) {
    p.info(`Nothing to move from ${src.name}${conflicts.length ? `; conflicts (same revision, other content): ${conflicts.join(', ')}` : ''}.`);
    return { copied: [], same, conflicts };
  }
  const plan = await d.gate.requestPlan({
    title: `Move ${copy.length} profile revision(s) from ${src.name} to the Build Server ${bsRec.name}`,
    summary: [
      'Each revision is copied unchanged (the Build Server checks its hash). Nothing is deleted on ' + src.name + '; its sites keep running.',
      ...(conflicts.length ? [`Not copied (the Build Server has a profile with the same id and OTHER content): ${conflicts.join(', ')}.`] : []),
    ],
    steps: copy.map((r) => ({ server: bsRec, op: OP_PROFILE_SAVE, args: d.profiles.saveArgs(r), target: `profile ${r.profileId} rev ${r.revision}` })),
    confirmName: bsRec.name,
  });
  const copied: string[] = [];
  for (const r of copy) {
    // in order: the server accepts only the next revision number of a profile
    await d.profiles.save(bs, r, plan.approve(OP_PROFILE_SAVE, bs, d.profiles.saveArgs(r)));
    copied.push(`${r.profileId} rev ${r.revision}`);
  }
  p.info(`${copied.length} profile revision(s) of ${src.name} are now on the Build Server ${bsRec.name}${conflicts.length ? `; not copied: ${conflicts.join(', ')}` : ''}.`);
  return { copied, same, conflicts };
}
