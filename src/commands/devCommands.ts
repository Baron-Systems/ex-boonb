import { randomBytes } from 'node:crypto';
import { existsSync, promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { AppStore } from '../apps/AppStore';
import { checkNewAppName, NewAppSpec, scaffold } from '../apps/scaffold';
import { BuildService, FINAL_BUILD_STATES, buildArgs, hash12Of } from '../build/BuildService';
import type { BuildServer } from '../build/BuildServer';
import { supplyImage, transferSteps } from '../build/imageSupply';
import { ImageTransfer } from '../build/ImageTransfer';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import type { ServerRecord } from '../core/model/server';
import { required } from '../core/required';
import { GitHubClient, githubRepoOf, pushNewRepo } from '../github/github';
import {
  OP_H_BACKUP_COPY, OP_H_BACKUP_NOW, OP_H_BACKUP_UPLOAD_FINISH, OP_H_BUILD_START, OP_H_IMAGE_EXPORT, OP_H_IMAGE_EXPORT_DROP, OP_H_IMAGE_IMPORT,
  OP_H_SITE_CREATE, OP_H_SITE_DEV, OP_H_SITE_DEV_BUILD, OP_H_SITE_RESTORE, OP_H_SITE_STAGING, OP_H_SITE_UPDATE, OP_PROFILE_SAVE,
} from '../ops/catalog';
import { PlanStep, SafetyGate } from '../ops/safety';
import { ProfileService } from '../profiles/ProfileService';
import type { ProfileRevision } from '../profiles/model';
import { checkSiteName, SiteRecord } from '../sites/model';
import { SiteService } from '../sites/SiteService';
import { DocProvider } from '../ui/docs';
import type { Prompter } from '../ui/prompter';

export interface DevCommandDeps {
  servers: ServerStore;
  sites: SiteService;
  profiles: ProfileService;
  build: BuildService;
  apps: AppStore;
  images: ImageTransfer;
  /** 1.1.7: Deploy to Staging saves and builds on the Build Server */
  buildServer: BuildServer;
  gate: SafetyGate;
  docs: DocProvider;
  prompter: () => Prompter;
  output: { append(s: string): void; show(preserveFocus?: boolean): void };
  /** VS Code's GitHub sign-in (scope repo); undefined when the user declines */
  github: (createIfNone: boolean) => Promise<{ client: GitHubClient; token: string; login: string } | undefined>;
  /** where New App creates the local folder (baron.appsDir) */
  appsDir: () => string;
  /** opens a folder (local path or vscode-remote URI string) in a new window */
  openFolder: (target: string, remote: boolean) => Promise<unknown>;
  gitAuthor: () => Promise<{ name: string; email: string }>;
  pollMs?: number;
}

interface A {
  serverId?: string;
  site?: string;
  targetServerId?: string;
  targetSite?: string;
  apps?: string[];
  app?: string;
  branch?: string;
  sites?: string[];
  /** New App answers (tests) */
  spec?: Partial<NewAppSpec> & { owner?: string; private?: boolean };
  noOpen?: boolean;
}

function A(a: unknown): A {
  const o = (a && typeof a === 'object' ? a : {}) as A & { s?: SiteRecord; server?: ServerRecord };
  return { ...o, ...(o.s?.site ? { site: o.s.site } : {}), ...(o.server?.id && !o.serverId ? { serverId: o.server.id } : {}) };
}

async function pickServer(d: DevCommandDeps, id: string | undefined, title: string, filter: (s: ServerRecord) => boolean = () => true): Promise<ServerRecord> {
  if (id) {
    const s = d.servers.require(id);
    if (!filter(s)) {
      throw new BaronError('Validation', `"${s.name}" cannot be used here (${s.environment}${s.role === 'backup' ? ', backup server' : ''}).`);
    }
    return s;
  }
  const list = d.servers.list().filter((s) => s.status === 'verified' && s.role !== 'backup' && filter(s));
  if (!list.length) {
    throw new BaronError('NotFound', 'No suitable server (a dev / staging server must be marked "test" or "staging", never "production").');
  }
  return d.servers.require(required(await d.prompter().pick(list.map((s) => ({ label: s.name, description: `${s.environment} · ${s.host}`, value: s.id })), { title })));
}

const notProduction = (s: ServerRecord) => s.environment !== 'production';

async function pickSite(d: DevCommandDeps, serverId: string, site: string | undefined, title: string, filter: (s: SiteRecord) => boolean = (s) => s.state === 'ready', why?: string): Promise<SiteRecord> {
  const list = (await d.sites.list(serverId)).filter(filter);
  const name = site ?? required(await d.prompter().pick(list.map((s) => ({ label: s.site, description: `${s.state} · ${s.mode} · ${s.tier}${(s as SiteRecord & { dev?: unknown }).dev ? ' · dev' : ''}${(s as SiteRecord & { staging?: unknown }).staging ? ' · staging' : ''}`, value: s.site })), { title }));
  const s = list.find((x) => x.site === name);
  if (!s) {
    throw new BaronError('NotFound', why ? `${name}: ${why}` : `Site ${name} not found (or not ready).`);
  }
  return s;
}

type DevSite = SiteRecord & { dev?: { apps: string[]; dir: string; repos?: Record<string, string> } | null; staging?: { since: string } | null };

// ---------------------------------------------------------------- New App

/** New App…: the Frappe app skeleton, its EMPTY GitHub repository (created here), the first push, the registry entry. */
export async function newApp(d: DevCommandDeps, arg: unknown): Promise<{ dir: string; repo: string; commit: string; appId: string }> {
  const a = A(arg);
  const p = d.prompter();
  const gh = await d.github(true);
  if (!gh) {
    throw new BaronError('Auth', 'Sign in to GitHub in VS Code (Accounts menu) to create the repository.');
  }
  const ask = (title: string, prompt: string, value: string, validate?: (v: string) => string | undefined) => p.input({ title, prompt, value, validate }).then((x) => required(x).trim());
  const name = a.spec?.name ?? await ask('New App — name', 'Python package of the app, e.g. baron_crm', '', checkNewAppName);
  if (checkNewAppName(name)) {
    throw new BaronError('Validation', checkNewAppName(name)!);
  }
  if (d.apps.list().some((x) => x.name === name)) {
    throw new BaronError('Validation', `An application "${name}" is already in the registry.`);
  }
  const title = a.spec?.title ?? await ask('New App — title', 'Shown in Frappe', name.split('_').map((w) => w[0].toUpperCase() + w.slice(1)).join(' '), (v) => (/^[A-Za-z0-9][A-Za-z0-9 ._-]{1,59}$/.test(v) ? undefined : 'Letters, digits, spaces, . _ -'));
  const description = a.spec?.description ?? await ask('New App — description', 'One line', `${title} for Frappe`, (v) => (v.length <= 200 && !/["\\]/.test(v) ? undefined : 'At most 200 characters, no " or \\'));
  const author = await d.gitAuthor();
  const publisher = a.spec?.publisher ?? await ask('New App — publisher', 'Company or person', author.name || gh.login, (v) => (v && v.length <= 100 && !/["\\]/.test(v) ? undefined : 'Required, no " or \\'));
  const email = a.spec?.email ?? await ask('New App — e-mail', 'Shown as the app contact', author.email, (v) => (/^[^@\s"]+@[^@\s"]+\.[^@\s"]+$/.test(v) ? undefined : 'An e-mail address'));
  const license = a.spec?.license ?? required(await p.pick<NewAppSpec['license']>([{ label: 'MIT', value: 'MIT' }, { label: 'Proprietary (all rights reserved)', value: 'Proprietary' }, { label: 'GPL-3.0', value: 'GPL-3.0' }, { label: 'AGPL-3.0', value: 'AGPL-3.0' }], { title: 'New App — license' }));
  const orgs = await gh.client.orgs().catch(() => [] as string[]);
  const owner = a.spec?.owner ?? (orgs.length ? required(await p.pick([gh.login, ...orgs].map((o) => ({ label: o, description: o === gh.login ? 'your account' : 'organization', value: o })), { title: 'New App — GitHub owner' })) : gh.login);
  const priv = a.spec?.private ?? required(await p.pick<boolean>([{ label: 'Private', description: 'servers fetch it with a read-only deploy key', value: true }, { label: 'Public', value: false }], { title: 'New App — repository visibility' }));
  if (await gh.client.repo(owner, name)) {
    throw new BaronError('Validation', `github.com/${owner}/${name} already exists. Choose another name, or add the existing repository with "Add Application…".`);
  }
  const dir = path.join(d.appsDir(), name);
  if (existsSync(dir)) {
    throw new BaronError('Validation', `${dir} already exists on this computer.`);
  }
  if (!(await p.confirm(`Create ${name}?`, [
    `1. Files of a Frappe 16 app in ${dir} (pyproject.toml, ${name}/hooks.py, modules.txt, patches.txt, module "${title}").`,
    `2. An EMPTY ${priv ? 'private' : 'public'} repository github.com/${owner}/${name}, through your VS Code GitHub sign-in.`,
    '3. The first commit pushed to it (branch main). Your GitHub token is used only on this computer.',
    `4. "${name}" added to Applications${priv ? ' (private: set up its deploy key on each server before a build)' : ''}.`,
  ].join('\n'), 'Create'))) {
    throw new BaronError('Cancelled', 'Declined.');
  }
  const spec: NewAppSpec = { name, title, description, publisher, email, license };
  await fs.mkdir(dir, { recursive: true });
  for (const [f, text] of Object.entries(scaffold(spec))) {
    await fs.mkdir(path.dirname(path.join(dir, f)), { recursive: true });
    await fs.writeFile(path.join(dir, f), text);
  }
  const repo = await gh.client.createRepo(owner, gh.login, name, priv, description);
  const commit = await pushNewRepo(dir, repo.cloneUrl, gh.token, { name: author.name || publisher, email: author.email || email });
  const entry = await d.apps.add({
    name, variant: 'Default', title, repoUrl: priv ? `git@github.com:${repo.fullName}.git` : repo.cloneUrl, defaultBranch: 'main',
    visibility: priv ? 'private' : 'public', auth: priv ? 'deployKey' : 'none', notes: `Created with New App on ${new Date().toISOString().slice(0, 10)}`,
  });
  p.info(`${name}: ${repo.htmlUrl} (commit ${commit.slice(0, 12)}). Next: add it to a profile (New Profile Revision…), Build Image, Install App — or start a Dev Site.`);
  if (!a.noOpen) {
    void d.openFolder(dir, false);
  }
  return { dir, repo: repo.htmlUrl, commit, appId: entry.id };
}

// ---------------------------------------------------------------- Dev Site

export async function makeDevSite(d: DevCommandDeps, arg: unknown): Promise<DevSite> {
  const a = A(arg);
  const server = await pickServer(d, a.serverId, 'Dev Site — test server (never production)', notProduction);
  const s = (await pickSite(d, server.id, a.site, 'Dev Site — which site becomes a dev site?', (x) => x.state === 'ready' && !(x as DevSite).dev && !(x as DevSite).staging)) as DevSite;
  const apps = a.apps ?? required(await d.prompter().pickMany(['frappe', ...s.apps].map((x) => ({ label: x, description: x === 'frappe' ? 'the framework itself' : 'installed on the site', value: x })), { title: `Dev Site ${s.site} — which applications will you edit?` }));
  if (!apps.length) {
    throw new BaronError('Cancelled', 'No application chosen.');
  }
  const args = [s.site, apps.join(',')];
  const reply = await d.sites.approvedChange(server.id, OP_H_SITE_DEV, args, `dev site ${s.site}`, [
    `Copies ${apps.join(', ')} out of the site's image — the exact commits it runs, with their git history — to ~${server.username}/baron-dev/${s.slug}/ on ${server.name}.`,
    'Those working copies replace the image\'s code in every container of the site (the containers restart); gunicorn reloads on Python changes; developer_mode is switched on.',
    'You edit them with VS Code over Remote-SSH and commit / push from there with your own GitHub sign-in: no credential is stored on the server.',
    'Use a test site: developer_mode lets the UI write DocType files into the code.',
    'Applications with their own JavaScript dependencies get them installed in their working copy (yarn install, from the internet), so Build Assets can build them.',
  ]);
  for (const w of (reply.warnings as string[] | undefined) ?? []) {
    d.prompter().warn(`Dev Site ${s.site}: ${w}`);
  }
  const st = (await d.sites.status(server.id, s.site)) as DevSite;
  await d.sites.list(server.id).catch(() => undefined);
  d.prompter().info(`${s.site} is a dev site: ${st?.dev?.dir}. "Open Dev Site in VS Code" opens it over Remote-SSH.`);
  if (!a.noOpen) {
    await openDevSite(d, { serverId: server.id, site: s.site });
  }
  return st;
}

/** vscode-remote URI of the working copies (Remote-SSH needs the host in ~/.ssh/config when a port or key differs). */
export function devRemoteTarget(server: ServerRecord, dir: string): string {
  const host = server.sshConfigAlias ?? `${server.username}@${server.host}`;
  return `vscode-remote://ssh-remote+${encodeURIComponent(host)}${dir}`;
}

export async function openDevSite(d: DevCommandDeps, arg: unknown): Promise<string> {
  const a = A(arg);
  const server = await pickServer(d, a.serverId, 'Open Dev Site — server', notProduction);
  const s = (await pickSite(d, server.id, a.site, 'Open Dev Site — site', (x) => !!(x as DevSite).dev, 'is not a dev site. First run "Make Dev Site…" on it (test or staging server only); then Open Dev Site works.')) as DevSite;
  const target = devRemoteTarget(server, s.dev!.dir);
  if (!server.sshConfigAlias && server.port !== 22) {
    d.prompter().warn(`Remote-SSH reaches ${server.host} on port 22 unless ~/.ssh/config has a Host entry for it (port ${server.port}).`);
  }
  if (!a.noOpen) {
    await d.openFolder(target, true);
  }
  return target;
}

export async function devBuildAssets(d: DevCommandDeps, arg: unknown): Promise<string> {
  const a = A(arg);
  const server = await pickServer(d, a.serverId, 'Build Assets — server', notProduction);
  const s = (await pickSite(d, server.id, a.site, 'Build Assets — dev site', (x) => !!(x as DevSite).dev, 'is not a dev site. First run "Make Dev Site…" on it (test or staging server only); then Open Dev Site works.')) as DevSite;
  const r = await d.prompter().progress(`Baron: building assets of ${s.dev!.apps.join(', ')}`, () =>
    d.sites.approvedChange(server.id, OP_H_SITE_DEV_BUILD, [s.site], `assets of ${s.site}`, [`frappe build --app for ${s.dev!.apps.join(', ')}, then clear-cache; the frontend reloads.`]));
  d.prompter().info(`${s.site}: assets rebuilt.`);
  return String(r.output ?? '');
}

export async function stagingMode(d: DevCommandDeps, arg: unknown, mode: 'on' | 'off'): Promise<void> {
  const a = A(arg);
  const server = await pickServer(d, a.serverId, `Staging Mode ${mode} — server`);
  const s = await pickSite(d, server.id, a.site, `Staging Mode ${mode} — site`);
  if (mode === 'off' && server.environment === 'production') {
    throw new BaronError('Validation', 'Staging Mode Off on a production server is not offered; set mails and scheduler there explicitly.');
  }
  await d.sites.approvedChange(server.id, OP_H_SITE_STAGING, [s.site, mode], `${s.site}`, mode === 'on'
    ? ['Outgoing e-mail is muted (mute_emails) and the scheduler is switched off; both are applied again after every restore into this site.']
    : ['E-mails are sent and scheduled jobs run again. Do this only for a site that is not a copy of real customers.'], mode === 'off', s.site);
  await d.sites.list(server.id).catch(() => undefined);
}

// ---------------------------------------------------------------- Clone to Staging

/**
 * Clone to Staging…: a fresh backup of a (production) site → a new site on a TEST/STAGING server with the same image
 * (transferred when missing), mails muted and scheduler off BEFORE the data arrives, then the backup restored into it.
 * The production site is only backed up. One confirmation (typed staging name).
 */
export async function cloneToStaging(d: DevCommandDeps, arg: unknown): Promise<DevSite> {
  const a = A(arg);
  const p = d.prompter();
  const src = await pickServer(d, a.serverId, 'Clone to Staging — server of the original site');
  const s = await pickSite(d, src.id, a.site, 'Clone to Staging — site to copy');
  const dst = await pickServer(d, a.targetServerId, 'Clone to Staging — staging server (test / staging)', notProduction);
  const name = a.targetSite ?? required(await p.input({ title: 'Clone to Staging — name of the copy', prompt: 'Its own domain, e.g. staging.erp.example.com', value: `staging.${s.site}`.slice(0, 63), validate: (v) => checkSiteName(v) ?? (v === s.site && dst.id === src.id ? 'Choose another name' : undefined) }));
  if ((await d.sites.list(dst.id)).some((x) => x.site === name)) {
    throw new BaronError('Validation', `${name} already exists on ${dst.name}.`);
  }
  const h = s.hash12;
  const needImage = dst.id !== src.id && (await d.build.status(dst.id, h).catch(() => undefined))?.state !== 'done';
  const apps = s.apps.length ? s.apps.join(',') : 'none';
  const createArgs = [name, h, 'economy', 'small', apps, d.build.effectiveSources().imageRegistry];
  const steps: PlanStep[] = [
    { server: src, op: OP_H_BACKUP_NOW, args: [s.site], target: `fresh backup of ${s.site}` },
    ...(needImage ? [
      { server: src, op: OP_H_IMAGE_EXPORT, args: [h], target: `image ${h} for ${dst.name}` },
      { server: dst, op: OP_H_IMAGE_IMPORT, target: `image ${h} (checked before it is loaded)` },
      { server: src, op: OP_H_IMAGE_EXPORT_DROP, args: [h], target: 'the exported file' },
    ] : []),
    { server: dst, op: OP_H_SITE_CREATE, args: createArgs, target: `staging site ${name}` },
    { server: dst, op: OP_H_SITE_STAGING, args: [name, 'on'], target: `${name}: mails muted, scheduler off` },
    ...(dst.id === src.id ? [{ server: dst, op: OP_H_BACKUP_COPY, target: `backup → ${name}` }] : [{ server: dst, op: OP_H_BACKUP_UPLOAD_FINISH, target: `backup → ${name}` }]),
    { server: dst, op: OP_H_SITE_RESTORE, target: `${name} gets the data of ${s.site}` },
  ];
  const plan = await d.gate.requestPlan({
    title: `Clone ${s.site} to staging ${name} on ${dst.name}`,
    summary: [
      `${s.site} is only BACKED UP (it keeps running).`,
      `${name} is created on ${dst.name} with the same image ${h}${needImage ? ' — transferred from ' + src.name + ' through this computer' : ''} (Economy, small, apps: ${apps}).`,
      'Before any data arrives, its e-mail is muted and its scheduler switched off — it can never mail your customers; both stay so after every restore.',
      `Then the backup is restored into it. Users and passwords are those of ${s.site}.`,
    ],
    steps,
    confirmName: name,
  });
  const out = d.output;
  out.show(true);
  out.append(`\n===== clone ${s.site} (${src.name}) → staging ${name} (${dst.name}) =====\n`);
  const poll = d.pollMs ?? 5000;
  return p.progress(`Baron: cloning ${s.site} to ${name}`, async () => {
    out.append('▶ backup of the original\n');
    const bk = String((await d.sites.runApproved(src.id, OP_H_BACKUP_NOW, [s.site], plan.approve(OP_H_BACKUP_NOW, src.id, [s.site]))).backup ?? '');
    const bid = typeof bk === 'string' && /^\d{8}-\d{6}-/.test(bk) ? bk : (await d.sites.backups(src.id, s.site)).backups[0].id;
    if (needImage) {
      out.append(`▶ image ${h} → ${dst.name}\n`);
      await d.images.transfer(src.id, dst.id, h, plan, (m) => out.append(`  ${m}\n`));
    }
    out.append(`▶ create ${name}\n`);
    await d.sites.runApproved(dst.id, OP_H_SITE_CREATE, createArgs, plan.approve(OP_H_SITE_CREATE, dst.id, createArgs), JSON.stringify({ adminPassword: randomBytes(24).toString('base64url') }));
    const created = await d.sites.waitIdle(dst.id, name, 3600_000, poll);
    if (created.state !== 'ready') {
      throw new BaronError('Remote', `${name} is ${created.state}: ${created.message ?? ''}`);
    }
    out.append('▶ staging mode (mails muted, scheduler off)\n');
    await d.sites.runApproved(dst.id, OP_H_SITE_STAGING, [name, 'on'], plan.approve(OP_H_SITE_STAGING, dst.id, [name, 'on']));
    let local: string;
    if (dst.id === src.id) {
      const args = [s.site, bid, name];
      local = String((await d.sites.runApproved(dst.id, OP_H_BACKUP_COPY, args, plan.approve(OP_H_BACKUP_COPY, dst.id, args))).backup);
    } else {
      out.append(`▶ backup ${bid} → ${dst.name}\n`);
      const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-stage-'));
      try {
        const b = (await d.sites.backups(src.id, s.site)).backups.find((x) => x.id === bid)!;
        await d.sites.download(src.id, s.site, b, tmp, (m) => out.append(`  download ${m}\n`));
        const up = await d.sites.uploadFiles(dst.id, name, tmp, ['manifest.json', ...b.files], (m) => out.append(`  upload ${m}\n`));
        local = String((await d.sites.runApproved(dst.id, OP_H_BACKUP_UPLOAD_FINISH, [name, up], plan.approve(OP_H_BACKUP_UPLOAD_FINISH, dst.id, [name, up]))).backup);
      } finally {
        await fs.rm(tmp, { recursive: true, force: true });
      }
    }
    out.append(`▶ restore ${local} into ${name}\n`);
    const rargs = [name, local, '0'];
    await d.sites.runApproved(dst.id, OP_H_SITE_RESTORE, rargs, plan.approve(OP_H_SITE_RESTORE, dst.id, rargs));
    const st = (await d.sites.waitIdle(dst.id, name, 3 * 3600_000, poll, (m) => out.append(`  … ${m}\n`))) as DevSite;
    await d.sites.list(dst.id).catch(() => undefined);
    if (st.state !== 'ready') {
      throw new BaronError('Remote', `restore into ${name} failed: ${st.message ?? st.state}`);
    }
    p.info(`Staging copy ready: ${name} on ${dst.name} (data of ${s.site} from ${bid}; mails muted, scheduler off). Open it with "Open Site".`);
    return st;
  });
}

// ---------------------------------------------------------------- Deploy / Promote

async function waitBuild(d: DevCommandDeps, serverId: string, h: string, onStep: (s: string) => void): Promise<void> {
  let last = '';
  for (;;) {
    const st = await d.build.status(serverId, h);
    const step = `${st?.state ?? '?'}${st && 'step' in st && st.step ? ` · ${String(st.step)}` : ''}`;
    if (step !== last) {
      onStep(step);
      last = step;
    }
    if (st && (FINAL_BUILD_STATES as readonly string[]).includes(st.state)) {
      if (st.state !== 'done' && st.state !== 'exists') {
        throw new BaronError('Remote', `The build of ${h} ended ${st.state} (Show Build Log).`);
      }
      return;
    }
    await new Promise((r) => setTimeout(r, d.pollMs ?? 10_000));
  }
}

/** The profile record in the manifest of a site's image (on the site's server; copied images carry it too). */
async function imageProfile(d: DevCommandDeps, serverId: string, s: SiteRecord): Promise<{ id: string; revision: number }> {
  const prof = (await d.build.status(serverId, s.hash12).catch(() => undefined))?.manifest?.profile;
  if (!prof) {
    throw new BaronError('Validation', `The image of ${s.site} has no profile record on its server (${s.hash12}).`);
  }
  return { id: prof.id, revision: Number(prof.revision) };
}

/**
 * 1.1.7: the profile revision a site runs, read from the BUILD SERVER (profiles live there from 1.1.0), and the next
 * revision number there. Before 1.1.7 it was read from the site's own server, which fails when that is not the Build Server.
 */
async function siteProfile(d: DevCommandDeps, bs: string, serverId: string, s: SiteRecord): Promise<{ rev: ProfileRevision; next: number }> {
  const prof = await imageProfile(d, serverId, s);
  const rev = await d.profiles.read(bs, prof.id, prof.revision).catch(() => undefined);
  if (!rev) {
    throw new BaronError('Validation', `The profile ${prof.id} of ${s.site} is not on the Build Server ${d.servers.require(bs).name}. Use "Move Profiles to Build Server…" on ${d.servers.require(serverId).name} first.`);
  }
  const all = (await d.profiles.list(bs)).find((x) => x.id === prof.id);
  return { rev, next: Math.max(rev.revision, ...(all?.revisions ?? [])) + 1 };
}

/**
 * Deploy to Staging…: one application at a new commit (newest of its branch by default) → a new profile revision saved
 * and built on the BUILD SERVER (1.1.7; before: on the staging server) → the image copied to the staging server when that
 * is another server → the staging site updated. One confirmation for all steps.
 */
export async function deployToStaging(d: DevCommandDeps, arg: unknown): Promise<{ site: SiteRecord; hash12: string; revision: number }> {
  const a = A(arg);
  const p = d.prompter();
  const server = await pickServer(d, a.serverId, 'Deploy to Staging — staging server', notProduction);
  const s = await pickSite(d, server.id, a.site, 'Deploy to Staging — staging site');
  const bs = await d.buildServer.require(p);
  const bsRec = d.servers.require(bs);
  const { rev, next } = await siteProfile(d, bs, server.id, s);
  const comps = [{ name: 'frappe', appId: '', repoUrl: rev.framework.repoUrl, branch: rev.framework.branch, commit: rev.framework.commit }, ...rev.apps.map((x) => ({ name: x.name, appId: x.appId, repoUrl: x.repoUrl, branch: x.branch, commit: x.commit }))];
  const appName = a.app ?? required(await p.pick(comps.map((c) => ({ label: c.name, description: `${c.branch}@${c.commit.slice(0, 7)}`, value: c.name })), { title: `Deploy to ${s.site} — which application changed?` }));
  const comp = comps.find((c) => c.name === appName);
  if (!comp) {
    throw new BaronError('NotFound', `${appName} is not in the profile of ${s.site}.`);
  }
  const branch = a.branch ?? comp.branch;
  // a short summary of what is new (GitHub repositories, when signed in); the server resolves the head commit itself
  const gh = githubRepoOf(comp.repoUrl) ? await d.github(false).catch(() => undefined) : undefined;
  const ref = githubRepoOf(comp.repoUrl);
  const head = gh && ref ? await gh.client.headOf(ref.owner, ref.name, branch).catch(() => undefined) : undefined;
  if (head && head.sha === comp.commit) {
    p.info(`${appName} ${branch} has no new commit (${comp.commit.slice(0, 12)} is already on ${s.site}).`);
  }
  const commits = gh && ref && head && head.sha !== comp.commit ? await gh.client.compare(ref.owner, ref.name, comp.commit, head.sha).catch(() => []) : [];
  const spec = {
    name: rev.name, profileId: rev.profileId, revision: next,
    framework: { repoUrl: rev.framework.repoUrl, branch: comp.name === 'frappe' ? branch : rev.framework.branch, commit: comp.name === 'frappe' ? head?.sha : rev.framework.commit },
    apps: rev.apps.map((x) => (x.name === appName ? { appId: x.appId, branch, ...(head ? { commit: head.sha } : {}) } : { appId: x.appId, branch: x.branch, commit: x.commit })),
    // 1.1.0: same base image and Node as the running revision, so only the changed application is rebuilt
    keepPins: { builder: rev.builder, runtime: rev.runtime },
  };
  const as = await p.progress('Baron: resolving the new revision (read-only)', () => d.profiles.assemble(bs, spec as never));
  if (!as.draft) {
    throw new BaronError('Validation', `The new revision could not be assembled: ${as.checkErrors.map((e) => `${e.app}: ${e.message}`).join('; ') || 'see the profile checks'}`);
  }
  const draft = as.draft;
  const newCommit = comp.name === 'frappe' ? draft.framework.commit : draft.apps.find((x) => x.name === appName)!.commit;
  if (newCommit === comp.commit) {
    throw new BaronError('Validation', `${appName} ${branch} is still at ${comp.commit.slice(0, 12)}: nothing to deploy.`);
  }
  const h = hash12Of(draft);
  const saveArgs = d.profiles.saveArgs(draft);
  const bArgs = buildArgs(draft, d.build.effectiveSources());
  const uArgs = [s.site, h, '0'];
  const built = (await d.build.status(bs, h).catch(() => undefined))?.state === 'done';
  const img = { hash12: h, label: `${rev.name} rev ${next}`, apps: [], from: server.id === bs ? undefined : bs };
  const copy = img.from && (await d.build.status(server.id, h).catch(() => undefined))?.state !== 'done' ? transferSteps(d, img, server.id) : [];
  await d.docs.show(`Deploy ${appName} → ${s.site}`, [
    `# Deploy ${appName} to ${s.site}`,
    '',
    `${appName} ${branch}: \`${comp.commit.slice(0, 12)}\` → \`${newCommit.slice(0, 12)}\``,
    '',
    ...(commits.length ? ['## New commits', ...commits.slice(0, 50).map((c) => `- \`${c.sha.slice(0, 7)}\` ${c.message} — ${c.author}`), ''] : []),
    `Profile ${rev.name}: revision ${next} (from ${rev.revision}); image baron/frappe:${h}.`,
    '',
    `Steps: save the revision and build the image on the Build Server ${bsRec.name}${copy.length ? ` → copy the image to ${server.name}` : ''} → update the staging site (backup, stop, migrate, check).`,
    '',
  ].join('\n'));
  const plan = await d.gate.requestPlan({
    title: `Deploy ${appName} ${newCommit.slice(0, 7)} to staging ${s.site}`,
    summary: [`${appName}: ${comp.commit.slice(0, 12)} → ${newCommit.slice(0, 12)} (${commits.length || '?'} commit(s)).`, `Profile ${rev.name} revision ${next}, image ${h}, ${built ? 'already built' : 'built'} on the Build Server ${bsRec.name}${copy.length ? `, copied to ${server.name}` : ''}.`, `${s.site} is then updated (pre-update backup; stopped during migrate; Rollback available).`],
    steps: [
      { server: bsRec, op: OP_PROFILE_SAVE, args: saveArgs, target: `profile ${rev.name} rev ${next}` },
      ...(built ? [] : [{ server: bsRec, op: OP_H_BUILD_START, args: bArgs, target: `image ${h} on the Build Server` }]),
      ...copy,
      { server, op: OP_H_SITE_UPDATE, args: uArgs, target: `${s.site} → ${h}` },
    ],
    confirmName: s.site,
    typed: server.environment !== 'test',
  });
  const out = d.output;
  out.show(true);
  out.append(`\n===== deploy ${appName} ${newCommit.slice(0, 12)} → ${s.site} (${server.name}) =====\n`);
  return p.progress(`Baron: deploying ${appName} to ${s.site}`, async () => {
    await d.profiles.save(bs, draft, plan.approve(OP_PROFILE_SAVE, bs, saveArgs));
    out.append(`✔ profile ${rev.name} revision ${next} saved on the Build Server ${bsRec.name}\n`);
    if (!built) {
      await d.build.start(bs, draft, d.build.effectiveSources(), plan.approve(OP_H_BUILD_START, bs, bArgs));
      await waitBuild(d, bs, h, (x) => out.append(`  build ${x}\n`));
      out.append(`✔ image ${h} built on ${bsRec.name}\n`);
    }
    await supplyImage(d, img, server.id, plan);
    await d.sites.runApproved(server.id, OP_H_SITE_UPDATE, uArgs, plan.approve(OP_H_SITE_UPDATE, server.id, uArgs));
    const st = await d.sites.waitIdle(server.id, s.site, 3 * 3600_000, d.pollMs ?? 5000, (m) => out.append(`  … ${m}\n`));
    await d.sites.list(server.id).catch(() => undefined);
    if (st.state !== 'ready') {
      throw new BaronError('Remote', `the staging update failed: ${st.message ?? st.state} (Rollback Update… is available)`);
    }
    p.info(`Deployed: ${s.site} runs ${appName} ${newCommit.slice(0, 12)} (image ${h}). Review it, then "Promote to Production…".`);
    return { site: st, hash12: h, revision: next };
  });
}

/**
 * Promote to Production…: the image a staging site runs → the production server (transferred, byte-identical) → the
 * chosen production sites updated one after another with the safe update; the first failure stops the rest.
 */
export async function promote(d: DevCommandDeps, arg: unknown): Promise<Array<{ site: string; state: string }>> {
  const a = A(arg);
  const p = d.prompter();
  const stg = await pickServer(d, a.serverId, 'Promote — staging server', notProduction);
  const s = await pickSite(d, stg.id, a.site, 'Promote — the reviewed staging site');
  const h = s.hash12;
  const prod = await pickServer(d, a.targetServerId, 'Promote — production server', (x) => x.id !== stg.id);
  const prof = await imageProfile(d, stg.id, s);
  const rev = { name: prof.id, revision: prof.revision };
  const candidates = (await d.sites.list(prod.id)).filter((x) => x.state === 'ready' && x.hash12 !== h && !(x as DevSite).staging);
  const picked = a.sites ?? required(await p.pickMany(candidates.map((x) => ({ label: x.site, description: `${x.hash12} → ${h}`, value: x.site })), { title: `Promote baron/frappe:${h} (${rev.name} rev ${rev.revision}) — which production sites?` }));
  if (!picked.length) {
    throw new BaronError('Cancelled', 'No site chosen.');
  }
  const needImage = (await d.build.status(prod.id, h).catch(() => undefined))?.state !== 'done';
  const steps: PlanStep[] = [
    ...(needImage ? [
      { server: stg, op: OP_H_IMAGE_EXPORT, args: [h], target: `image ${h}` },
      { server: prod, op: OP_H_IMAGE_IMPORT, target: `image ${h} (checked before it is loaded)` },
      { server: stg, op: OP_H_IMAGE_EXPORT_DROP, args: [h], target: 'the exported file' },
    ] : []),
    ...picked.map((x) => ({ server: prod, op: OP_H_SITE_UPDATE, args: [x, h, '0'], target: `${x} → ${h}` })),
  ];
  const plan = await d.gate.requestPlan({
    title: `Promote ${h} to ${picked.length} site(s) on ${prod.name}`,
    summary: [
      `The image ${s.site} runs (${rev.name} rev ${rev.revision}) — byte-identical${needImage ? `, transferred from ${stg.name} through this computer (checked on both sides)` : ', already on ' + prod.name}.`,
      'Each site: pre-update backup → stopped → migrate → started and checked; Rollback Update… stays available.',
      'One site after another; the FIRST failure stops the run.',
    ],
    steps,
    confirmName: prod.name,
    typed: true,
    ttlMs: 24 * 3600_000,
  });
  const out = d.output;
  out.show(true);
  out.append(`\n===== promote ${h} → ${prod.name}: ${picked.join(', ')} =====\n`);
  const results: Array<{ site: string; state: string }> = [];
  await p.progress(`Baron: promoting ${h}`, async () => {
    if (needImage) {
      await d.images.transfer(stg.id, prod.id, h, plan, (m) => out.append(`  ${m}\n`));
      out.append(`✔ image ${h} on ${prod.name}\n`);
    }
    for (const site of picked) {
      if (results.some((r) => r.state !== 'ready')) {
        results.push({ site, state: 'not started' });
        continue;
      }
      const args = [site, h, '0'];
      try {
        await d.sites.runApproved(prod.id, OP_H_SITE_UPDATE, args, plan.approve(OP_H_SITE_UPDATE, prod.id, args));
        const st = await d.sites.waitIdle(prod.id, site, 3 * 3600_000, d.pollMs ?? 5000, (m) => out.append(`  ${site} … ${m}\n`));
        results.push({ site, state: st.state });
      } catch (e) {
        results.push({ site, state: `failed: ${e instanceof Error ? e.message : String(e)}` });
      }
    }
  });
  await d.sites.list(prod.id).catch(() => undefined);
  const bad = results.find((r) => r.state !== 'ready');
  if (bad) {
    p.warn(`Promote stopped at ${bad.site}: ${bad.state}. Use "Rollback Update…" on it; ${results.filter((r) => r.state === 'not started').length} site(s) were not started.`);
  } else {
    p.info(`Promoted ${h} to ${results.map((r) => r.site).join(', ')} on ${prod.name}.`);
  }
  return results;
}

/** Copy Image to Server…: a built image to another server, byte-identical (no build there). */
export async function copyImage(d: DevCommandDeps, arg: unknown): Promise<{ hash12: string; size: number }> {
  const a = A(arg) as A & { hash12?: string };
  const src = await pickServer(d, a.serverId, 'Copy Image — from server');
  const images = (await d.sites.images(src.id));
  const h = a.hash12 ?? required(await d.prompter().pick(images.map((i) => ({ label: `baron/frappe:${i.tag}`, description: `${i.size} · ${i.created}${i.usedBySite ? ' · used by a site' : ''}`, value: i.tag })), { title: `Copy Image — which image of ${src.name}?` }));
  if (!/^[0-9a-f]{12}$/.test(h)) {
    throw new BaronError('Validation', `Not a Baron image: ${h}`);
  }
  const dst = await pickServer(d, a.targetServerId, `Copy baron/frappe:${h} — to server`, (x) => x.id !== src.id);
  if ((await d.build.status(dst.id, h).catch(() => undefined))?.state === 'done') {
    d.prompter().info(`${dst.name} already has baron/frappe:${h}.`);
    return { hash12: h, size: 0 };
  }
  const plan = await d.gate.requestPlan({
    title: `Copy baron/frappe:${h} from ${src.name} to ${dst.name}`,
    summary: [
      `The image is exported on ${src.name}, passes through this computer (sha256 checked) and is loaded on ${dst.name} only after it checked the archive again (one tag, Baron labels, image id).`,
      'Needs free disk of about twice the image size on both servers and this computer for a moment. Nothing else changes.',
    ],
    steps: [
      { server: src, op: OP_H_IMAGE_EXPORT, args: [h], target: `image ${h}` },
      { server: dst, op: OP_H_IMAGE_IMPORT, target: `image ${h}` },
      { server: src, op: OP_H_IMAGE_EXPORT_DROP, args: [h], target: 'the exported file' },
    ],
    confirmName: dst.name,
    typed: dst.environment === 'production',
  });
  d.output.show(true);
  d.output.append(`\n===== copy image ${h}: ${src.name} → ${dst.name} =====\n`);
  const r = await d.prompter().progress(`Baron: copying baron/frappe:${h} to ${dst.name}`, () => d.images.transfer(src.id, dst.id, h, plan, (m) => d.output.append(`  ${m}\n`)));
  d.prompter().info(`baron/frappe:${h} is on ${dst.name} (${Math.round(r.size / 1024 / 1024)} MiB, sha256 ${r.sha256.slice(0, 12)}…). New Site / Update Site can use it there.`);
  return { hash12: h, size: r.size };
}

