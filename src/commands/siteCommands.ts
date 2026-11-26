import { BuildService, hash12Of } from '../build/BuildService';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { required } from '../core/required';
import { TokenSource } from '../docker/DockerService';
import { ProfileService } from '../profiles/ProfileService';
import { certificateLabel, checkSiteName, SiteMode, SiteRecord, SiteTier, TIERS } from '../sites/model';
import { NewSite, SiteService } from '../sites/SiteService';
import { checkDns, explainDns, Resolver, systemResolver } from '../sites/dnsCheck';
import * as path from 'node:path';
import { existsSync } from 'node:fs';
import type { BackupInfo } from '../sites/model';
import { TunnelManager } from '../sites/TunnelManager';
import { DocProvider } from '../ui/docs';
import type { Prompter } from '../ui/prompter';

export interface SiteCommandDeps {
  servers: ServerStore;
  profiles: ProfileService;
  build: BuildService;
  sites: SiteService;
  tunnels: TunnelManager;
  docs: DocProvider;
  prompter: () => Prompter;
  output: { append(s: string): void; show(preserveFocus?: boolean): void };
  syncKnownHosts: () => Promise<void>;
  openExternal: (url: string) => Promise<unknown>;
  /** baron.acme.email ('' = none) */
  acmeEmail: () => string;
  /** tests may replace the DNS resolver */
  resolver?: Resolver;
  docker: { refresh(serverId: string): Promise<unknown>; removeImage(serverId: string, imageId: string): Promise<void> };
  localBackupDir: () => string;
}

interface SiteArgs {
  serverId?: string;
  site?: string;
  backupId?: string;
  /** tests: upload from / download to this folder */
  localDir?: string;
  /** tests: skip the image picker */
  hash12?: string;
  /** tests: do not wait for the creation */
  noWait?: boolean;
  /** tests: do not open a browser (Open Site returns the URL) */
  noBrowser?: boolean;
}

function args(a: unknown): SiteArgs {
  const o = (a && typeof a === 'object' ? a : {}) as SiteArgs & { s?: SiteRecord; b?: BackupInfo; serverId?: string };
  return { ...o, ...(o.s?.site ? { site: o.s.site } : {}), ...(o.b?.id ? { backupId: o.b.id } : {}) };
}

async function serverOf(d: SiteCommandDeps, a: SiteArgs, title: string): Promise<string> {
  if (a.serverId) {
    d.servers.require(a.serverId);
    return a.serverId;
  }
  const list = d.servers.list().filter((s) => s.status === 'verified');
  if (!list.length) {
    throw new BaronError('NotFound', 'No server with a verified host key.');
  }
  return required(await d.prompter().pick(list.map((s) => ({ label: s.name, description: s.host, value: s.id })), { title }));
}

async function siteOf(d: SiteCommandDeps, serverId: string, a: SiteArgs, title: string): Promise<SiteRecord> {
  const list = await d.sites.list(serverId);
  const name = a.site ?? required(await d.prompter().pick(list.map((s) => ({ label: s.site, description: `${s.state} · ${s.mode} · ${s.tier}`, value: s.site })), { title }));
  const s = list.find((x) => x.site === name);
  if (!s) {
    throw new BaronError('NotFound', `Site ${name} not found on the server.`);
  }
  return s;
}

/** Built images usable for sites: the latest revision of each profile with a finished build of the current template. */
async function imagesOf(d: SiteCommandDeps, serverId: string): Promise<Array<{ hash12: string; label: string; apps: string[] }>> {
  const out: Array<{ hash12: string; label: string; apps: string[] }> = [];
  for (const p of await d.profiles.list(serverId)) {
    for (const rev of [...p.revisions].reverse()) {
      const r = await d.profiles.read(serverId, p.id, rev).catch(() => undefined);
      if (!r) {
        continue;
      }
      const st = await d.build.status(serverId, hash12Of(r)).catch(() => undefined);
      if (st?.state === 'done' && st.manifest) {
        out.push({ hash12: hash12Of(r), label: `${r.name} rev ${r.revision}`, apps: Object.keys(st.manifest.verify.apps) });
        break;
      }
    }
  }
  return out;
}

/** New Site wizard → plan → approval → creation on the server (followed live). */
export async function newSite(d: SiteCommandDeps, arg: unknown): Promise<SiteRecord | { site: string; state: string }> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'New Site — server');
  await d.syncKnownHosts();
  const server = d.servers.require(serverId);
  const p = d.prompter();
  const images = await imagesOf(d, serverId);
  if (!images.length) {
    throw new BaronError('Validation', `No built image on "${server.name}". Build an image from a Framework Profile first ("Build Image…").`);
  }
  const given = a.hash12 && !images.some((i) => i.hash12 === a.hash12) ? await d.build.status(serverId, a.hash12).catch(() => undefined) : undefined;
  if (a.hash12 && !images.some((i) => i.hash12 === a.hash12) && given?.state !== 'done') {
    throw new BaronError('Validation', `baron/frappe:${a.hash12} is not a finished build on "${server.name}".`);
  }
  const img = a.hash12
    ? (images.find((i) => i.hash12 === a.hash12) ?? { hash12: a.hash12, label: `${given?.profile ?? 'profile'} rev ${given?.rev ?? '?'}`, apps: Object.keys(given?.manifest?.verify.apps ?? {}) })
    : required(await p.pick(images.map((i) => ({ label: i.label, description: `baron/frappe:${i.hash12}`, detail: i.apps.join(', '), value: i })), { title: 'New Site (1/6): image' }));
  const site = required(await p.input({
    title: 'New Site (2/6): name = final domain',
    prompt: 'The final domain, e.g. erp.example.com. It is also the Frappe site name and CANNOT be changed later — do not use a temporary name.',
    placeHolder: 'erp.example.com',
    validate: (v) => checkSiteName(v.trim()) ?? (d.sites.get(serverId)?.some((s) => s.site === v.trim()) ? 'A site with this name already exists on this server.' : undefined),
  })).trim();
  const mode = required(await p.pick<SiteMode>([
    { label: 'Economy (recommended)', description: 'shared MariaDB of the server', detail: 'Own database and user in one MariaDB for all Economy sites — less memory.', value: 'economy' },
    { label: 'Isolated', description: 'own MariaDB container', detail: 'For important customers or large databases — more memory.', value: 'isolated' },
  ], { title: 'New Site (3/6): mode' }));
  const tier = required(await p.pick<SiteTier>((['small', 'medium', 'large'] as const).map((t) => ({
    label: `${t[0].toUpperCase()}${t.slice(1)}${t === 'small' ? ' (recommended)' : ''}`,
    description: `${TIERS[t].workers} web workers · about ${TIERS[t].estimate[mode]} MiB`,
    value: t,
  })), { title: 'New Site (4/6): size' }));
  const candidates = img.apps.filter((x) => x !== 'frappe');
  const apps = candidates.length
    ? required(await p.pickMany(candidates.map((x) => ({ label: x, value: x })), { title: 'New Site (5/6): applications to install (frappe is always installed)' }))
    : [];
  const pw = required(await p.input({
    title: 'New Site (6/6): Administrator password',
    prompt: 'Used once to create the site; Baron does not store it. 8–128 characters.',
    password: true,
    validate: (v) => (v.length < 8 || v.length > 128 || !/^[\x20-\x7e]+$/.test(v) ? '8–128 printable ASCII characters.' : undefined),
  }));
  required(await p.input({ title: 'New Site (6/6): repeat the password', prompt: 'Repeat the Administrator password.', password: true, validate: (v) => (v === pw ? undefined : 'The passwords differ.') }));
  const n: NewSite = { site, hash12: img.hash12, mode, tier, apps, registry: d.build.effectiveSources().imageRegistry };
  await d.docs.show(`New site — ${site}`, d.sites.planText(server.name, n, img.label));
  const started = await d.sites.create(serverId, n, pw);
  if (a.noWait) {
    return { site, state: started.state };
  }
  return followCreation(d, serverId, site, server.name);
}

async function followCreation(d: SiteCommandDeps, serverId: string, site: string, serverName: string): Promise<SiteRecord> {
  d.output.show(true);
  d.output.append(`\n===== New site ${site} on ${serverName} =====\n`);
  const watch = new TokenSource();
  await d.prompter().progress(`Baron: creating ${site} on ${serverName} (closing this only stops watching)`, async (token) => {
    token.onCancellationRequested(() => watch.cancel());
    await d.sites.follow(serverId, site, (c) => d.output.append(c), watch).catch(() => undefined);
  });
  const st = await d.sites.status(serverId, site);
  await d.sites.list(serverId).catch(() => undefined);
  if (!st) {
    throw new BaronError('Remote', `Site ${site}: no status on the server.`);
  }
  if (st.state === 'ready') {
    d.prompter().info(`${site} is ready on "${serverName}". Use "Open Site" to open it in your browser (SSH tunnel).`);
  } else if (st.state === 'creating') {
    d.prompter().info(`${site} is still being created on the server (${st.step}). Use "Show Site Status".`);
  } else {
    d.prompter().warn(`${site}: ${st.state}${st.message ? ` — ${st.message}` : ''}. The creation log is in the "Baron Sites" output.`);
  }
  return st;
}

export function renderSite(s: SiteRecord): string {
  return [
    `# Site ${s.site}`,
    '',
    `State: **${s.state}**${s.step && s.state !== 'ready' ? ` (${s.step})` : ''}${s.message ? ` — ${s.message}` : ''}`,
    '',
    `- Image \`${s.image}\` · ${s.mode} · ${s.tier} · applications: frappe${s.apps.length ? `, ${s.apps.join(', ')}` : ''}`,
    `- Compose project \`${s.project}\` · network ${s.subnet} · local port 127.0.0.1:${s.port} on the server`,
    s.domain ? `- Domain https://${s.domain.name}${s.domain.www ? ` (+ www)` : ''} · ${s.domain.tls === 'auto' ? "Let's Encrypt" : 'internal CA'} · ${certificateLabel(s.certificate)} · since ${s.domain.since}` : '- Domain: none (Open Site uses the SSH tunnel)',
    s.createdIn ? `- Created ${s.createdAt} in ${s.createdIn}s` : `- Created ${s.createdAt ?? '?'}`,
    '',
    '## Containers',
    ...(s.services?.length ? s.services.map((c) => `- ${c.Service}: ${c.State}${c.Health ? ` (${c.Health})` : ''} — ${c.Status}`) : ['- none']),
    '',
  ].join('\n');
}

export async function showSiteStatus(d: SiteCommandDeps, arg: unknown): Promise<SiteRecord | undefined> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Site status — server');
  const s = await siteOf(d, serverId, a, 'Site status — site');
  const st = await d.sites.status(serverId, s.site);
  if (st?.domain) {
    st.certificate = (await d.sites.proxyStatus(serverId).catch(() => undefined))?.domains.find((x) => x.site === s.site)?.certificate;
  }
  await d.docs.show(`Site ${s.site}`, st ? renderSite(st) : `# ${s.site}\n\nNot found.\n`);
  return st;
}

export async function showSiteLog(d: SiteCommandDeps, arg: unknown): Promise<string> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Site creation log — server');
  const s = await siteOf(d, serverId, a, 'Site creation log — site');
  const text = await d.sites.log(serverId, s.site);
  await d.docs.show(`Creation log ${s.site}`, text || '(no log)', 'log');
  return text;
}

export async function siteAction(d: SiteCommandDeps, arg: unknown, action: 'start' | 'stop' | 'restart'): Promise<void> {
  const a = args(arg);
  const serverId = await serverOf(d, a, `${action} site — server`);
  const s = await siteOf(d, serverId, a, `${action} site — site`);
  await d.sites.action(serverId, s.site, action);
  await d.sites.list(serverId).catch(() => undefined);
  d.prompter().info(`${s.site}: ${action} done.`);
}

/** Open the site in the browser through an SSH tunnel to 127.0.0.1:<port> on the server (nothing is exposed publicly). */
export async function openSite(d: SiteCommandDeps, arg: unknown): Promise<string> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Open Site — server');
  const s = await siteOf(d, serverId, a, 'Open Site — site');
  if (s.state !== 'ready') {
    throw new BaronError('Validation', `${s.site} is ${s.state}; only a ready site can be opened.`);
  }
  await d.syncKnownHosts();
  if (s.domain && !a.noBrowser) {
    const https = `https://${s.domain.name}`;
    await d.openExternal(https);
    d.prompter().info(`${s.site} opened at ${https}.${s.domain.tls === 'internal' ? ' (internal certificate: the browser will warn)' : ''}`);
    return https;
  }
  const url = await d.tunnels.open(serverId, s.site, s.port);
  if (!a.noBrowser) {
    await d.openExternal(url);
    d.prompter().info(`${s.site} is open at ${url} (SSH tunnel; it stays open while VS Code runs). Sign in as Administrator.`);
  }
  return url;
}

/** Remove: backup first (always), then containers; deleting the data is a second, separate decision. */
export async function removeSite(d: SiteCommandDeps, arg: unknown): Promise<{ backup: string | null; deleted: boolean }> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Remove Site — server');
  const s = await siteOf(d, serverId, a, 'Remove Site — site');
  const p = d.prompter();
  const what = required(await p.pick<'keep' | 'delete'>([
    ...(s.state !== 'removed' ? [{ label: 'Remove the site, keep its data', description: 'recommended', detail: 'Backup first; containers and network removed; volumes and database kept.', value: 'keep' as const }] : []),
    { label: 'Remove the site AND DELETE its data', description: 'cannot be undone', detail: 'Backup first (if the site is ready); then volumes, database and database user are deleted.', value: 'delete' as const },
  ], { title: `Remove Site — ${s.site}` }));
  if (what === 'delete') {
    required(await p.input({
      title: `Delete the data of ${s.site}`,
      prompt: `Second confirmation: type "delete ${s.site}" to delete its volumes and database.`,
      validate: (v) => (v === `delete ${s.site}` ? undefined : `Type exactly: delete ${s.site}`),
    }));
  }
  d.tunnels.close(`${serverId}:${s.site}`);
  const r = await d.sites.remove(serverId, s.site, what === 'delete');
  await d.sites.list(serverId).catch(() => undefined);
  p.info(`${s.site} removed${what === 'delete' ? ' and its data deleted' : ' (data kept)'}.${r.backup ? ` Backup: ${r.backup}` : ''}`);
  return { ...r, deleted: what === 'delete' };
}

export async function refreshSites(d: SiteCommandDeps, arg: unknown): Promise<SiteRecord[]> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Refresh sites — server');
  return d.sites.list(serverId);
}


/** Set Domain: the site name is the domain (www optional); DNS checked before Let's Encrypt; HTTPS through the proxy. */
export async function setDomain(d: SiteCommandDeps, arg: unknown): Promise<string> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Set Domain — server');
  const s = await siteOf(d, serverId, a, 'Set Domain — site');
  if (s.state !== 'ready') {
    throw new BaronError('Validation', `${s.site} is ${s.state}; a domain needs a ready site.`);
  }
  const p = d.prompter();
  const www = required(await p.pick<boolean>([
    { label: `Only ${s.site}`, value: false },
    { label: `${s.site} and www.${s.site}`, description: 'www redirects to the main domain', value: true },
  ], { title: `Set Domain — ${s.site}: names` }));
  const tls = required(await p.pick<'auto' | 'internal'>([
    { label: "Let's Encrypt (recommended)", description: 'public certificate, renewed automatically', detail: 'The names must point to this server in public DNS.', value: 'auto' },
    { label: 'Internal certificate', description: 'tests / private networks', detail: 'Issued by the proxy itself; browsers show a warning until its root is trusted.', value: 'internal' },
  ], { title: `Set Domain — ${s.site}: certificate` }));
  const status = await d.sites.proxyStatus(serverId);
  if (!status.proxy.running && status.portsBusy.length) {
    throw new BaronError('Validation', `Ports needed for HTTPS are in use on the server: ${status.portsBusy.map((b) => `${b.port} by ${b.by.join(', ')}`).join('; ')}. Baron never stops other services — free the ports first.`);
  }
  const names = www ? [s.site, `www.${s.site}`] : [s.site];
  if (tls === 'auto') {
    const server = d.servers.require(serverId);
    const sshAddrs = await (d.resolver ?? systemResolver)(server.host).catch(() => [] as string[]);
    const serverAddrs = [...new Set([...status.addresses, ...sshAddrs, ...(/^[0-9.]+$|:/.test(server.host) ? [server.host] : [])])];
    const res = await checkDns(names, serverAddrs, d.resolver ?? systemResolver);
    if (res.some((r) => !r.ok)) {
      await d.docs.show(`DNS — ${s.site}`, explainDns(res, serverAddrs));
      throw new BaronError('Validation', `DNS for ${res.filter((r) => !r.ok).map((r) => r.name).join(', ')} does not point to this server yet (details in the editor). Nothing was changed.`);
    }
  }
  if (status.ufw?.active && !(status.ufw.allows80 && status.ufw.allows443)) {
    p.warn('The server firewall (ufw) is active and does not allow ports 80/443. Baron does not change the firewall: allow them (e.g. "ufw allow 80,443/tcp"), or HTTPS will not be reachable.');
  }
  const url = await d.sites.setDomain(serverId, s.site, { www, tls, email: d.acmeEmail(), registry: d.build.effectiveSources().imageRegistry });
  await d.sites.list(serverId).catch(() => undefined);
  p.info(`${s.site} is served at ${url}${www ? ` (www.${s.site} redirects)` : ''}.${tls === 'auto' ? ' The certificate is requested now; the first visit may take a few seconds.' : ''}`);
  return url;
}

export async function removeDomain(d: SiteCommandDeps, arg: unknown): Promise<void> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Remove Domain — server');
  const s = await siteOf(d, serverId, a, 'Remove Domain — site');
  if (!s.domain) {
    throw new BaronError('Validation', `${s.site} has no domain.`);
  }
  await d.sites.removeDomain(serverId, s.site);
  await d.sites.list(serverId).catch(() => undefined);
  d.prompter().info(`${s.site} no longer has a public domain; Open Site uses the SSH tunnel again.`);
}

async function followJob(d: SiteCommandDeps, serverId: string, site: string, what: string): Promise<SiteRecord> {
  const serverName = d.servers.require(serverId).name;
  d.output.show(true);
  d.output.append(`\n===== ${what} ${site} on ${serverName} =====\n`);
  const watch = new TokenSource();
  await d.prompter().progress(`Baron: ${what.toLowerCase()} ${site} (closing this only stops watching)`, async (token) => {
    token.onCancellationRequested(() => watch.cancel());
    await d.sites.follow(serverId, site, (c) => d.output.append(c), watch).catch(() => undefined);
  });
  const st = await d.sites.status(serverId, site);
  await d.sites.list(serverId).catch(() => undefined);
  if (!st) {
    throw new BaronError('Remote', `Site ${site}: no status on the server.`);
  }
  if (st.state === 'ready') {
    d.prompter().info(`${site}: ${what.toLowerCase()} done — ${st.image}.${st.message ? ` ${st.message}` : ''}`);
  } else if (st.state === 'updating' || st.state === 'rolling-back') {
    d.prompter().info(`${site}: ${what.toLowerCase()} continues on the server (${st.step}).`);
  } else {
    d.prompter().warn(`${site}: ${st.state}${st.message ? ` — ${st.message}` : ''}. The log is in the "Baron Sites" output.`);
  }
  return st;
}

/** Update Site: pick a newer built image; plan with the version changes and the downtime; server-side job; follow it. */
export async function updateSite(d: SiteCommandDeps, arg: unknown): Promise<SiteRecord | { site: string; state: string }> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Update Site — server');
  const s = await siteOf(d, serverId, a, 'Update Site — site');
  if (s.state !== 'ready' && s.state !== 'update-failed') {
    throw new BaronError('Validation', `${s.site} is ${s.state}; only a ready site (or one whose update failed) can be updated.`);
  }
  const images = (await imagesOf(d, serverId)).filter((i) => i.hash12 !== s.hash12);
  if (!images.length && !a.hash12) {
    throw new BaronError('Validation', 'No other built image on this server. Create a new profile revision and build it first ("New Profile Revision…", "Build Image…").');
  }
  const img = a.hash12
    ? { hash12: a.hash12, label: `baron/frappe:${a.hash12}`, apps: [] as string[] }
    : required(await d.prompter().pick(images.map((i) => ({ label: i.label, description: `baron/frappe:${i.hash12}`, detail: i.apps.join(', '), value: i })), { title: `Update ${s.site} — new image` }));
  const [from, to] = await Promise.all([d.build.status(serverId, s.hash12).catch(() => undefined), d.build.status(serverId, img.hash12).catch(() => undefined)]);
  const fa = from?.manifest?.verify.apps ?? {};
  const ta = to?.manifest?.verify.apps ?? {};
  const fc = from?.manifest?.commits ?? {};
  const tc = to?.manifest?.commits ?? {};
  const changes = ['frappe', ...s.apps].map((app) => `- **${app}**: ${fa[app] ?? '?'} → ${ta[app] ?? '?'}${fc[app] && tc[app] ? ` (\`${fc[app].slice(0, 12)}\` → \`${tc[app].slice(0, 12)}\`${fc[app] === tc[app] ? ', unchanged' : ''})` : ''}`);
  await d.docs.show(`Update — ${s.site}`, [
    `# Update ${s.site}`,
    '',
    `From \`${s.image}\` to \`baron/frappe:${img.hash12}\` (${img.label}).`,
    '',
    '## Applications',
    ...changes,
    '',
    '## Steps on the server',
    '1. Full backup (database + files) → `/var/lib/baron/backups/<site>/<time>-pre-update`. If it fails, nothing changes.',
    '2. The site is **stopped** (all application containers) — users get no response until step 5.',
    '3. `migrate` with the new image.',
    '4. Assets replaced with the new image\'s; compose re-rendered from the current template.',
    '5. Started and checked (`/api/method/ping`).',
    '',
    'If migrate fails, the site **stays stopped** with the error (old code never runs on a half-migrated database): use **Rollback Update…** or update again with a fixed image.',
    '',
  ].join('\n'));
  const summary = changes.map((c) => c.replace(/[*`]/g, ''));
  const state = await withVersionLabelOverride(d, (allow) => d.sites.update(serverId, s.site, img.hash12, summary, allow));
  if (a.noWait) {
    return { site: s.site, state };
  }
  return followJob(d, serverId, s.site, 'Update');
}

export async function rollbackSite(d: SiteCommandDeps, arg: unknown): Promise<SiteRecord | { site: string; state: string }> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Rollback Update — server');
  const s = await siteOf(d, serverId, a, 'Rollback Update — site');
  if (!s.previous) {
    throw new BaronError('Validation', `${s.site} has nothing to roll back (no pre-update backup).`);
  }
  const state = await d.sites.rollback(serverId, s);
  if (a.noWait) {
    return { site: s.site, state };
  }
  return followJob(d, serverId, s.site, 'Rollback');
}

export async function resizeSite(d: SiteCommandDeps, arg: unknown): Promise<SiteTier> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Change Size — server');
  const s = await siteOf(d, serverId, a, 'Change Size — site');
  if (s.state !== 'ready') {
    throw new BaronError('Validation', `${s.site} is ${s.state}; only a ready site can change size.`);
  }
  const tier = required(await d.prompter().pick<SiteTier>((['small', 'medium', 'large'] as const).filter((t) => t !== s.tier).map((t) => ({
    label: `${t[0].toUpperCase()}${t.slice(1)}`, description: `${TIERS[t].workers} web workers · about ${TIERS[t].estimate[s.mode]} MiB`, value: t,
  })), { title: `Change Size — ${s.site} (now ${s.tier})` }));
  await d.sites.resize(serverId, s.site, tier, s.mode);
  await d.sites.list(serverId).catch(() => undefined);
  d.prompter().info(`${s.site} is now ${tier}.`);
  return tier;
}

/** Baron images no site uses (and not the latest build of a profile, nor needed for a rollback): pick, then remove each. */
export async function removeUnusedImages(d: SiteCommandDeps, arg: unknown): Promise<string[]> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Remove Unused Images — server');
  const all = await d.sites.images(serverId);
  const removable = all.filter((i) => i.removable);
  if (!removable.length) {
    d.prompter().info(`No unused Baron images (${all.length} image(s): used by a site, kept for a rollback, or the latest build of a profile).`);
    return [];
  }
  const picked = required(await d.prompter().pickMany(removable.map((i) => ({ label: `baron/frappe:${i.tag}`, description: `${i.size} · ${i.created}`, value: i })), { title: 'Remove unused Baron images' }));
  await d.docker.refresh(serverId);
  const done: string[] = [];
  for (const i of picked) {
    await d.docker.removeImage(serverId, i.id);
    done.push(i.tag);
  }
  if (done.length) {
    d.prompter().info(`Removed ${done.map((t) => `baron/frappe:${t}`).join(', ')}.`);
  }
  return done;
}

const LABEL_PHRASE = 'version label correction';

/** Run; if the helper refuses because only frappe's version NUMBER is lower, offer the explicit, typed override once. */
async function withVersionLabelOverride<T>(d: SiteCommandDeps, run: (allow: boolean) => Promise<T>): Promise<T> {
  try {
    return await run(false);
  } catch (e) {
    if (!(e instanceof BaronError) || !/version-label override/.test(e.message)) {
      throw e;
    }
    const p = d.prompter();
    const yes = required(await p.pick<boolean>([
      { label: 'No — cancel', description: 'the code is really older/newer', value: false },
      { label: 'Yes — only frappe\'s version NUMBER was corrected; the code is the same', description: 'e.g. 16.23.0 → 16.19.0', value: true },
    ], { title: `Refused: ${e.message.replace(/^.*?: /, '').slice(0, 160)}` }));
    if (!yes) {
      throw e;
    }
    required(await p.input({ title: 'Version-label override', prompt: `Type "${LABEL_PHRASE}" to confirm.`, validate: (v) => (v === LABEL_PHRASE ? undefined : `Type exactly: ${LABEL_PHRASE}`) }));
    return run(true);
  }
}

async function backupOf(d: SiteCommandDeps, serverId: string, site: string, a: SiteArgs, title: string): Promise<BackupInfo> {
  const { backups } = await d.sites.backups(serverId, site);
  const id = a.backupId ?? required(await d.prompter().pick(backups.map((b) => ({ label: b.id, description: `${b.kind} · ${mib(b.size)}`, value: b.id })), { title }));
  const b = backups.find((x) => x.id === id);
  if (!b) {
    throw new BaronError('NotFound', `Backup ${id} not found for ${site}.`);
  }
  return b;
}

const mib = (n: number) => (n >= 1024 ** 3 ? `${(n / 1024 ** 3).toFixed(1)} GiB` : `${Math.max(1, Math.round(n / 1024 ** 2))} MiB`);

export function renderBackups(site: string, v: { schedule: { hour: string; keepDaily: number; keepWeekly: number } | null; backups: BackupInfo[] }): string {
  return [
    `# Backups of ${site}`,
    '',
    v.schedule ? `Schedule: daily at ${v.schedule.hour}:00 (server time) · keep ${v.schedule.keepDaily} daily + ${v.schedule.keepWeekly} weekly` : 'Schedule: none ("Schedule Backups…")',
    '',
    '| Backup | Kind | Size | Versions |',
    '|---|---|---|---|',
    ...v.backups.map((b) => `| \`${b.id}\` | ${b.kind} | ${mib(b.size)} | ${b.versions ? Object.entries(b.versions).map(([a, x]) => `${a} ${x}`).join(', ') : (b.manifest ? '' : 'no manifest')} |`),
    '',
    'Stored on the server in /var/lib/baron/backups/. Scheduled backups are rotated; all other kinds are kept until you delete them.',
    '',
  ].join('\n');
}

export async function backupNow(d: SiteCommandDeps, arg: unknown): Promise<BackupInfo> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Backup Now — server');
  const s = await siteOf(d, serverId, a, 'Backup Now — site');
  const b = await d.prompter().progress(`Baron: backing up ${s.site}`, () => d.sites.backupNow(serverId, s.site));
  d.prompter().info(`${s.site}: backup ${b.id} (${mib(b.size)}) done.`);
  return b;
}

export async function scheduleBackups(d: SiteCommandDeps, arg: unknown): Promise<void> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Schedule Backups — server');
  const s = await siteOf(d, serverId, a, 'Schedule Backups — site');
  const p = d.prompter();
  const hour = required(await p.input({ title: `Schedule backups — ${s.site}`, prompt: 'Hour of the daily backup (server time, 00–23), or "off" to stop.', value: '02', validate: (v) => (/^([01]\d|2[0-3]|off)$/.test(v) ? undefined : '00–23 or off') }));
  let kd = 7;
  let kw = 4;
  if (hour !== 'off') {
    kd = Number(required(await p.input({ title: 'Keep daily backups', prompt: 'How many daily (scheduled) backups to keep.', value: '7', validate: (v) => (/^\d{1,3}$/.test(v) && +v >= 1 && +v <= 365 ? undefined : '1–365') })));
    kw = Number(required(await p.input({ title: 'Keep weekly backups', prompt: 'How many weeks to keep one backup for.', value: '4', validate: (v) => (/^\d{1,3}$/.test(v) && +v <= 104 ? undefined : '0–104') })));
  }
  await d.sites.schedule(serverId, s.site, hour, kd, kw);
  p.info(hour === 'off' ? `${s.site}: scheduled backups stopped.` : `${s.site}: daily backup at ${hour}:00 (server time), keep ${kd} daily + ${kw} weekly.`);
}

export async function showBackups(d: SiteCommandDeps, arg: unknown): Promise<BackupInfo[]> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Show Backups — server');
  const s = await siteOf(d, serverId, a, 'Show Backups — site');
  const v = await d.sites.backups(serverId, s.site);
  await d.docs.show(`Backups — ${s.site}`, renderBackups(s.site, v));
  return v.backups;
}

export async function verifyBackup(d: SiteCommandDeps, arg: unknown): Promise<{ intact: boolean; problems: string[] }> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Verify Backup — server');
  const s = await siteOf(d, serverId, a, 'Verify Backup — site');
  const b = await backupOf(d, serverId, s.site, a, 'Verify Backup — backup');
  const r = await d.sites.verify(serverId, s.site, b.id);
  if (r.intact) {
    d.prompter().info(`${b.id}: intact (checksums, gzip and tar verified).`);
  } else {
    d.prompter().warn(`${b.id}: NOT intact — ${r.problems.join('; ')}`);
  }
  return r;
}

export async function downloadBackup(d: SiteCommandDeps, arg: unknown): Promise<string> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Download Backup — server');
  const server = d.servers.require(serverId);
  const s = await siteOf(d, serverId, a, 'Download Backup — site');
  const b = await backupOf(d, serverId, s.site, a, 'Download Backup — backup');
  const dest = a.localDir ?? path.join(d.localBackupDir(), server.name.replace(/[^A-Za-z0-9._-]+/g, '_'), s.site, b.id);
  await d.prompter().progress(`Baron: downloading ${b.id} (${mib(b.size)})`, () => d.sites.download(serverId, s.site, b, dest));
  d.prompter().info(`${b.id} downloaded and verified: ${dest}`);
  return dest;
}

export async function uploadBackup(d: SiteCommandDeps, arg: unknown): Promise<string> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Upload Backup — server');
  const s = await siteOf(d, serverId, a, 'Upload Backup — site');
  const dir = a.localDir ?? required(await d.prompter().input({
    title: `Upload a backup to ${s.site}`,
    prompt: 'Folder of a backup downloaded with Baron (it contains manifest.json).',
    value: d.localBackupDir(),
    validate: (v) => (existsSync(path.join(v, 'manifest.json')) ? undefined : 'No manifest.json in this folder.'),
  }));
  const id = await d.prompter().progress(`Baron: uploading to ${s.site}`, () => d.sites.upload(serverId, s.site, dir));
  d.prompter().info(`Uploaded and verified as ${id}. Use "Restore Backup…" to restore it.`);
  return id;
}

export async function restoreBackup(d: SiteCommandDeps, arg: unknown): Promise<SiteRecord | { site: string; state: string }> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Restore Backup — server');
  const s = await siteOf(d, serverId, a, 'Restore Backup — site');
  if (s.state !== 'ready' && s.state !== 'update-failed') {
    throw new BaronError('Validation', `${s.site} is ${s.state}.`);
  }
  const b = await backupOf(d, serverId, s.site, a, 'Restore Backup — backup');
  const state = await withVersionLabelOverride(d, (allow) => d.sites.restore(serverId, s, b, allow));
  if (a.noWait) {
    return { site: s.site, state };
  }
  return followJob(d, serverId, s.site, 'Restore');
}

export async function refreshBackups(d: SiteCommandDeps, arg: unknown): Promise<void> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Backups — server');
  const s = await siteOf(d, serverId, a, 'Backups — site');
  await d.sites.backups(serverId, s.site);
}

export async function deleteBackup(d: SiteCommandDeps, arg: unknown): Promise<string> {
  const a = args(arg);
  const serverId = await serverOf(d, a, 'Delete Backup — server');
  const s = await siteOf(d, serverId, a, 'Delete Backup — site');
  const b = await backupOf(d, serverId, s.site, a, 'Delete Backup — backup');
  await d.sites.deleteBackup(serverId, s.site, b);
  d.prompter().info(`Backup ${b.id} deleted.`);
  return b.id;
}
