import { BuildService, hash12Of } from '../build/BuildService';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { required } from '../core/required';
import { TokenSource } from '../docker/DockerService';
import { ProfileService } from '../profiles/ProfileService';
import { certificateLabel, checkSiteName, SiteMode, SiteRecord, SiteTier, TIERS } from '../sites/model';
import { NewSite, SiteService } from '../sites/SiteService';
import { checkDns, explainDns, Resolver, systemResolver } from '../sites/dnsCheck';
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
}

interface SiteArgs {
  serverId?: string;
  site?: string;
  /** tests: skip the image picker */
  hash12?: string;
  /** tests: do not wait for the creation */
  noWait?: boolean;
  /** tests: do not open a browser (Open Site returns the URL) */
  noBrowser?: boolean;
}

function args(a: unknown): SiteArgs {
  const o = (a && typeof a === 'object' ? a : {}) as SiteArgs & { s?: SiteRecord; serverId?: string };
  return o.s?.site ? { ...o, site: o.s.site } : o;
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
  const img = a.hash12
    ? (images.find((i) => i.hash12 === a.hash12) ?? { hash12: a.hash12, label: 'given image', apps: [] })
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
