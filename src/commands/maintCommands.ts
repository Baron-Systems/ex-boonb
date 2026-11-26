import { BuildService, hash12Of } from '../build/BuildService';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import type { ServerRecord } from '../core/model/server';
import { required } from '../core/required';
import { OP_H_SITE_UPDATE } from '../ops/catalog';
import { SafetyGate } from '../ops/safety';
import { ProfileService } from '../profiles/ProfileService';
import type { SiteRecord } from '../sites/model';
import { SiteService } from '../sites/SiteService';
import { DocProvider } from '../ui/docs';
import type { Prompter } from '../ui/prompter';

export interface MaintCommandDeps {
  servers: ServerStore;
  sites: SiteService;
  profiles: ProfileService;
  build: BuildService;
  gate: SafetyGate;
  docs: DocProvider;
  prompter: () => Prompter;
  output: { append(s: string): void; show(preserveFocus?: boolean): void };
  /** runs "Build Image…" for one profile on one server and resolves when the build ended */
  buildImage: (serverId: string, profileId: string) => Promise<unknown>;
  /** tests: short polling */
  pollMs?: number;
}

interface A {
  serverId?: string;
  site?: string;
  app?: string;
  /** tests / automation: the servers and the profile of a bulk update; `yes` accepts every site */
  serverIds?: string[];
  profileId?: string;
  sites?: string[];
}

function A(a: unknown): A {
  const o = (a && typeof a === 'object' ? a : {}) as A & { s?: SiteRecord; server?: ServerRecord };
  return { ...o, ...(o.s?.site ? { site: o.s.site } : {}), ...(o.server?.id && !o.serverId ? { serverId: o.server.id } : {}) };
}

async function target(d: MaintCommandDeps, a: A, title: string): Promise<{ server: ServerRecord; s: SiteRecord }> {
  const servers = d.servers.list().filter((x) => x.status === 'verified' && x.role !== 'backup');
  const id = a.serverId ?? required(await d.prompter().pick(servers.map((x) => ({ label: x.name, description: x.host, value: x.id })), { title: `${title} — server` }));
  const server = d.servers.require(id);
  const list = await d.sites.list(id);
  const name = a.site ?? required(await d.prompter().pick(list.filter((x) => x.state === 'ready').map((x) => ({ label: x.site, description: `${x.mode} · ${x.tier}`, value: x.site })), { title: `${title} — site` }));
  const s = list.find((x) => x.site === name);
  if (!s) {
    throw new BaronError('NotFound', `Site ${name} not found.`);
  }
  if (s.state !== 'ready') {
    throw new BaronError('Validation', `${s.site} is ${s.state}; this needs a ready site.`);
  }
  return { server, s };
}

type QuickAction = 'clear-cache' | 'maintenance-on' | 'maintenance-off' | 'scheduler-on' | 'scheduler-off';
const QUICK_DONE: Record<QuickAction, string> = {
  'clear-cache': 'cache cleared',
  'maintenance-on': 'maintenance mode ON — visitors see the maintenance page',
  'maintenance-off': 'maintenance mode off — open to visitors',
  'scheduler-on': 'scheduler on',
  'scheduler-off': 'scheduler OFF — scheduled jobs paused',
};

export async function quickAction(d: MaintCommandDeps, arg: unknown, action: QuickAction): Promise<string> {
  const { server, s } = await target(d, A(arg), QUICK_DONE[action].split(' ')[0]);
  await d.sites.maint(server.id, s.site, action);
  d.prompter().info(`${s.site}: ${QUICK_DONE[action]}.`);
  return action;
}

async function follow(d: MaintCommandDeps, server: ServerRecord, site: string, what: string): Promise<SiteRecord> {
  d.output.show(true);
  d.output.append(`\n===== ${what} ${site} on ${server.name} =====\n`);
  const st = await d.prompter().progress(`Baron: ${what} ${site}`, () => d.sites.waitIdle(server.id, site, 3 * 3600_000, d.pollMs ?? 4000, (x) => d.output.append(`${x}\n`)));
  await d.sites.list(server.id).catch(() => undefined);
  if (st.state === 'ready') {
    d.prompter().info(`${site}: ${st.message ?? `${what} done`}`);
  } else {
    d.prompter().warn(`${site}: ${st.state} — ${st.message ?? ''}`);
  }
  return st;
}

export async function migrateSite(d: MaintCommandDeps, arg: unknown): Promise<SiteRecord> {
  const { server, s } = await target(d, A(arg), 'Migrate');
  await d.sites.migrate(server.id, s.site);
  return follow(d, server, s.site, 'migrate');
}

/** Applications in the site's image that are not installed on the site. */
async function imageApps(d: MaintCommandDeps, serverId: string, s: SiteRecord): Promise<string[]> {
  const st = await d.build.status(serverId, s.hash12).catch(() => undefined);
  return Object.keys(st?.manifest?.verify.apps ?? {}).filter((x) => x !== 'frappe');
}

export async function installApp(d: MaintCommandDeps, arg: unknown): Promise<SiteRecord> {
  const a = A(arg);
  const { server, s } = await target(d, a, 'Install App');
  const available = (await imageApps(d, server.id, s)).filter((x) => !s.apps.includes(x));
  if (!available.length && !a.app) {
    throw new BaronError('Validation', `Every application of ${s.site}'s image is installed already. To add another one: add it to the profile (New Profile Revision…), Build Image, Update Site — then install it here.`);
  }
  const app = a.app ?? required(await d.prompter().pick(available.map((x) => ({ label: x, description: 'in the site image, not installed', value: x })), { title: `Install App on ${s.site}` }));
  await d.sites.installApp(server.id, s.site, app);
  return follow(d, server, s.site, `install ${app} on`);
}

export async function uninstallApp(d: MaintCommandDeps, arg: unknown): Promise<SiteRecord> {
  const a = A(arg);
  const { server, s } = await target(d, a, 'Remove App');
  if (!s.apps.length && !a.app) {
    throw new BaronError('Validation', `${s.site} has no application besides frappe.`);
  }
  const app = a.app ?? required(await d.prompter().pick(s.apps.map((x) => ({ label: x, description: 'its DocTypes and data are deleted', value: x })), { title: `Remove App from ${s.site}` }));
  await d.sites.uninstallApp(server.id, s.site, app);
  return follow(d, server, s.site, `remove ${app} from`);
}

export async function checkSite(d: MaintCommandDeps, arg: unknown): Promise<unknown> {
  const { server, s } = await target(d, A(arg), 'Check Site');
  const c = await d.prompter().progress(`Baron: checking ${s.site}`, () => d.sites.check(server.id, s.site));
  await d.docs.show(`Check — ${s.site}`, [
    `# Check — ${s.site}`,
    '',
    `- Answers /api/method/ping: **${c.ping ? 'yes' : 'no'}**`,
    `- Users: ${c.users} · DocTypes: ${c.doctypes} · database tables: ${c.tables}`,
    `- Installed applications: ${c.installedApps.join(', ')}`,
    `- Maintenance mode: ${c.maintenance ? 'ON' : 'off'} · scheduler: ${c.scheduler === null ? 'unknown' : c.scheduler ? 'on' : 'OFF'}`,
    '',
  ].join('\n'));
  return c;
}

// ---------------------------------------------------------------- bulk update

export interface BulkReport {
  profile: string;
  results: Array<{ server: string; site: string; from: string; to: string; result: 'updated' | 'failed' | 'not started' | 'already current'; message: string }>;
}

/**
 * Update Sites in Bulk…: every site that runs a revision of one Framework Profile, on one or more servers, is updated to
 * that profile's newest built revision — one site after another with the normal safe update (backup, stop, migrate,
 * check). The FIRST failure stops the run: that site stays stopped with Rollback offered; no further site is touched.
 */
export async function bulkUpdate(d: MaintCommandDeps, arg: unknown): Promise<BulkReport> {
  const a = A(arg);
  const p = d.prompter();
  const candidates = d.servers.list().filter((x) => x.status === 'verified' && x.role !== 'backup');
  const serverIds = a.serverIds ?? (a.serverId ? [a.serverId] : required(await p.pickMany(candidates.map((x) => ({ label: x.name, description: x.host, value: x.id })), { title: 'Update Sites in Bulk — servers' })));
  if (!serverIds.length) {
    throw new BaronError('Cancelled', 'No server chosen.');
  }
  const servers = serverIds.map((id) => d.servers.require(id));
  const profilesByServer = new Map(await Promise.all(servers.map(async (s) => [s.id, await d.profiles.list(s.id)] as const)));
  const ids = [...new Set([...profilesByServer.values()].flat().map((x) => x.id))];
  const profileId = a.profileId ?? required(await p.pick(ids.map((id) => ({ label: id, description: servers.filter((s) => profilesByServer.get(s.id)?.some((x) => x.id === id)).map((s) => s.name).join(', '), value: id })), { title: 'Update Sites in Bulk — Framework Profile' }));

  // per server: the newest revision of the profile, its image, and the sites on an older revision of it
  interface Plan { server: ServerRecord; hash12: string; label: string; built: boolean; sites: Array<{ s: SiteRecord; from: string }> }
  const plans: Plan[] = [];
  for (const server of servers) {
    const prof = profilesByServer.get(server.id)?.find((x) => x.id === profileId);
    if (!prof?.latest) {
      continue;
    }
    const newest = prof.latest;
    const h = hash12Of(newest);
    const hashes = new Map<string, string>();
    for (const rev of prof.revisions) {
      const r = rev === newest.revision ? newest : await d.profiles.read(server.id, prof.id, rev).catch(() => undefined);
      if (r) {
        hashes.set(hash12Of(r), `rev ${r.revision}`);
      }
    }
    const sites = (await d.sites.list(server.id)).filter((x) => hashes.has(x.hash12) && x.hash12 !== h && x.state === 'ready');
    const built = (await d.build.status(server.id, h).catch(() => undefined))?.state === 'done';
    plans.push({ server, hash12: h, label: `${newest.name} rev ${newest.revision}`, built, sites: sites.map((s) => ({ s, from: hashes.get(s.hash12) ?? s.hash12 })) });
  }
  const todo = plans.filter((x) => x.sites.length);
  if (!todo.length) {
    p.info(`Every site of ${profileId} on the chosen servers already runs its newest revision.`);
    return { profile: profileId, results: [] };
  }
  const unbuilt = todo.filter((x) => !x.built);
  if (unbuilt.length) {
    const ok = await p.confirm(`Build the new image first on ${unbuilt.map((x) => x.server.name).join(', ')}?`,
      `${unbuilt.map((x) => `${x.server.name}: ${x.label} (baron/frappe:${x.hash12}) is not built yet.`).join('\n')}\nEach build is confirmed and followed; the update starts after every image exists.`, 'Build');
    if (!ok) {
      throw new BaronError('Cancelled', 'The new image must be built on every server first.');
    }
    for (const x of unbuilt) {
      await d.buildImage(x.server.id, profileId);
      x.built = (await d.build.status(x.server.id, x.hash12).catch(() => undefined))?.state === 'done';
      if (!x.built) {
        throw new BaronError('Remote', `The image was not built on ${x.server.name}; nothing was updated.`);
      }
    }
  }
  let chosen = todo.flatMap((x) => x.sites.map((y) => ({ plan: x, ...y })));
  if (a.sites) {
    chosen = chosen.filter((x) => a.sites!.includes(x.s.site));
  } else {
    const picked = required(await p.pickMany(chosen.map((x) => ({ label: x.s.site, description: `${x.plan.server.name} · ${x.from} → ${x.plan.label}`, value: `${x.plan.server.id}|${x.s.site}` })), { title: `Update which sites? (${chosen.length} on an older revision)` }));
    chosen = chosen.filter((x) => picked.includes(`${x.plan.server.id}|${x.s.site}`));
  }
  if (!chosen.length) {
    throw new BaronError('Cancelled', 'No site chosen.');
  }
  const approval = await d.gate.requestPlan({
    title: `Update ${chosen.length} site${chosen.length === 1 ? '' : 's'} to the newest ${profileId}`,
    summary: [
      'One site after another, each with the normal safe update: full pre-update backup → site stopped → migrate → started and checked.',
      'Each site is stopped during its own update only (usually a few minutes).',
      'The FIRST failure stops the whole run: that site stays stopped with "Rollback Update…" offered, and no further site is started.',
    ],
    steps: chosen.map((x) => ({ server: x.plan.server, op: OP_H_SITE_UPDATE, args: [x.s.site, x.plan.hash12, '0'], target: `${x.s.site}: ${x.from} → ${x.plan.label}` })),
    confirmName: 'update',
    typed: true,
    ttlMs: 48 * 3600_000,
  });
  const report: BulkReport = { profile: profileId, results: [] };
  d.output.show(true);
  d.output.append(`\n===== bulk update: ${chosen.length} site(s) to ${profileId} =====\n`);
  let stopped = false;
  await p.progress(`Baron: bulk update (${chosen.length} sites)`, async (token) => {
    for (const x of chosen) {
      const row = { server: x.plan.server.name, site: x.s.site, from: x.from, to: x.plan.label };
      if (stopped || token.isCancellationRequested) {
        report.results.push({ ...row, result: 'not started', message: stopped ? 'stopped after a failure' : 'cancelled' });
        continue;
      }
      d.output.append(`▶ ${x.plan.server.name} · ${x.s.site} (${x.from} → ${x.plan.label})\n`);
      const args = [x.s.site, x.plan.hash12, '0'];
      try {
        await d.sites.runApproved(x.plan.server.id, OP_H_SITE_UPDATE, args, approval.approve(OP_H_SITE_UPDATE, x.plan.server.id, args));
        const st = await d.sites.waitIdle(x.plan.server.id, x.s.site, 3 * 3600_000, d.pollMs ?? 5000, (m) => d.output.append(`  … ${m}\n`));
        if (st.state === 'ready') {
          report.results.push({ ...row, result: 'updated', message: st.message ?? '' });
          d.output.append('  ✔ updated\n');
          await d.gate.record({ server: x.plan.server, op: OP_H_SITE_UPDATE, args, target: x.s.site }, 'succeeded', 'bulk update');
        } else {
          throw new BaronError('Remote', `${st.state}: ${st.message ?? ''}`);
        }
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        report.results.push({ ...row, result: 'failed', message: msg });
        d.output.append(`  ✖ ${msg}\n  the run stops here.\n`);
        await d.gate.record({ server: x.plan.server, op: OP_H_SITE_UPDATE, args, target: x.s.site }, 'failed', `bulk update: ${msg}`);
        stopped = true;
      }
    }
  });
  for (const s of new Set(chosen.map((x) => x.plan.server.id))) {
    await d.sites.list(s).catch(() => undefined);
  }
  await d.docs.show('Bulk update report', renderBulk(report));
  const failed = report.results.find((r) => r.result === 'failed');
  if (failed) {
    p.warn(`Bulk update STOPPED at ${failed.site} (${failed.server}): ${failed.message}. Use "Rollback Update…" on it; ${report.results.filter((r) => r.result === 'not started').length} site(s) were not started.`);
  } else {
    p.info(`Bulk update done: ${report.results.filter((r) => r.result === 'updated').length} site(s) updated.`);
  }
  return report;
}

export function renderBulk(r: BulkReport): string {
  return [
    `# Bulk update — ${r.profile}`,
    '',
    '| Server | Site | From | To | Result | Message |',
    '|---|---|---|---|---|---|',
    ...r.results.map((x) => `| ${x.server} | ${x.site} | ${x.from} | ${x.to} | ${x.result === 'updated' ? '✔ updated' : x.result === 'failed' ? '✖ FAILED' : x.result} | ${x.message.replace(/\|/g, '/')} |`),
    '',
  ].join('\n');
}
