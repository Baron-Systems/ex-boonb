import type { ServerStore } from '../core/config/serverStore';
import type { SiteService } from '../sites/SiteService';
import type { CenterModel } from '../ui/webview/backupCenterHtml';
import type { VaultService } from './VaultService';

/**
 * Phase 9: collect the Backup Center from every CONNECTED server (read-only operations only). A server that fails is
 * shown with its error; it never hides the others.
 */
/** 1.1.8: a server that does not answer within this time is shown as such; the others are not held up by it. */
export const CENTER_DEADLINE_MS = 20_000;

function within<T>(p: Promise<T>, ms: number): Promise<T> {
  let t: NodeJS.Timeout | undefined;
  const late = new Promise<never>((_, rej) => {
    t = setTimeout(() => rej(new Error(`no answer within ${Math.round(ms / 1000)} s (server slow or unreachable) — Refresh to try again`)), ms);
  });
  return Promise.race([p, late]).finally(() => clearTimeout(t));
}

/**
 * Everything the Backup Center shows. 1.1.8: site servers and backup servers are read at the same time (before, the backup
 * servers waited for every site server), and each server has its own deadline, so one slow or unreachable server no longer
 * holds the whole page for minutes.
 */
export async function collectCenter(d: { servers: ServerStore; sites: SiteService; vault: VaultService; connected: (id: string) => boolean }, deadlineMs = CENTER_DEADLINE_MS): Promise<CenterModel> {
  const all = d.servers.list().filter((s) => s.status === 'verified' && d.connected(s.id));
  const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
  const serversP: Promise<CenterModel['servers']> = Promise.all(all.filter((s) => s.role !== 'backup').map(async (s) => {
    try {
      return await within((async () => {
        const [list, offsite] = await Promise.all([d.sites.list(s.id), d.vault.offsiteStatus(s.id).catch(() => undefined)]);
        const sites = await Promise.all(list.filter((x) => x.state !== 'removed').map(async (x) => {
          try {
            return { s: x, backups: await d.sites.backups(s.id, x.site) };
          } catch (e) {
            return { s: x, error: msg(e) };
          }
        }));
        return { id: s.id, name: s.name, sites, ...(offsite ? { offsite } : {}) };
      })(), deadlineMs);
    } catch (e) {
      return { id: s.id, name: s.name, sites: [], error: msg(e) };
    }
  }));
  const vaultsP = Promise.all(d.servers.list().filter((s) => s.role === 'backup').map(async (v) => {
    const hasKey = !!(await d.vault.vaultKey(v.id));
    if (!d.connected(v.id)) {
      return { id: v.id, name: v.name, hasKey, error: 'not connected', copies: [] as { sourceId: string; name: string; backups: Awaited<ReturnType<VaultService['list']>> }[] };
    }
    try {
      return await within((async () => {
        const status = await d.vault.vaultStatus(v.id);
        const copies = await Promise.all((status.servers ?? []).filter((x) => x.backups).map(async (x) => ({
          sourceId: x.serverId, name: x.name ?? x.serverId.slice(0, 8), backups: await d.vault.list(v.id, x.serverId),
        })));
        return { id: v.id, name: v.name, hasKey, status, copies };
      })(), deadlineMs);
    } catch (e) {
      return { id: v.id, name: v.name, hasKey, error: msg(e), copies: [] };
    }
  }));
  const [servers, vaults] = await Promise.all([serversP, vaultsP]);
  // the names Baron knows for the sending servers (the backup server only has the name given when it was authorized)
  const byHelperId = new Map(servers.filter((x) => x.offsite).map((x) => [x.offsite!.serverId, x.name]));
  for (const v of vaults) {
    for (const c of v.copies) {
      c.name = byHelperId.get(c.sourceId) ?? c.name;
    }
  }
  return { generatedAt: new Date().toISOString(), servers, vaults };
}
