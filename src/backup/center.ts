import type { ServerStore } from '../core/config/serverStore';
import type { SiteService } from '../sites/SiteService';
import type { CenterModel } from '../ui/webview/backupCenterHtml';
import type { VaultService } from './VaultService';

/**
 * Phase 9: collect the Backup Center from every CONNECTED server (read-only operations only). A server that fails is
 * shown with its error; it never hides the others.
 */
export async function collectCenter(d: { servers: ServerStore; sites: SiteService; vault: VaultService; connected: (id: string) => boolean }): Promise<CenterModel> {
  const all = d.servers.list().filter((s) => s.status === 'verified' && d.connected(s.id));
  const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));
  const servers: CenterModel['servers'] = await Promise.all(all.filter((s) => s.role !== 'backup').map(async (s) => {
    try {
      const list = await d.sites.list(s.id);
      const sites = await Promise.all(list.filter((x) => x.state !== 'removed').map(async (x) => {
        try {
          return { s: x, backups: await d.sites.backups(s.id, x.site) };
        } catch (e) {
          return { s: x, error: msg(e) };
        }
      }));
      const offsite = await d.vault.offsiteStatus(s.id).catch(() => undefined);
      return { id: s.id, name: s.name, sites, ...(offsite ? { offsite } : {}) };
    } catch (e) {
      return { id: s.id, name: s.name, sites: [], error: msg(e) };
    }
  }));
  const byHelperId = new Map(servers.filter((x) => x.offsite).map((x) => [x.offsite!.serverId, x.name]));
  const vaults = await Promise.all(d.servers.list().filter((s) => s.role === 'backup').map(async (v) => {
    const hasKey = !!(await d.vault.vaultKey(v.id));
    if (!d.connected(v.id)) {
      return { id: v.id, name: v.name, hasKey, error: 'not connected', copies: [] };
    }
    try {
      const status = await d.vault.vaultStatus(v.id);
      const copies = await Promise.all((status.servers ?? []).filter((x) => x.backups).map(async (x) => ({
        sourceId: x.serverId, name: byHelperId.get(x.serverId) ?? x.name ?? x.serverId.slice(0, 8), backups: await d.vault.list(v.id, x.serverId),
      })));
      return { id: v.id, name: v.name, hasKey, status, copies };
    } catch (e) {
      return { id: v.id, name: v.name, hasKey, error: msg(e), copies: [] };
    }
  }));
  return { generatedAt: new Date().toISOString(), servers, vaults };
}
