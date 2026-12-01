import { bytes, offsiteProblem, OffsiteStatus, VaultBackup, VaultStatus } from '../../backup/model';
import { backupProblem, BackupList, SiteRecord } from '../../sites/model';
import { escapeHtml as h } from './dashboardHtml';

/** Phase 9: what the Backup Center shows — every site on every server, local and offsite. Pure (tested in unit tests). */
export interface CenterModel {
  generatedAt: string;
  servers: Array<{
    id: string;
    name: string;
    error?: string;
    sites: Array<{ s: SiteRecord; backups?: BackupList; error?: string }>;
    offsite?: OffsiteStatus;
  }>;
  vaults: Array<{ id: string; name: string; error?: string; status?: VaultStatus; hasKey: boolean; copies: Array<{ sourceId: string; name: string; backups: VaultBackup[] }> }>;
}

/** The only commands a Backup Center button may run (the panel refuses anything else). */
export const CENTER_COMMANDS = [
  'baron.backups.now', 'baron.backups.show', 'baron.backups.drill', 'baron.offsite.push', 'baron.offsite.enable', 'baron.offsite.restore',
  'baron.offsite.verify', 'baron.offsite.recreateProfile', 'baron.vault.prepare', 'baron.vault.enterKey', 'baron.backupCenter.refresh',
] as const;

const btn = (label: string, cmd: (typeof CENTER_COMMANDS)[number], args: Record<string, string>, primary = false) =>
  `<button class="act${primary ? ' primary' : ''}" data-cmd="${cmd}" data-args="${h(JSON.stringify(args))}">${h(label)}</button>`;

const when = (id?: string | null) => {
  const m = id ? /^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})/.exec(id) : null;
  return m ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}` : '—';
};

const ageH = (id: string | undefined, now: number) => {
  const m = id ? /^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})/.exec(id) : null;
  return m ? (now - Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6])) / 3_600_000 : undefined;
};

export function renderCenterBody(m: CenterModel, now = Date.now()): string {
  const rows: string[] = [];
  let total = 0;
  let warn = 0;
  for (const srv of m.servers) {
    if (srv.error) {
      rows.push(`<tr><td>${h(srv.name)}</td><td colspan="6" class="st-warn">${h(srv.error)}</td></tr>`);
      continue;
    }
    for (const x of srv.sites) {
      if (x.s.state === 'removed' || x.s.site.endsWith('.baron-drill.local')) {
        continue;
      }
      total++;
      const newest = x.backups?.backups[0];
      const os = srv.offsite?.configured ? srv.offsite.sites.find((y) => y.site === x.s.site) : undefined;
      const problems = [x.error, backupProblem(x.backups), !x.backups?.schedule ? 'no daily schedule' : undefined, offsiteProblem(os),
        srv.offsite && !srv.offsite.configured ? 'no offsite copy (server not connected to a backup server)' : undefined,
        (ageH(newest?.id, now) ?? Infinity) > 48 ? 'newest backup older than 48 h' : undefined].filter((y): y is string => !!y);
      if (problems.length) {
        warn++;
      }
      const a = { serverId: srv.id, site: x.s.site };
      rows.push(`<tr>
<td>${h(srv.name)}</td><td>${h(x.s.site)}</td>
<td>${newest ? `${h(when(newest.id))} <span class="muted">${h(newest.kind)}</span>` : '<span class="st-warn">none</span>'}${x.backups ? ` <span class="muted">(${x.backups.backups.length})</span>` : ''}</td>
<td>${x.backups?.schedule ? `daily ${h(x.backups.schedule.hour)}:00` : '<span class="st-warn">off</span>'}</td>
<td>${os ? `${os.lastSent ? h(when(os.lastSent.id)) : '—'}${os.pending.length ? ` <span class="st-warn">${os.pending.length} pending</span>` : ''}` : srv.offsite?.configured ? '—' : '<span class="muted">not enabled</span>'}</td>
<td>${problems.length ? `<span class="st-warn">⚠ ${problems.map(h).join('<br>⚠ ')}</span>` : '<span class="st-ok">✔ protected</span>'}</td>
<td>${btn('Backup Now', 'baron.backups.now', a)}${srv.offsite?.configured ? btn('Send Offsite', 'baron.offsite.push', a) : btn('Enable Offsite…', 'baron.offsite.enable', { serverId: srv.id })}${newest ? btn('Restore Drill', 'baron.backups.drill', a) : ''}${btn('Backups…', 'baron.backups.show', a)}</td>
</tr>`);
    }
  }
  const vaults = m.vaults.map((v) => {
    if (v.error || !v.status) {
      return `<div class="card"><div class="card-head"><h2>${h(v.name)}</h2></div><p class="st-warn">${h(v.error ?? 'not connected')}</p></div>`;
    }
    if (!v.status.prepared) {
      return `<div class="card"><div class="card-head"><h2>${h(v.name)}</h2></div><p>Not prepared yet. ${btn('Prepare Backup Server…', 'baron.vault.prepare', { serverId: v.id }, true)}</p></div>`;
    }
    const used = (v.status.total ?? 0) - (v.status.free ?? 0);
    const pct = v.status.total ? Math.round((100 * used) / v.status.total) : 0;
    const copies = v.copies.map((c) => {
      const sites = [...new Set(c.backups.map((b) => b.site))];
      return sites.map((site) => {
        const list = c.backups.filter((b) => b.site === site);
        const a = { vaultId: v.id, sourceId: c.sourceId, site };
        return `<tr><td>${h(c.name)}</td><td>${h(site)}</td><td>${list.length}</td><td>${h(when(list[0]?.backup))}</td><td>${h(bytes(list.reduce((n, b) => n + b.size, 0)))}</td>
<td>${btn('Restore…', 'baron.offsite.restore', a, true)}${btn('Verify…', 'baron.offsite.verify', a)}${list.some((b) => b.hasProfile) ? btn('Recreate Profile…', 'baron.offsite.recreateProfile', a) : ''}</td></tr>`;
      }).join('');
    }).join('');
    return `<div class="card">
<div class="card-head"><h2>${h(v.name)}</h2><span class="badge">backup server</span></div>
<p>${h(bytes(v.status.free ?? 0))} free of ${h(bytes(v.status.total ?? 0))} <span class="${pct > 85 ? 'st-warn' : 'muted'}">(${pct}% used)</span> · keeps the newest of the last ${v.status.retention?.daily ?? 30} days + ${v.status.retention?.monthly ?? 12} months per site</p>
${v.hasKey ? '' : `<p class="st-warn">⚠ The backup key is not on this computer: offsite copies cannot be restored from here. ${btn('Enter Backup Key…', 'baron.vault.enterKey', { serverId: v.id })}</p>`}
${copies ? `<table><thead><tr><th>From server</th><th>Site</th><th>Copies</th><th>Newest</th><th>Size</th><th></th></tr></thead><tbody>${copies}</tbody></table>` : '<p class="muted">No offsite copies yet.</p>'}
</div>`;
  });
  return `<header><h1>Backup Center</h1><span class="muted">updated ${h(new Date(m.generatedAt).toLocaleString())}</span></header>
<div class="toolbar">${btn('Refresh', 'baron.backupCenter.refresh', {}, true)}</div>
<div class="verdict ${warn ? 'warn' : total ? 'pass' : ''}">${total ? (warn ? `${warn} of ${total} site(s) need attention.` : `All ${total} site(s) have a recent backup${m.vaults.length ? ' and an offsite copy' : ''}.`) : 'No site found on the connected servers.'}</div>
<h2>Sites</h2>
${rows.length ? `<table><thead><tr><th>Server</th><th>Site</th><th>Newest backup</th><th>Schedule</th><th>Newest offsite copy</th><th>Status</th><th></th></tr></thead><tbody>${rows.join('')}</tbody></table>` : '<p class="muted">Connect a server with sites to see its backups.</p>'}
<h2>Backup servers</h2>
${vaults.length ? vaults.join('') : `<p class="muted">No backup server yet. Add a server (Ubuntu, in another place than your site servers), then ${btn('Prepare Backup Server…', 'baron.vault.prepare', {})}.</p>`}`;
}

export function renderCenterPage(cspSource: string, nonce: string, styleHref: string, body: string): string {
  const csp = [`default-src 'none'`, `style-src ${cspSource}`, `img-src ${cspSource}`, `font-src ${cspSource}`, `script-src 'nonce-${nonce}'`].join('; ');
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<link rel="stylesheet" href="${h(styleHref)}">
<title>Backup Center</title>
</head>
<body>
<p id="status" class="muted" hidden>Refreshing… reading the servers (the table below is the previous reading).</p>
<div id="root">${body}</div>
<script nonce="${nonce}">
const vscode = acquireVsCodeApi();
document.addEventListener('click', function (e) {
  const b = e.target && e.target.closest ? e.target.closest('button[data-cmd]') : null;
  if (!b) { return; }
  let args = {};
  try { args = JSON.parse(b.getAttribute('data-args') || '{}'); } catch (_) { args = {}; }
  vscode.postMessage({ type: 'run', cmd: b.getAttribute('data-cmd'), args: args });
});
window.addEventListener('message', function (e) {
  if (e.data && e.data.type === 'loading') { document.getElementById('status').hidden = false; }
  if (e.data && e.data.type === 'body' && typeof e.data.html === 'string') { document.getElementById('status').hidden = true; document.getElementById('root').innerHTML = e.data.html; }
});
</script>
</body>
</html>`;
}
