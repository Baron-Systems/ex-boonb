import { Alert, ContainerStats, duration, gib, History, memUsedPercent, MonitorSnapshot, siteUsage } from '../../monitor/model';
import { escapeHtml } from './dashboardHtml';

/**
 * Phase 8 monitoring panel: pure renderers (testable without VS Code). The page's only script receives a rendered body
 * from the extension and swaps it in (so scrolling survives a refresh); it sends nothing back. Every value is escaped.
 */
export interface MonitorModel {
  serverName: string;
  snapshot?: MonitorSnapshot;
  history?: History;
  alerts: Alert[];
  error?: string;
  intervalSec: number;
  /** Not connected / helper not verified: why there is nothing to show. */
  unavailable?: string;
}

export function renderMonitorPage(cspSource: string, nonce: string, styleHref: string, title: string, body: string): string {
  const csp = [`default-src 'none'`, `style-src ${cspSource}`, `img-src ${cspSource}`, `font-src ${cspSource}`, `script-src 'nonce-${nonce}'`].join('; ');
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<link rel="stylesheet" href="${escapeHtml(styleHref)}">
<title>${escapeHtml(title)}</title>
</head>
<body>
<div id="root">${body}</div>
<script nonce="${nonce}">
window.addEventListener('message', function (e) {
  if (e.data && e.data.type === 'body' && typeof e.data.html === 'string') { document.getElementById('root').innerHTML = e.data.html; }
});
</script>
</body>
</html>`;
}

function pct(n: number | null | undefined): string {
  return n === null || n === undefined ? '—' : `${n.toFixed(1)}%`;
}

function level(p: number, warn: number, err: number): string {
  return p >= err ? 'fail' : p >= warn ? 'warn' : 'pass';
}

/** Inline SVG sparkline (0–100 scale unless max given); colours from the theme through CSS classes. */
export function sparkline(values: number[], max = 100, w = 160, h = 32): string {
  if (values.length < 2) {
    return `<svg class="spark" width="${w}" height="${h}" aria-hidden="true"></svg>`;
  }
  const top = Math.max(max, ...values, 1);
  const step = w / (values.length - 1);
  const pts = values.map((v, i) => `${(i * step).toFixed(1)},${(h - 1 - (Math.max(0, v) / top) * (h - 2)).toFixed(1)}`).join(' ');
  return `<svg class="spark" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true"><polyline points="${pts}"/></svg>`;
}

function bar(p: number, cls: string): string {
  const v = Math.max(0, Math.min(100, p));
  // SVG attributes, not inline CSS: the page's CSP allows no inline styles
  return `<svg class="bar ${cls}" width="100%" height="6" viewBox="0 0 100 6" preserveAspectRatio="none" role="img" aria-label="${v.toFixed(0)}%"><rect class="track" width="100" height="6"/><rect class="fill" width="${v.toFixed(1)}" height="6"/></svg>`;
}

export function renderMonitorBody(m: MonitorModel): string {
  const head = `<header><h1>Monitoring · ${escapeHtml(m.serverName)}</h1><span class="muted">${
    m.snapshot ? `updated ${escapeHtml(new Date(m.snapshot.at).toLocaleTimeString())} · every ${m.intervalSec}s while open` : ''
  }</span></header>`;
  if (m.unavailable) {
    return `${head}<p class="notice">${escapeHtml(m.unavailable)}</p>`;
  }
  const err = m.error ? `<p class="verdict fail">${escapeHtml(m.error)}</p>` : '';
  if (!m.snapshot) {
    return `${head}${err}<p class="muted">Reading the first snapshot…</p>`;
  }
  const s = m.snapshot;
  const h = s.host;
  const mem = memUsedPercent(h);
  const swap = h.swapTotal ? Math.round((1000 * (h.swapTotal - h.swapFree)) / h.swapTotal) / 10 : 0;
  const alerts = m.alerts.length
    ? `<section class="alerts" aria-label="Alerts">${m.alerts
        .map((a) => `<div class="verdict ${a.level === 'error' ? 'fail' : 'warn'}">${a.level === 'error' ? '✖' : '⚠'} ${escapeHtml(a.message)}</div>`)
        .join('')}</section>`
    : `<p class="verdict pass">✔ No alerts</p>`;
  const host = `<section class="stats" aria-label="Server">
  <div class="stat"><div class="stat-label">CPU (${h.cpus} cores)</div><div class="stat-value">${pct(h.cpuPercent)}</div>${bar(h.cpuPercent, level(h.cpuPercent, 80, 95))}${sparkline(m.history?.host('cpu') ?? [])}<div class="muted">load ${h.load.map((x) => x.toFixed(2)).join(' · ')}</div></div>
  <div class="stat"><div class="stat-label">Memory</div><div class="stat-value">${pct(mem)}</div>${bar(mem, level(mem, 85, 95))}${sparkline(m.history?.host('mem') ?? [])}<div class="muted">${gib(h.memTotal - h.memAvailable)} of ${gib(h.memTotal)} · swap ${h.swapTotal ? `${pct(swap)} of ${gib(h.swapTotal)}` : 'none'}</div></div>
  ${h.disks
    .map(
      (d) => `<div class="stat"><div class="stat-label">Disk ${escapeHtml(d.path)}</div><div class="stat-value">${pct(d.percent)}</div>${bar(d.percent, level(d.percent, 85, 95))}<div class="muted">${gib(d.avail)} free of ${gib(d.total)}</div></div>`,
    )
    .join('')}
  <div class="stat"><div class="stat-label">Uptime</div><div class="stat-value">${escapeHtml(duration(h.uptime))}</div><div class="muted">${s.containers.filter((c) => c.running).length} of ${s.containers.length} containers running</div></div>
</section>`;
  const usage = siteUsage(s);
  const siteRows = s.sites
    .map((site) => {
      const u = usage.get(site.site);
      const memP = u && u.memLimit ? (100 * u.mem) / u.memLimit : 0;
      const backup = site.newestBackup ? new Date(site.newestBackup.at).toLocaleString() : 'none';
      const cert = site.domain ? (site.certificate?.notAfter ? `until ${new Date(site.certificate.notAfter).toISOString().slice(0, 10)}` : 'checking…') : '—';
      return `<tr><td><strong>${escapeHtml(site.site)}</strong><div class="muted">${escapeHtml(`${site.mode} · ${site.tier}`)}</div></td>
<td>${escapeHtml(site.state)}${u ? `<div class="muted">${u.running}/${u.total} running</div>` : ''}</td>
<td>${pct(u?.cpuPercent ?? 0)}${sparkline(m.history?.site(site.site, 'cpu') ?? [], 100, 100, 24)}</td>
<td>${u ? `${gib(u.mem)} / ${gib(u.memLimit)}` : '—'}${u ? bar(memP, level(memP, 85, 95)) : ''}</td>
<td>${u ? `${u.restarts}${u.oomKilled.length ? ` <span class="badge">OOM: ${escapeHtml(u.oomKilled.join(', '))}</span>` : ''}` : '—'}</td>
<td>${escapeHtml(backup)}${site.backupSchedule ? `<div class="muted">daily ${escapeHtml(String(site.backupSchedule.hour))}:00</div>` : '<div class="muted">not scheduled</div>'}</td>
<td>${escapeHtml(cert)}</td></tr>`;
    })
    .join('');
  const sites = s.sites.length
    ? `<h2>Sites</h2><table class="sites"><thead><tr><th>Site</th><th>State</th><th>CPU</th><th>Memory / limit</th><th>Restarts</th><th>Newest backup</th><th>HTTPS</th></tr></thead><tbody>${siteRows}</tbody></table>`
    : '<p class="muted">No sites on this server.</p>';
  const others = s.containers.filter((c) => !c.site);
  const infra = others.length
    ? `<h2>Other containers</h2><table><thead><tr><th>Name</th><th>State</th><th>CPU</th><th>Memory</th><th>Restarts</th></tr></thead><tbody>${others.map(containerRow).join('')}</tbody></table>`
    : '';
  return `${head}${err}${alerts}${host}${sites}${infra}`;
}

function containerRow(c: ContainerStats): string {
  return `<tr><td>${escapeHtml(c.name)}</td><td>${escapeHtml(c.restarting ? 'restarting' : c.state)}${c.oomKilled ? ' <span class="badge">OOM</span>' : ''}</td><td>${pct(c.cpuPercent)}</td><td>${
    c.mem !== null ? gib(c.mem) + (c.memLimit ? ` / ${gib(c.memLimit)}` : '') : '—'
  }</td><td>${c.restartCount}</td></tr>`;
}
