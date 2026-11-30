import { ServerRecord } from '../../core/model/server';

/**
 * Pure HTML renderer for the dashboard (testable without VS Code).
 * Security: no scripts at all; CSP allows only the extension's own stylesheet; every value is HTML-escaped.
 */
export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export interface DashboardModel {
  servers: ServerRecord[];
  activeServerId?: string;
  focusServerId?: string;
  version: string;
  /** Connection state label per server id (e.g. "connected", "error: …"). */
  conn?: Record<string, string>;
  /** Last preflight summary per server id. */
  preflight?: Record<string, { pass: number; warn: number; fail: number; collectedAt: string }>;
}

/** 1.1.4: servers cloned from one machine share its SSH host key — the key then no longer tells them apart. */
function sameKeys(servers: ServerRecord[]): string {
  const by = new Map<string, string[]>();
  for (const s of servers) {
    if (s.hostKey?.sha256) {
      by.set(s.hostKey.sha256, [...(by.get(s.hostKey.sha256) ?? []), s.name]);
    }
  }
  return [...by.values()].filter((n) => n.length > 1).map((n) =>
    `<p class="notice st-warn">⚠ ${n.map(escapeHtml).join(', ')} have the SAME host key (probably cloned from one machine), so it cannot tell them apart. On each: <code>sudo rm /etc/ssh/ssh_host_* &amp;&amp; sudo ssh-keygen -A &amp;&amp; sudo systemctl restart ssh</code>, then Verify Host Key again (and Enable Offsite Backups again if it is the backup server).</p>`).join('\n');
}

export function renderDashboardHtml(model: DashboardModel, cspSource: string, styleHref: string): string {
  const csp = [`default-src 'none'`, `style-src ${cspSource}`, `img-src ${cspSource}`, `font-src ${cspSource}`].join('; ');
  const servers = [...model.servers].sort((a, b) => a.name.localeCompare(b.name));
  const counts = {
    total: servers.length,
    production: servers.filter((s) => s.environment === 'production').length,
    verified: servers.filter((s) => s.hostKey).length,
    connected: servers.filter((s) => model.conn?.[s.id]?.startsWith('connected')).length,
  };

  const cards = servers.length
    ? servers.map((s) => serverCard(s, s.id === model.activeServerId, s.id === model.focusServerId, model.conn?.[s.id], model.preflight?.[s.id])).join('\n')
    : `<div class="empty"><p>No servers registered.</p><p class="muted">Use <strong>Baron: Add Server</strong> from the Servers view or the Command Palette.</p></div>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="${csp.replace(/"/g, '')}">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<link rel="stylesheet" href="${escapeHtml(styleHref)}">
<title>Baron Dashboard</title>
</head>
<body>
<header>
  <h1>Baron Server Manager</h1>
  <span class="muted">v${escapeHtml(model.version)}</span>
</header>
<section class="stats" aria-label="Summary">
  ${stat('Servers', counts.total)}
  ${stat('Production', counts.production)}
  ${stat('Host keys verified', counts.verified)}
  ${stat('Connected', counts.connected)}
</section>
<p class="notice">Baron connects over SSH only to servers with a verified host key. Every change on a server asks for your confirmation first.</p>
${sameKeys(servers)}
<section class="grid" aria-label="Servers">
${cards}
</section>
</body>
</html>`;
}

function stat(label: string, value: number): string {
  return `<div class="stat"><div class="stat-value">${value}</div><div class="stat-label">${escapeHtml(label)}</div></div>`;
}

function serverCard(
  s: ServerRecord,
  active: boolean,
  focus: boolean,
  conn: string | undefined,
  pf: { pass: number; warn: number; fail: number; collectedAt: string } | undefined,
): string {
  const classes = ['card', `env-${s.environment}`, active ? 'active' : '', focus ? 'focus' : ''].filter(Boolean).join(' ');
  const rows: [string, string][] = [
    ['Endpoint', `${s.username}@${s.host}:${s.port}`],
    ['Environment', s.environment + (s.testTarget ? ' · test target' : '')],
    ['Host key', s.hostKey ? `${s.hostKey.algorithm} ${s.hostKey.sha256}` : 'not verified'],
    ['Connection', conn ?? 'not connected'],
    ['Preflight', pf ? `${pf.pass} pass · ${pf.warn} warn · ${pf.fail} fail (${new Date(pf.collectedAt).toLocaleString()})` : 'not run'],
  ];
  if (s.tags.length) {
    rows.push(['Tags', s.tags.join(', ')]);
  }
  return `<article class="${classes}">
  <div class="card-head"><h2>${escapeHtml(s.name)}</h2>${active ? '<span class="badge">active</span>' : ''}<span class="badge env">${escapeHtml(s.environment)}</span></div>
  <dl>${rows.map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`).join('')}</dl>
</article>`;
}
