import { detectedDatabases, detectedProxies, detectedRedis } from '../../preflight/evaluate';
import { CheckStatus, PreflightReport } from '../../preflight/types';
import { escapeHtml as e } from './dashboardHtml';

const GB = 1024 ** 3;
const gb = (b?: number) => (b === undefined ? '?' : `${(b / GB).toFixed(1)} GB`);
const ICON: Record<CheckStatus, string> = { pass: '✓', warn: '!', fail: '✗', info: 'i' };

function table(headers: string[], rows: string[][]): string {
  if (!rows.length) {
    return '<p class="muted">None.</p>';
  }
  return `<table><thead><tr>${headers.map((h) => `<th>${e(h)}</th>`).join('')}</tr></thead><tbody>${rows
    .map((r) => `<tr>${r.map((c) => `<td>${e(c)}</td>`).join('')}</tr>`)
    .join('')}</tbody></table>`;
}

function kv(rows: [string, string | undefined][]): string {
  return `<dl>${rows.map(([k, v]) => `<dt>${e(k)}</dt><dd>${e(v ?? '?')}</dd>`).join('')}</dl>`;
}

/** Pure renderer for a preflight report. No scripts; every value escaped. */
export function renderPreflightHtml(r: PreflightReport, cspSource: string, styleHref: string): string {
  const csp = `default-src 'none'; style-src ${cspSource}; img-src ${cspSource}; font-src ${cspSource}`;
  const f = r.facts;
  const d = f.docker;
  const verdict = r.summary.fail ? 'fail' : r.summary.warn ? 'warn' : 'pass';
  const verdictText = r.summary.fail
    ? 'Not ready — at least one check failed.'
    : r.summary.warn
      ? 'Usable with warnings.'
      : 'Ready.';

  const checks = r.checks
    .map(
      (c) => `<tr class="st-${c.status}"><td class="st"><span class="dot ${c.status}" title="${c.status}">${ICON[c.status]}</span></td>` +
        `<td>${e(c.title)}</td><td>${e(c.detail)}${c.hint ? `<div class="hint">${e(c.hint)}</div>` : ''}</td></tr>`,
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<link rel="stylesheet" href="${e(styleHref)}">
<title>Preflight — ${e(r.serverName)}</title>
</head>
<body>
<header>
  <h1>Preflight — ${e(r.serverName)}</h1>
  <span class="muted">${e(new Date(r.collectedAt).toLocaleString())} · ${(r.durationMs / 1000).toFixed(1)}s · read-only inspection, nothing was changed</span>
</header>
<p class="verdict ${verdict}">${e(verdictText)} ${r.summary.pass} pass · ${r.summary.warn} warning · ${r.summary.fail} fail · ${r.summary.info} info</p>

<h2>Checks</h2>
<table class="checks"><tbody>${checks}</tbody></table>

<div class="cols">
<section><h2>System</h2>${kv([
    ['Hostname', f.hostname],
    ['OS', f.os.prettyName],
    ['Kernel', f.kernel],
    ['Architecture', f.arch],
    ['Virtualization', f.virt],
    ['Uptime', f.uptimeSec ? `${(f.uptimeSec / 86400).toFixed(1)} days` : undefined],
    ['Time', f.timesync.ntpSynchronized === undefined ? undefined : `${f.timesync.ntpSynchronized ? 'NTP synchronised' : 'not synchronised'} · ${f.timesync.timezone ?? ''}`],
    ['SSH user', `${f.user.name ?? '?'} (uid ${f.user.uid ?? '?'}) — groups: ${f.user.groups.join(', ')}`],
  ])}</section>
<section><h2>Resources</h2>${kv([
    ['CPU', `${f.cpu.cores ?? '?'} cores${f.cpu.model ? ` — ${f.cpu.model}` : ''}`],
    ['Load (1/5/15)', f.load?.join(' / ')],
    ['Memory', `${gb(f.mem.totalBytes)} total, ${gb(f.mem.availableBytes)} available`],
    ['Swap', `${gb(f.mem.swapTotalBytes)} total, ${gb(f.mem.swapFreeBytes)} free`],
  ])}
${table(['Mount', 'Filesystem', 'Size', 'Free'], f.disks.map((x) => [x.mount, x.filesystem, gb(x.sizeBytes), gb(x.availBytes)]))}
</section>
<section><h2>Docker</h2>${kv([
    ['Installed', d.installed ? `yes (${d.path})` : 'no'],
    ['Engine', d.serverVersion ?? (d.installed ? 'not accessible' : undefined)],
    ['Client', d.clientVersion],
    ['Compose', d.composeVersion ?? (d.composeV1Path ? `legacy v1 only (${d.composeV1Path})` : 'not installed')],
    ['Access', d.accessible ? 'ok' : d.accessError ?? 'n/a'],
    ['Root dir', d.rootDir],
    ['Storage driver', d.storageDriver],
    ['cgroup', d.cgroupVersion],
    ['Rootless', d.rootless === undefined ? undefined : d.rootless ? 'yes' : 'no'],
  ])}</section>
<section><h2>Detected services</h2>${kv([
    ['Reverse proxy', detectedProxies(f).join('; ') || 'none'],
    ['Databases', detectedDatabases(f).join('; ') || 'none'],
    ['Redis', detectedRedis(f).join('; ') || 'none'],
    ['Baron state', f.baronStatePresent ? '/opt/baron/state.json present' : 'not present'],
    ['Existing benches', f.benchConfigs.map((p) => p.replace(/\/sites\/common_site_config\.json$/, '')).join(', ') || 'none'],
  ])}
${table(['Service', 'State'], Object.entries(f.services).map(([k, v]) => [k, v]))}
</section>
</div>

<h2>Listening TCP ports</h2>
${table(['Address', 'Port'], f.listeners.map((l) => [l.address, String(l.port)]))}

<h2>Containers (${d.containers.length})</h2>
${table(['Name', 'Image', 'State', 'Status', 'Ports'], d.containers.map((c) => [c.name, c.image, c.state, c.status, c.ports]))}

<h2>Networks (${d.networks.length})</h2>
${table(['Name', 'Driver', 'Scope', 'Internal'], d.networks.map((n) => [n.name, n.driver, n.scope, n.internal ? 'yes' : 'no']))}

<h2>Volumes (${d.volumes.length})</h2>
${table(['Name', 'Driver'], d.volumes.map((v) => [v.name, v.driver]))}
</body>
</html>`;
}
