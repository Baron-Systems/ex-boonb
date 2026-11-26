import * as assert from 'node:assert/strict';
import { HELPER_SOURCE } from '../../src/helper/helperSource.generated';
import { readSettings } from '../../src/core/config/settings';
import { Alert, ContainerStats, DEFAULT_ALERTS, evaluateAlerts, History, MonitorSnapshot, newAlerts, siteUsage } from '../../src/monitor/model';
import { CATALOG, checkArgs, helperArgv, OP_H_MONITOR, OP_H_SITE_APPLOG, OP_H_SITE_APPLOGS, OP_H_SITE_LOGS } from '../../src/ops/catalog';
import { MonitorService } from '../../src/monitor/MonitorService';
import { renderMonitorBody, renderMonitorPage, sparkline } from '../../src/ui/webview/monitorHtml';

const SITE = 'erp.example.com';
const NOW = Date.parse('2026-11-26T12:00:00Z');
const MiB = 1024 ** 2;

function ctr(service: string, over: Partial<ContainerStats> = {}): ContainerStats {
  return {
    id: service.padEnd(12, '0').slice(0, 12), name: `baron-erp-example-com-${service}-1`, site: SITE, service, role: null, state: 'running', running: true,
    restarting: false, oomKilled: false, exitCode: 0, health: null, startedAt: null, finishedAt: null, restartCount: 0, memLimit: 512 * MiB, cpuPercent: 1, mem: 100 * MiB,
    ...over,
  };
}

function snap(over: Partial<MonitorSnapshot> = {}, site: Partial<MonitorSnapshot['sites'][number]> = {}): MonitorSnapshot {
  return {
    at: '2026-11-26T12:00:00Z',
    host: { cpuPercent: 20, cpus: 4, load: [0.5, 0.4, 0.3], uptime: 90000, memTotal: 8 * 1024 * MiB, memAvailable: 4 * 1024 * MiB, swapTotal: 0, swapFree: 0,
      disks: [{ path: '/', total: 100, used: 50, avail: 50, percent: 50 }] },
    containers: [ctr('backend'), ctr('worker'), ctr('scheduler')],
    sites: [{ site: SITE, state: 'ready', mode: 'economy', tier: 'small', domain: null, lastBackup: null, lastBackupError: null, backupSchedule: null, newestBackup: null,
      createdAt: '2026-11-20T00:00:00Z', ...site }],
    ...over,
  };
}

const keys = (a: Alert[]) => a.map((x) => x.key.split(':')[0]).sort();

suite('8: monitoring', () => {
  test('a healthy server has no alerts; disabled alerts report nothing', () => {
    assert.deepEqual(evaluateAlerts(snap(), DEFAULT_ALERTS, NOW), []);
    const bad = snap({ host: { ...snap().host, disks: [{ path: '/', total: 100, used: 99, avail: 1, percent: 99 }] } });
    assert.deepEqual(evaluateAlerts(bad, { ...DEFAULT_ALERTS, enabled: false }, NOW), []);
  });

  test('disk and memory thresholds (error from 95% disk / 97% memory)', () => {
    const s = snap({ host: { ...snap().host, memAvailable: 0.5 * 1024 * MiB, disks: [{ path: '/', total: 100, used: 90, avail: 10, percent: 90 }, { path: '/var/lib/docker', total: 100, used: 96, avail: 4, percent: 96 }] } });
    const a = evaluateAlerts(s, DEFAULT_ALERTS, NOW);
    assert.deepEqual(a.map((x) => [x.key, x.level]), [['disk:/', 'warning'], ['disk:/var/lib/docker', 'error'], ['memory', 'warning']]);
    assert.equal(evaluateAlerts(s, { ...DEFAULT_ALERTS, diskPercent: 97, memPercent: 95 }, NOW).length, 0);
  });

  test('a crashed service (others running) alerts; a fully stopped site does not', () => {
    const down = snap({ containers: [ctr('backend'), ctr('worker', { running: false, state: 'exited', exitCode: 137 }), ctr('scheduler')] });
    const a = evaluateAlerts(down, DEFAULT_ALERTS, NOW);
    assert.deepEqual(a.map((x) => [x.key, x.level, x.site]), [[`down:${SITE}:worker`, 'error', SITE]]);
    assert.match(a[0].message, /worker not running/);
    const stopped = snap({ containers: [ctr('backend', { running: false }), ctr('worker', { running: false })] });
    assert.deepEqual(evaluateAlerts(stopped, DEFAULT_ALERTS, NOW), [], 'a deliberate stop is not an alert');
    const looping = snap({ containers: [ctr('backend'), ctr('worker', { restarting: true })] });
    assert.deepEqual(keys(evaluateAlerts(looping, DEFAULT_ALERTS, NOW)), ['down']);
  });

  test('OOM kill and restarts since the previous check', () => {
    const prev = snap();
    const now = snap({ containers: [ctr('backend', { restartCount: 2 }), ctr('worker', { oomKilled: true }), ctr('scheduler')] });
    const a = evaluateAlerts(now, DEFAULT_ALERTS, NOW, prev);
    assert.deepEqual(keys(a), ['oom', 'restart']);
    assert.match(a.find((x) => x.key.startsWith('restart'))!.message, /backend restarted 2× since the last check/);
    assert.deepEqual(keys(evaluateAlerts(now, DEFAULT_ALERTS, NOW)), ['oom'], 'no previous snapshot: no restart alert');
  });

  test('failed states, certificates, backups, shared services', () => {
    assert.deepEqual(keys(evaluateAlerts(snap({}, { state: 'update-failed', message: 'migrate failed' }), DEFAULT_ALERTS, NOW)), ['state']);
    const cert = (notAfter: string) => evaluateAlerts(snap({}, { domain: SITE, certificate: { issuer: 'R11', notAfter } }), DEFAULT_ALERTS, NOW);
    assert.deepEqual(cert('2027-02-01T00:00:00Z'), []);
    assert.deepEqual(cert('2026-12-06T12:00:00Z').map((x) => x.level), ['warning']);
    assert.match(cert('2026-12-06T12:00:00Z')[0].message, /expires in 10 days/);
    assert.deepEqual(cert('2026-11-27T00:00:00Z').map((x) => x.level), ['error']);
    assert.match(cert('Nov 20 00:00:00 2026 GMT')[0].message, /EXPIRED/, 'openssl date format');
    const sched = { hour: '02', keepDaily: 7, keepWeekly: 4, timer: 't' };
    assert.deepEqual(keys(evaluateAlerts(snap({}, { backupSchedule: sched, newestBackup: { id: 'x', at: '2026-11-23T02:00:00Z' } }), DEFAULT_ALERTS, NOW)), ['backup-old']);
    assert.deepEqual(evaluateAlerts(snap({}, { backupSchedule: sched, newestBackup: { id: 'x', at: '2026-11-26T02:00:00Z' } }), DEFAULT_ALERTS, NOW), []);
    assert.deepEqual(evaluateAlerts(snap({}, { newestBackup: { id: 'x', at: '2026-01-01T02:00:00Z' } }), DEFAULT_ALERTS, NOW), [], 'no schedule: no age alert');
    const failed = { at: '2026-11-26T02:00:00Z', message: 'not enough free disk', kind: 'scheduled' };
    assert.deepEqual(keys(evaluateAlerts(snap({}, { lastBackupError: failed, lastBackup: { id: 'a', at: '2026-11-25T02:00:00Z', kind: 'scheduled' } }), DEFAULT_ALERTS, NOW)), ['backup-failed']);
    assert.deepEqual(evaluateAlerts(snap({}, { lastBackupError: failed, lastBackup: { id: 'a', at: '2026-11-26T03:00:00Z', kind: 'manual' } }), DEFAULT_ALERTS, NOW), [], 'a later success clears it');
    const db = { ...ctr('db'), name: 'baron-mariadb', site: null, service: 'db', role: 'shared-mariadb', running: false };
    const proxy = { ...ctr('caddy'), name: 'baron-proxy', site: null, service: 'caddy', running: false };
    assert.deepEqual(keys(evaluateAlerts(snap({ containers: [...snap().containers, db, proxy] }, { domain: SITE }), DEFAULT_ALERTS, NOW)), ['proxy', 'shared-db']);
  });

  test('notifications only for new alert keys; usage sums per site; history keeps 30 minutes', () => {
    const a: Alert = { key: 'memory', level: 'warning', message: 'm' };
    const b: Alert = { key: 'disk:/', level: 'warning', message: 'd' };
    assert.deepEqual(newAlerts([a, b], [a]), [b]);
    assert.deepEqual(newAlerts([a], [a, b]), []);
    const u = siteUsage(snap()).get(SITE)!;
    assert.deepEqual([u.running, u.total, u.mem, u.memLimit, u.cpuPercent], [3, 3, 300 * MiB, 1536 * MiB, 3]);
    const h = new History(30 * 60_000);
    for (let i = 0; i < 50; i++) {
      h.add(snap(), NOW + i * 60_000);
    }
    assert.equal(h.size, 31);
    assert.equal(h.site(SITE, 'mem').length, 31);
  });

  test('settings: alert thresholds and panel interval are validated', () => {
    const s = readSettings((k) => ({ 'alerts.diskPercent': 70, 'alerts.memPercent': 5, 'alerts.enabled': false, 'monitor.dashboardSec': 2 } as Record<string, unknown>)[k] as never);
    assert.deepEqual(s.alerts, { enabled: false, diskPercent: 70, memPercent: 90, certDays: 14, backupHours: 48 });
    assert.equal(s.dashboardSec, 10);
    assert.equal(readSettings(() => undefined).alerts.enabled, true);
  });

  test('panel: escaped values, theme-only colours, a nonce script and no inline styles', () => {
    const evil = snap({}, { site: '<img src=x onerror=alert(1)>' });
    const body = renderMonitorBody({ serverName: 'vm<1>', snapshot: evil, alerts: [{ key: 'k', level: 'error', message: '<script>x</script>' }], intervalSec: 10 });
    assert.doesNotMatch(body, /<img|<script>x/);
    assert.match(body, /&lt;script&gt;x&lt;\/script&gt;/);
    assert.match(body, /vm&lt;1&gt;/);
    assert.doesNotMatch(body, /style=/, 'the CSP allows no inline styles');
    const page = renderMonitorPage('vscode-resource:', 'abc123', 'x.css', 'Monitor', body);
    assert.match(page, /script-src 'nonce-abc123'/);
    assert.equal([...page.matchAll(/<script/g)].length, 1);
    assert.doesNotMatch(page, /postMessage|acquireVsCodeApi/, 'the page sends nothing back');
    assert.match(renderMonitorBody({ serverName: 's', alerts: [], intervalSec: 10, unavailable: 'Not connected' }), /Not connected/);
    assert.match(sparkline([0, 50, 100]), /<polyline points="0\.0,31\.0 80\.0,16\.0 160\.0,1\.0"\/>/);
  });

  test('ops: read-only, validated, helper argv', () => {
    for (const o of [OP_H_MONITOR, OP_H_SITE_LOGS, OP_H_SITE_APPLOGS, OP_H_SITE_APPLOG]) {
      assert.equal(o.risk, 'read', o.id);
      assert.equal(CATALOG.get(o.id), o);
    }
    assert.deepEqual(helperArgv(OP_H_MONITOR.helper!, ['1']), ['--certs']);
    assert.deepEqual(helperArgv(OP_H_MONITOR.helper!, ['0']), []);
    assert.deepEqual(helperArgv(OP_H_SITE_LOGS.helper!, [SITE, '200', 'worker', '1h', '1']), [SITE, '200', '--service', 'worker', '--since', '1h', '--follow']);
    assert.deepEqual(helperArgv(OP_H_SITE_LOGS.helper!, [SITE, '200', '', '', '0']), [SITE, '200']);
    assert.deepEqual(helperArgv(OP_H_SITE_APPLOG.helper!, [SITE, 'bench/frappe.log', '2000']), [SITE, '--file', 'bench/frappe.log', '--lines', '2000']);
    assert.equal(checkArgs(OP_H_SITE_LOGS, [SITE, '200', '', '', '0']), undefined);
    for (const bad of [[SITE, 'all', '', '', '0'], [SITE, '100000', '', '', '0'], [SITE, '10', 'baron-proxy', '', '0'], [SITE, '10', '', '1h;id', '0']]) {
      assert.ok(checkArgs(OP_H_SITE_LOGS, bad), bad.join(' '));
    }
    for (const bad of ['../../etc/shadow', 'bench/../x.log', 'bench/frappe.txt', 'other/frappe.log', 'bench/.log']) {
      assert.ok(checkArgs(OP_H_SITE_APPLOG, [SITE, bad, '10']), bad);
    }
    assert.equal(checkArgs(OP_H_SITE_APPLOG, [SITE, 'site/scheduler.log.1', '10']), undefined);
  });

  test('helper: monitoring verbs are read-only, links are never followed, no environment values', () => {
    assert.match(HELPER_SOURCE, /"monitor": \("read", \[\], \{"--certs": None\}\)/);
    assert.match(HELPER_SOURCE, /"site-logs": \("read", \["site", "lines"\]/);
    assert.match(HELPER_SOURCE, /"site-applog": \("read", \["site"\]/);
    const ap = /def _open_dir[\s\S]*?\ndef _applog_dirs/.exec(HELPER_SOURCE)![0];
    assert.match(ap, /O_NOFOLLOW/);
    const ctrs = /def _containers[\s\S]*?\ndef _newest_backup/.exec(HELPER_SOURCE)![0];
    assert.doesNotMatch(ctrs, /"Env"|Env\b/, 'the snapshot never carries container environment values');
  });

  test('refresh: concurrent calls share one snapshot; fresh waits and takes a newer one', async () => {
    let calls = 0;
    let release: () => void = () => undefined;
    const conn = {
      state: () => ({ state: 'connected' }),
      run: async () => {
        calls++;
        const n = calls;
        if (n === 1) {
          await new Promise<void>((r) => (release = r));
        }
        return { code: 0, stdout: JSON.stringify({ ok: true, ...snap(), at: `2026-11-26T12:00:0${n}Z` }) + '\n', stderr: '' };
      },
    };
    const logger = { warn: () => undefined } as never;
    const m = new MonitorService({ get: () => ({ name: 's' }), list: () => [] } as never, conn as never, {} as never, logger, () => DEFAULT_ALERTS, () => undefined);
    const a = m.refresh('x');
    const b = m.refresh('x');
    const c = m.refresh('x', true);
    release();
    const [ra, rb, rc] = await Promise.all([a, b, c]);
    assert.equal(ra.at, rb.at, 'coalesced');
    assert.equal(calls, 2);
    assert.notEqual(rc.at, ra.at, 'fresh is newer than the snapshot in flight');
    assert.equal(m.latest('x')!.at, rc.at);
  });
});
