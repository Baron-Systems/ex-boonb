import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import type { SiteRecord } from '../../src/sites/model';
import { ScriptedPrompter } from './scripted';

/**
 * Phase 8 on a REAL VM (opt-in: npm run test:vm8; reset baron-test-build first). One frappe-only image, one Economy
 * site. The monitoring snapshot against the server's own figures, the panel, alerts for a crashed service, a restart
 * and a nearly full disk (and their clearing), site logs (all services, one service live) and Frappe log files
 * (links inside the container's volume are never followed).
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-server-manager';
const REPO = path.resolve(__dirname, '../../..');
const SCRIPT = path.join(REPO, 'test/vm/baron-vms.sh');
const VMNAME = 'baron-test-build';
const SITE = 'mon.example.com';
const SLUG = 'mon-example-com';
const PW = 'Baron-Admin-8-Secret!';

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
function vmsh(cmd: string, timeout = 900_000, input?: string): string {
  return execFileSync(SCRIPT, ['ssh', VMNAME, cmd], { input, encoding: 'utf8', timeout, maxBuffer: 256 * 1024 * 1024 });
}
async function until<T>(f: () => Promise<T | undefined | false>, ms: number, what: string, every = 3000): Promise<T> {
  const start = Date.now();
  for (;;) {
    try {
      const v = await f();
      if (v) {
        return v;
      }
    } catch {
      /* retry */
    }
    if (Date.now() - start > ms) {
      throw new Error(`timed out after ${ms}ms waiting for ${what}`);
    }
    await new Promise((r) => setTimeout(r, every));
  }
}

(VM ? suite : suite.skip)('Phase 8 on a REAL VM: monitoring, alerts and logs', function () {
  this.timeout(3_600_000);
  let api: BaronApi;
  let sid = '';
  const notes: string[] = [];
  const IP = process.env.BARON_VM_BUILD_IP!;
  const FP = process.env.BARON_VM_BUILD_FP!;
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const root = (cmd: string, timeout?: number) => vmsh(`echo '${pw()}' | sudo -S -p '' bash -c ${shq(cmd)}`, timeout);
  const ctr = (svc: string) => `baron-${SLUG}-${svc}-1`;
  const keys = () => api.monitor.alerts(sid).map((a) => a.key);

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    for (const a of api.apps.list()) {
      await api.apps.remove(a.id);
    }
    try {
      root('systemctl start apt-daily.service apt-daily-upgrade.service', 1_800_000);
    } catch {
      /* the session may drop when dbus/ssh restart */
    }
    await until(async () => root("pgrep -fc '[/]usr/bin/unattended-upgrade|[a]pt.systemd.daily|[/]usr/bin/dpkg|[a]pt-get' || true", 30_000).trim() === '0'
      && root('systemctl is-active apt-daily.service apt-daily-upgrade.service | grep -cx -e active -e activating || true', 30_000).trim() === '0'
      && root('docker info --format ok', 30_000).trim() === 'ok', 1_800_000, 'automatic updates finished and Docker up', 10_000);
    sid = (await api.store.add({ name: 'VM Build', host: IP, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!, useAgent: false, environment: 'test', testTarget: true, tags: ['vm'] })).id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, FP]));
    await vscode.commands.executeCommand('baron.verifyHostKey', sid);
    api.setPrompter(new ScriptedPrompter([{ pick: 'password' }, pw(), true]));
    await vscode.commands.executeCommand('baron.server.prepare', sid);
    api.setPrompter(new ScriptedPrompter([pw(), true, 'VM Build']));
    await vscode.commands.executeCommand('baron.helper.install', sid);
    assert.equal(api.helper.get(sid)!.state, 'helper-verified');
    api.setPrompter(new ScriptedPrompter(['mon8', { pick: 'head' }, { pickMany: [] }, true]));
    await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
    const h = (await api.profiles.list(sid)).find((p) => p.id === 'p-mon8')!.latest!.hash.slice(0, 12);
    api.setPrompter(new ScriptedPrompter([true]));
    assert.equal(((await vscode.commands.executeCommand('baron.profiles.buildImage', { serverId: sid, profileId: 'p-mon8' })) as { state: string }).state, 'done');
    api.setPrompter(new ScriptedPrompter([SITE, { pick: 'economy' }, { pick: 'small' }, PW, PW, true]));
    const st = (await vscode.commands.executeCommand('baron.sites.new', { serverId: sid, hash12: h })) as SiteRecord;
    assert.equal(st?.state, 'ready', JSON.stringify(st));
    notes.push(`setup: frappe-only image ${h}; site ${SITE} (Economy, Small)`);
  });

  suiteTeardown(async () => {
    try {
      root('rm -f /var/lib/baron-vm8-fill');
    } catch {
      /* best effort */
    }
    api?.setPrompter(undefined);
    await api?.connections.disconnectAll();
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    await fs.writeFile(path.join(REPO, 'test/vm/last-run-notes-8.txt'), notes.join('\n\n') + '\n');
  });

  test('1 snapshot matches the server; the panel shows it; a healthy server has no alerts', async () => {
    const t0 = Date.now();
    const s = await api.monitor.refresh(sid, true);
    const ms = Date.now() - t0;
    assert.equal(s.host.cpus, Number(root('nproc').trim()));
    const memKb = Number(/MemTotal:\s+(\d+)/.exec(root('cat /proc/meminfo'))![1]);
    assert.equal(s.host.memTotal, memKb * 1024);
    const df = root("df -B1 --output=size,avail / | tail -1").trim().split(/\s+/).map(Number);
    assert.equal(s.host.disks[0].path, '/');
    assert.equal(s.host.disks[0].total, df[0]);
    assert.ok(Math.abs(s.host.disks[0].avail - df[1]) < 512 * 1024 ** 2, 'free space as df reports it');
    assert.ok(s.host.cpuPercent >= 0 && s.host.cpuPercent <= 100);
    const mine = s.containers.filter((c) => c.site === SITE);
    assert.deepEqual(mine.map((c) => c.service).sort(), ['backend', 'frontend', 'redis-cache', 'redis-queue', 'scheduler', 'websocket', 'worker']);
    assert.ok(mine.every((c) => c.running && c.mem! > 0), 'docker stats for every service');
    assert.equal(mine.find((c) => c.service === 'backend')!.memLimit, 768 * 1024 ** 2, 'tier limits from the compose file');
    assert.ok(s.containers.some((c) => c.name === 'baron-mariadb' && c.running));
    assert.doesNotMatch(JSON.stringify(s), /MARIADB_ROOT_PASSWORD=|db_password|Baron-Admin/, 'no secrets in the snapshot');
    assert.deepEqual(keys(), [], JSON.stringify(api.monitor.alerts(sid)));
    await vscode.commands.executeCommand('baron.monitor.open', { serverId: sid });
    const body = await until(async () => { const b = api.monitorPanel(sid)?.body; return b?.includes(SITE) && b.includes('No alerts') && b; }, 60_000, 'panel body');
    assert.match(body, /Memory \/ limit/);
    assert.equal(api.alertStatus.text, '', 'no alerts: nothing in the status bar');
    notes.push(`1 monitor call ${ms} ms; ${s.host.cpus} CPU, ${(s.host.memTotal / 1024 ** 3).toFixed(1)} GiB RAM, disk / ${s.host.disks[0].percent}%; ${s.containers.length} containers; site services ${mine.length}/7 with stats; panel rendered; no alerts`);
  });

  test('2 a crashed worker raises an alert (tree, status bar), a restart is noticed, both clear', async () => {
    root(`docker stop ${ctr('worker')}`);
    await api.monitor.refresh(sid, true);
    assert.deepEqual(keys(), [`down:${SITE}:worker`]);
    assert.match(api.alertStatus.text, /Baron: 1 alert/);
    const srv = (await api.tree.getChildren(undefined)).find((n) => n.type === 'server')!;
    const sec = (await api.tree.getChildren(srv)).find((n) => n.type === 'section' && n.kind === 'sites')!;
    const node = (await api.tree.getChildren(sec)).find((n) => n.type === 'site' && n.s.site === SITE)!;
    assert.match(String(node.toTreeItem().description), /^⚠/);
    root(`docker start ${ctr('worker')}`);
    await api.monitor.refresh(sid, true);
    assert.deepEqual(keys(), []);
    const before = (await api.monitor.refresh(sid, true)).containers.find((c) => c.name === ctr('scheduler'))!.restartCount;
    root(`kill -9 $(docker inspect -f '{{.State.Pid}}' ${ctr('scheduler')})`);
    await until(async () => root(`docker inspect -f '{{.RestartCount}} {{.State.Running}}' ${ctr('scheduler')}`).trim() === `${before + 1} true`, 120_000, 'restart policy');
    await api.monitor.refresh(sid, true);
    assert.deepEqual(keys(), [`restart:${ctr('scheduler')}:${before + 1}`]);
    await api.monitor.refresh(sid, true);
    assert.deepEqual(keys(), [], 'reported once; the next check is clean');
    notes.push(`2 worker stopped → down alert (status bar "${'1 alert'}", site node ⚠) → started → cleared; scheduler killed -9 → restart ${before}→${before + 1} alert → cleared`);
  });

  test('3 a nearly full disk raises an alert; freeing it clears the alert', async () => {
    const d = (await api.monitor.refresh(sid, true)).host.disks[0];
    const target = Math.ceil(d.total * 0.9) - d.used; // ~90% (limit 85%), several GiB still free
    assert.ok(target > 0, `disk already at ${d.percent}%`);
    root(`fallocate -l ${target} /var/lib/baron-vm8-fill`);
    try {
      const s = await api.monitor.refresh(sid, true);
      const a = api.monitor.alerts(sid).find((x) => x.key === 'disk:/');
      assert.ok(a, JSON.stringify(api.monitor.alerts(sid)));
      assert.equal(a.level, 'warning');
      notes.push(`3 disk filled to ${s.host.disks[0].percent}% → "${a.message}"`);
    } finally {
      root('rm -f /var/lib/baron-vm8-fill');
    }
    await api.monitor.refresh(sid, true);
    assert.deepEqual(keys(), []);
  });

  test('4 site logs: all services, one service followed live', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    const all = vscode.Uri.parse((await vscode.commands.executeCommand('baron.sites.logs', { serverId: sid, site: SITE, service: '', lines: '500', since: '', follow: false })) as string);
    await until(async () => api.logs.stateOf(all) === 'finished', 120_000, 'logs complete');
    const text = api.logs.text(all);
    const seen = [...new Set([...text.matchAll(/^(\S+)-1\s+\|/gm)].map((m) => m[1]))].sort();
    for (const svc of ['backend', 'worker', 'frontend']) {
      assert.ok(seen.includes(svc), `${svc} in ${seen.join(',')}`); // the scheduler prints nothing while idle
    }
    const live = vscode.Uri.parse((await vscode.commands.executeCommand('baron.sites.logs', { serverId: sid, site: SITE, service: 'frontend', lines: '10', since: '', follow: true })) as string);
    await new Promise((r) => setTimeout(r, 3000));
    const port = (await api.sites.list(sid)).find((s) => s.site === SITE)!.port;
    root(`curl -s -o /dev/null http://127.0.0.1:${port}/api/method/ping?vm8-marker=1`);
    await until(async () => api.logs.text(live).includes('vm8-marker'), 60_000, 'live access log line');
    assert.doesNotMatch(api.logs.text(live), /backend-1\s+\|/, 'one service only');
    await vscode.commands.executeCommand('baron.logs.stop', live);
    await until(async () => api.logs.stateOf(live) === 'stopped', 15_000, 'stopped');
    assert.equal(root("pgrep -fc '[d]ocker compose .* logs' || true").trim(), '0', 'the follow ended on the server too');
    notes.push(`4 all services: ${text.split('\n').length} lines from ${seen.join(', ')}; live frontend got the request; stop ended the server process`);
  });

  test('5 Frappe log files: listed and read; a link planted in the volume is never followed', async () => {
    root(`docker exec ${ctr('backend')} sh -c 'echo hello-vm8-applog >> /home/frappe/frappe-bench/logs/vm8test.log && ln -sf /etc/shadow /home/frappe/frappe-bench/logs/evil.log'`);
    const files = await api.sites.appLogFiles(sid, SITE);
    assert.ok(files.some((f) => f.file === 'bench/vm8test.log'), JSON.stringify(files));
    assert.ok(!files.some((f) => f.file === 'bench/evil.log'), 'links are not listed');
    api.setPrompter(new ScriptedPrompter([]));
    const uri = vscode.Uri.parse((await vscode.commands.executeCommand('baron.sites.frappeLogs', { serverId: sid, site: SITE, file: 'bench/vm8test.log' })) as string);
    await until(async () => api.logs.stateOf(uri) === 'finished', 60_000, 'read');
    assert.match(api.logs.text(uri), /hello-vm8-applog/);
    const evil = vscode.Uri.parse((await vscode.commands.executeCommand('baron.sites.frappeLogs', { serverId: sid, site: SITE, file: 'bench/evil.log' })) as string);
    await until(async () => api.logs.stateOf(evil) !== 'streaming', 60_000, 'refused');
    assert.doesNotMatch(api.logs.text(evil), /root:[^\n]*:\d+:/, 'no /etc/shadow content');
    assert.match(api.logs.text(evil), /no log file/);
    notes.push(`5 files: ${files.map((f) => f.file).join(', ')}; vm8test.log read; evil.log → /etc/shadow not listed and refused`);
  });

  test('6 the minute check runs without the panel; nothing monitoring-related stays on the server', async () => {
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    await until(async () => !api.monitorPanel(sid), 10_000, 'panel closed');
    const at = api.monitor.latest(sid)!.at;
    await api.monitor.checkAll();
    assert.notEqual(api.monitor.latest(sid)!.at, at);
    const units = root("systemctl list-units --all --no-legend 'baron-*' | grep -v -e backup -e '^ *baron-site-' || true").trim();
    assert.equal(units, '', units);
    const audit = root("tail -n 400 /var/log/baron/helper.jsonl | grep -c '\"verb\":\"monitor\"' || true").trim();
    assert.ok(Number(audit) >= 5, `monitor calls audited (${audit})`);
    notes.push(`6 minute check refreshed without a panel; no monitoring units on the server; ${audit} monitor calls in the audit log`);
  });
});
