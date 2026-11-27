import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import type { SiteRecord } from '../../src/sites/model';
import { Answer, ScriptedPrompter } from './scripted';

/**
 * Phase 4e on a REAL VM (opt-in: npm run test:vm4e; reset baron-test-build first). Only the disposable build VM is
 * contacted. The image is built in suiteSetup from Baron-Systems/frappe version-16+ + Baron-Systems/erp trade.
 * The admin channel (`vmsh`/`root`) is independent of Baron: fixtures and out-of-band verification only.
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-server-manager';
const REPO = path.resolve(__dirname, '../../..');
const SCRIPT = path.join(REPO, 'test/vm/baron-vms.sh');
const VMNAME = 'baron-test-build';
const ERP = 'erp.example.com';
const ISO = 'iso.example.com';
const PW = 'Baron-Admin-4e-Secret!';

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

/** Minimal HTTP client with a cookie jar (through the SSH tunnel). */
async function http(base: string, p: string, init: RequestInit = {}, jar: string[] = []): Promise<{ status: number; text: string }> {
  const r = await fetch(base + p, { ...init, redirect: 'manual', headers: { ...(init.headers ?? {}), ...(jar.length ? { cookie: jar.join('; ') } : {}) } });
  for (const c of r.headers.getSetCookie?.() ?? []) {
    jar.push(c.split(';')[0]);
  }
  return { status: r.status, text: await r.text() };
}

(VM ? suite : suite.skip)('Phase 4e on a REAL VM: sites', function () {
  this.timeout(3_600_000);
  let api: BaronApi;
  let sid = '';
  let h12 = '';
  const notes: string[] = [];
  const IP = process.env.BARON_VM_BUILD_IP!;
  const FP = process.env.BARON_VM_BUILD_FP!;
  const keyDir = mkdtempSync(path.join(os.tmpdir(), 'baron-vm4e-'));
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const root = (cmd: string, timeout?: number) => vmsh(`echo '${pw()}' | sudo -S -p '' bash -c ${shq(cmd)}`, timeout);
  const status = async (site: string) => (await api.sites.status(sid, site))!;
  const svcUp = (s: SiteRecord) => (s.services ?? []).filter((c) => c.State === 'running').map((c) => c.Service).sort();
  const dbRoot = "$(cat /var/lib/baron/mariadb/secrets/root_password)";
  const sharedSql = (sql: string) => root(`MYSQL_PWD=${dbRoot} docker exec -e MYSQL_PWD baron-mariadb mariadb -uroot -N -e ${shq(sql)}`);
  /**
   * The password must not appear anywhere on the server: files, logs, journal, container configs, process list. The needle
   * travels on stdin into /dev/shm (not scanned) and is used with grep -f: a needle on the command line would itself be
   * written to the journal by sudo.
   */
  const leakScan = () => {
    vmsh('umask 077; cat > /dev/shm/baron-needle', 60_000, PW);
    try {
      return root([
        'N=/dev/shm/baron-needle',
        'grep -rIl -F -f $N /var/lib/baron /var/log/baron /run/baron-helper /etc/baron /tmp /home/baron 2>/dev/null | wc -l',
        'journalctl --no-pager 2>/dev/null | grep -c -F -f $N || true',
        'for c in $(docker ps -aq); do docker inspect $c; done | grep -c -F -f $N || true',
        'ps -eo args | grep -c -F -f $N || true',
      ].join('; ')).trim().split('\n');
    } finally {
      vmsh('rm -f /dev/shm/baron-needle');
    }
  };

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    for (const a of api.apps.list()) {
      await api.apps.remove(a.id);
    }
    // a freshly reset VM runs its automatic updates soon after boot (they restart containerd / dbus): run them first and
    // wait until Docker and SSH are settled, so they do not hit a test half-way. Baron's own units are protected in
    // production by the needrestart rule (checked below).
    try {
      root('systemctl start apt-daily.service apt-daily-upgrade.service', 1_800_000);
    } catch {
      /* the session may drop when dbus/ssh restart */
    }
    // bracket patterns: pgrep -f must not match its own command line; unattended-upgrade-shutdown is a permanent daemon
    await until(async () => root("pgrep -fc '[/]usr/bin/unattended-upgrade|[a]pt.systemd.daily|[/]usr/bin/dpkg|[a]pt-get' || true", 30_000).trim() === '0'
      && root('systemctl is-active apt-daily.service apt-daily-upgrade.service | grep -cx -e active -e activating || true', 30_000).trim() === '0'
      && root('docker info --format ok', 30_000).trim() === 'ok', 1_800_000, 'automatic updates finished and Docker up', 10_000);
    notes.push(`apt: ${root('tail -n 2 /var/log/unattended-upgrades/unattended-upgrades.log 2>/dev/null || true').trim()}`);
    notes.push(`VM: ${vmsh('lsb_release -ds; nproc; free -m | sed -n 2p; docker version --format "Docker {{.Server.Version}}"; docker compose version --short').trim()}`);
    sid = (await api.store.add({ name: 'VM Build', host: IP, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!, useAgent: false, environment: 'test', testTarget: true, tags: ['vm'] })).id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, FP]));
    await vscode.commands.executeCommand('baron.verifyHostKey', sid);
    api.setPrompter(new ScriptedPrompter([{ pick: 'password' }, pw(), true]));
    await vscode.commands.executeCommand('baron.server.prepare', sid);
    api.setPrompter(new ScriptedPrompter([pw(), true, 'VM Build']));
    await vscode.commands.executeCommand('baron.helper.install', sid);
    assert.equal(api.helper.get(sid)!.state, 'helper-verified');
    assert.match(root('cat /etc/needrestart/conf.d/baron.conf'), /override_rc\}\{qr\(\^baron-\(build\|site\)-\)\} = 0/, 'Baron units excluded from needrestart');

    const keep = { keep: true } as const;
    api.setPrompter(new ScriptedPrompter([{ pick: 0 }, keep, keep, keep, keep, { pick: 'public' }, keep, keep]));
    await vscode.commands.executeCommand('baron.apps.add');
    const prof: Answer[] = ['sites erp', { pick: 'head' }, { pickMany: ['erpnext — Trade'] }, { pick: 'head' }, true];
    api.setPrompter(new ScriptedPrompter(prof));
    await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
    const r = (await api.profiles.list(sid)).find((p) => p.id === 'p-sites-erp')!.latest!;
    h12 = r.hash.slice(0, 12);
    api.setPrompter(new ScriptedPrompter([true]));
    const t0 = Date.now();
    const st = (await vscode.commands.executeCommand('baron.profiles.buildImage', { serverId: sid, profileId: 'p-sites-erp' })) as { state: string };
    assert.equal(st.state, 'done', 'image built');
    notes.push(`image baron/frappe:${h12} built in ${((Date.now() - t0) / 60000).toFixed(1)} min (template ${r.builder.version})`);
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    api?.tunnels.dispose();
    await api?.connections.disconnectAll();
    rmSync(keyDir, { recursive: true, force: true });
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    await fs.writeFile(path.join(REPO, 'test/vm/last-run-notes-4e.txt'), notes.join('\n\n') + '\n');
  });

  test('1 New Site wizard: Economy, Small, Baron ERP → ready; password never on the server', async () => {
    const p = new ScriptedPrompter([ERP, { pick: 'economy' }, { pick: 'small' }, { pickMany: ['erpnext'] }, PW, PW, true]);
    api.setPrompter(p);
    const t0 = Date.now();
    const st = (await vscode.commands.executeCommand('baron.sites.new', { serverId: sid, hash12: h12 })) as SiteRecord;
    const secs = Math.round((Date.now() - t0) / 1000);
    assert.equal(st?.state, 'ready', JSON.stringify(st));
    assert.equal(p.remaining, 0);
    assert.ok(p.infos.some((m) => m.includes(`${ERP} is ready`)));
    assert.deepEqual(svcUp(st), ['backend', 'frontend', 'redis-cache', 'redis-queue', 'scheduler', 'websocket', 'worker']);
    assert.deepEqual([st.mode, st.tier, st.apps, st.port], ['economy', 'small', ['erpnext'], 18000]);
    const leak = leakScan();
    assert.deepEqual(leak, ['0', '0', '0', '0'], `password found: files ${leak[0]}, journal ${leak[1]}, containers ${leak[2]}, processes ${leak[3]}`);
    const files = root(`stat -c '%n %U %a' /var/lib/baron/sites /var/lib/baron/sites/erp-example-com /var/lib/baron/sites/erp-example-com/compose.yaml /var/lib/baron/mariadb/secrets/root_password; ls -A /var/lib/baron/sites/erp-example-com/secrets /run/baron-helper/site-setup`);
    assert.match(files, /\/var\/lib\/baron\/sites\/erp-example-com root 700/);
    assert.match(files, /root_password root 600/);
    notes.push(`1 ${ERP}: ready in ${secs}s (server: ${st.createdIn}s); containers ${svcUp(st).join(', ')}; leak scan files/journal/containers/processes = ${leak.join('/')}\n${files.trim()}`);
  });

  let url = '';
  test('2 Open Site through an SSH tunnel: login page, assets, realtime, Administrator login; nothing published publicly', async () => {
    url = (await vscode.commands.executeCommand('baron.sites.open', { serverId: sid, site: ERP, noBrowser: true })) as string;
    assert.match(url, /^http:\/\/127\.0\.0\.1:\d+$/);
    const jar: string[] = [];
    const login = await http(url, '/login');
    assert.equal(login.status, 200);
    const css = /\/assets\/[^"]+\.css/.exec(login.text)![0];
    assert.equal((await http(url, css)).status, 200);
    const sio = await http(url, '/socket.io/?EIO=4&transport=polling');
    assert.match(sio.text, /"sid":/, 'socket.io (realtime) answers');
    const li = await http(url, '/api/method/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ usr: 'Administrator', pwd: PW }) }, jar);
    assert.match(li.text, /Logged In/);
    const who = await http(url, '/api/method/frappe.auth.get_logged_user', {}, jar);
    assert.match(who.text, /Administrator/);
    const versions = await http(url, '/api/method/frappe.utils.change_log.get_versions', {}, jar);
    assert.match(versions.text, /"erpnext"/);
    const bind = root("ss -ltnH 'sport = :18000' | awk '{print $4}'").trim();
    assert.equal(bind, '127.0.0.1:18000', 'published on loopback only');
    const direct = await new Promise<boolean>((res) => {
      const c = net.connect({ host: IP, port: 18000, timeout: 4000 });
      c.once('connect', () => (c.destroy(), res(true)));
      c.once('error', () => res(false));
      c.once('timeout', () => (c.destroy(), res(false)));
    });
    assert.equal(direct, false, 'not reachable from the network');
    notes.push(`2 Open Site: ${url} → login 200, ${css} 200, socket.io ok, Administrator logged in; server binds ${bind}; direct ${IP}:18000 reachable: ${direct}`);
  });

  test('3 Isolated site with its own MariaDB; sites cannot reach each other; DB grants per site', async () => {
    api.setPrompter(new ScriptedPrompter([ISO, { pick: 'isolated' }, { pick: 'small' }, { pickMany: [] }, PW, PW, true]));
    const st = (await vscode.commands.executeCommand('baron.sites.new', { serverId: sid, hash12: h12 })) as SiteRecord;
    assert.equal(st?.state, 'ready', JSON.stringify(st));
    assert.ok(svcUp(st).includes('db'));
    assert.notEqual(st.subnet, (await status(ERP)).subnet);
    const ip = (c: string) => root(`docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' ${c}`).trim().split(' ')[0];
    const probe = (from: string, host: string, port: number) => root(`docker exec ${from} python -c "import socket; s=socket.socket(); s.settimeout(3); print(s.connect_ex(('${host}', ${port})))"`).trim();
    const own = probe('baron-erp-example-com-backend-1', 'redis-cache', 6379);
    const otherRedis = probe('baron-erp-example-com-backend-1', ip('baron-iso-example-com-redis-cache-1'), 6379);
    const otherDb = probe('baron-erp-example-com-backend-1', ip('baron-iso-example-com-db-1'), 3306);
    const back = probe('baron-iso-example-com-backend-1', ip('baron-erp-example-com-redis-queue-1'), 6379);
    assert.equal(own, '0', 'own redis reachable');
    for (const [what, v] of [['erp → iso redis', otherRedis], ['erp → iso db', otherDb], ['iso → erp redis', back]]) {
      assert.notEqual(v, '0', what);
    }
    const isoDbsInShared = sharedSql('SHOW DATABASES').split('\n').filter((d) => /^_[0-9a-f]{16}$/.test(d));
    assert.equal(isoDbsInShared.length, 1, 'only the Economy site has a database in the shared MariaDB');
    const erpDb = JSON.parse(root(`docker exec baron-erp-example-com-backend-1 cat /home/frappe/frappe-bench/sites/${ERP}/site_config.json`)).db_name as string;
    const grants = sharedSql(`SHOW GRANTS FOR '${erpDb}'@'%'`);
    assert.match(grants, new RegExp(`GRANT ALL PRIVILEGES ON \`${erpDb}\`\\.\\* TO`));
    assert.doesNotMatch(grants, /ON \*\.\* TO .*(ALL|SELECT)/);
    // no MariaDB root password (shared or isolated) inside any application container: files, environment, container configs
    const rootScan = root([
      'P=$(mktemp -p /dev/shm); for f in /var/lib/baron/mariadb/secrets/root_password /var/lib/baron/sites/*/secrets/db_root_password; do cat "$f"; echo; done > $P',
      "C=$(docker ps --format '{{.Names}}' --filter label=com.baronsystems.site | grep -E -- '-(backend|websocket|worker|scheduler|frontend)-1$')",
      'n=0; for c in $C; do k=$(docker exec -i $c sh -c \'grep -rIl -F -f /dev/stdin /home/frappe/frappe-bench/sites /home/frappe/frappe-bench/logs /tmp /run 2>/dev/null | wc -l\' < $P); n=$((n+k)); done',
      'e=0; for c in $C; do k=$(docker exec $c sh -c \'cat /proc/1/environ | tr "\\0" "\\n"\' | grep -c -F -f $P || true); e=$((e+k)); done',
      'echo "containers=$(echo $C | wc -w) files=$n env=$e inspect=$(for c in $C; do docker inspect $c; done | grep -c -F -f $P || true) passwords=$(grep -c . $P)"; rm -f $P',
    ].join('; ')).trim();
    assert.match(rootScan, /^containers=10 files=0 env=0 inspect=0 passwords=2$/, rootScan);
    const mem = root("docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' | grep -E 'baron-(erp|iso|mariadb)' | sort");
    notes.push(`3 root-password scan inside the application containers: ${rootScan}\n3 ${ISO}: isolated, ${svcUp(st).join(', ')}; subnets ${(await status(ERP)).subnet} / ${st.subnet}; connect_ex own redis ${own}, erp→iso redis ${otherRedis}, erp→iso db ${otherDb}, iso→erp redis ${back} (0 = connected); shared DBs ${isoDbsInShared.join(', ')}; grants: ${grants.trim().replace(/\n/g, ' | ').replace(/IDENTIFIED BY \S+/g, 'IDENTIFIED BY <hidden>')}\n  memory (idle):\n${mem.trimEnd()}`);
  });

  test('4 Stop / Start / Restart; a second developer (own SSH key) manages the same sites', async () => {
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.sites.stop', { serverId: sid, site: ISO });
    assert.deepEqual(svcUp(await status(ISO)), []);
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.sites.start', { serverId: sid, site: ISO });
    await until(async () => svcUp(await status(ISO)).length === 8, 120_000, 'iso up');
    const key2 = path.join(keyDir, 'dev2_ed25519');
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'developer-2', '-f', key2]);
    root(`printf '%s\\n' ${shq(readFileSync(`${key2}.pub`, 'utf8').trim())} >> /home/baron/.ssh/authorized_keys`);
    const dev2 = (await api.store.add({ name: 'VM Build (developer 2)', host: IP, port: 22, username: 'baron', identityFile: key2, useAgent: false, environment: 'test', testTarget: true, tags: ['vm'] })).id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, FP]));
    await vscode.commands.executeCommand('baron.verifyHostKey', dev2);
    assert.deepEqual((await api.sites.list(dev2)).map((s) => s.site).sort(), [ERP, ISO]);
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.sites.restart', { serverId: dev2, site: ERP });
    await until(async () => svcUp(await status(ERP)).length === 7, 120_000, 'erp up');
    await until(async () => /pong/.test((await http(url, '/api/method/ping')).text), 120_000, 'erp answers after restart', 2000);
    const audit = root('tail -n 50 /var/log/baron/helper.jsonl').split('\n').filter((l) => /site-(stop|start|restart)/.test(l)).length;
    await api.connections.disconnect(dev2);
    await api.store.remove(dev2);
    notes.push(`4 stop/start iso → ok; developer 2 (own key) listed both sites and restarted ${ERP}; server audit records of site actions: ${audit}`);
  });

  test('5 Sites come back after a server reboot', async () => {
    api.tunnels.dispose();
    await api.connections.disconnectAll();
    try {
      root('systemctl reboot', 20_000);
    } catch {
      /* the connection drops */
    }
    await new Promise((r) => setTimeout(r, 20_000));
    await until(async () => vmsh('uptime', 15_000).includes('up'), 300_000, 'VM back');
    await until(async () => svcUp(await status(ERP)).length === 7 && svcUp(await status(ISO)).length === 8 || undefined, 300_000, 'sites back');
    url = (await vscode.commands.executeCommand('baron.sites.open', { serverId: sid, site: ERP, noBrowser: true })) as string;
    const ping = await until(async () => { const r = await http(url, '/api/method/ping'); return /pong/.test(r.text) && r.text; }, 180_000, 'ping after reboot', 2000);
    notes.push(`5 reboot: both sites running again (unless-stopped); ${ERP} via new tunnel ${url} → ${ping.trim()}`);
  });

  test('6 Remove: backup first, data kept; then delete data; Economy database and user dropped', async () => {
    api.setPrompter(new ScriptedPrompter([{ pick: 'keep' }, true, ISO]));
    const r1 = (await vscode.commands.executeCommand('baron.sites.remove', { serverId: sid, site: ISO })) as { backup: string; deleted: boolean };
    assert.match(r1.backup, /^\/var\/lib\/baron\/backups\/iso-example-com\/\d{8}-\d{6}-pre-remove$/);
    const files1 = root(`ls ${r1.backup}; docker ps -a --filter label=com.baronsystems.site=${ISO} -q | wc -l; docker volume ls -q --filter label=com.baronsystems.site=${ISO} | wc -l`);
    assert.match(files1, /-database\.sql\.gz/);
    assert.match(files1, /-files\.tar/);
    const [containers1, volumes1] = files1.trim().split('\n').slice(-2);
    assert.equal(containers1, '0');
    assert.notEqual(volumes1, '0', 'volumes kept');
    assert.equal((await status(ISO)).state, 'removed');
    api.setPrompter(new ScriptedPrompter([{ pick: 'delete' }, `delete ${ISO}`, true, ISO]));
    await vscode.commands.executeCommand('baron.sites.remove', { serverId: sid, site: ISO });
    assert.equal(root(`docker volume ls -q --filter label=com.baronsystems.site=${ISO} | wc -l; ls /var/lib/baron/sites`).trim().split('\n')[0], '0');
    assert.equal(await api.sites.status(sid, ISO), undefined);

    const erpDb = JSON.parse(root(`docker exec baron-erp-example-com-backend-1 cat /home/frappe/frappe-bench/sites/${ERP}/site_config.json`)).db_name as string;
    api.setPrompter(new ScriptedPrompter([{ pick: 'delete' }, `delete ${ERP}`, true, ERP]));
    const r2 = (await vscode.commands.executeCommand('baron.sites.remove', { serverId: sid, site: ERP })) as { backup: string };
    assert.match(root(`ls ${r2.backup}`), /-database\.sql\.gz/);
    assert.doesNotMatch(sharedSql('SHOW DATABASES'), new RegExp(erpDb));
    assert.equal(sharedSql(`SELECT COUNT(*) FROM mysql.user WHERE user='${erpDb}'`).trim(), '0');
    assert.deepEqual(await api.sites.list(sid), []);
    notes.push(`6 remove ${ISO} keep → backup ${r1.backup} (${files1.trim().split('\n').slice(0, -2).join(', ')}), volumes kept; delete → volumes gone; remove ${ERP} delete → backup ${r2.backup}, database ${erpDb} and its user dropped from the shared MariaDB`);
  });

  test('7 leftovers: no site units, setup files, networks or containers; password nowhere; shared MariaDB kept', async () => {
    const left = root([
      "systemctl list-units --all --plain --no-legend 'baron-site-*' | wc -l",
      'ls -A /run/baron-helper/site-setup 2>/dev/null | wc -l',
      'docker network ls -q --filter label=com.baronsystems.site | wc -l',
      'docker ps -aq --filter label=com.baronsystems.managed=true | wc -l',
      "docker ps --filter name=baron-mariadb --format '{{.Status}}' | wc -l",
    ].join('; '));
    const leak = leakScan();
    notes.push(`7 leftovers units/setup/networks/containers/shared-db = ${left.trim().split('\n').join('/')}; leak scan ${leak.join('/')}`);
    assert.deepEqual(left.trim().split('\n'), ['0', '0', '0', '1', '1'], 'only the shared MariaDB remains (by design)');
    assert.deepEqual(leak, ['0', '0', '0', '0']);
  });
});
