import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { DrillReport } from '../../src/commands/backupCommands';
import type { BaronApi } from '../../src/extension';
import type { BackupInfo, SiteRecord } from '../../src/sites/model';
import { ScriptedPrompter } from './scripted';

/**
 * Phase 9 on REAL VMs (opt-in: npm run test:vm9; reset baron-test-build AND baron-test-clean first).
 * baron-test-clean (no Docker) becomes the BACKUP server; baron-test-build runs one image (frappe + erpnext) and one site
 * with frappe only. Offsite backups (encrypted, receive-only key, failure + catch-up), restore drill, restore from the
 * offsite copy, maintenance buttons, migrate, install / remove an application.
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-server-manager';
const REPO = path.resolve(__dirname, '../../..');
const SCRIPT = path.join(REPO, 'test/vm/baron-vms.sh');
const SITE = 'off.example.com';
const SLUG = 'off-example-com';
const PW = 'Baron-Admin-9-Secret!';
const BENCH = 'python -m frappe.utils.bench_helper frappe';

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
function vmsh(vm: string, cmd: string, timeout = 900_000): string {
  return execFileSync(SCRIPT, ['ssh', vm, cmd], { encoding: 'utf8', timeout, maxBuffer: 256 * 1024 * 1024 });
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

(VM ? suite : suite.skip)('Phase 9 on REAL VMs: offsite backups, drill, maintenance, applications', function () {
  this.timeout(5_400_000);
  let api: BaronApi;
  let sid = '';
  let vid = '';
  let helperSid = '';
  const notes: string[] = [];
  const BUILD_IP = process.env.BARON_VM_BUILD_IP!;
  const CLEAN_IP = process.env.BARON_VM_CLEAN_IP!;
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const root = (cmd: string, timeout?: number) => vmsh('baron-test-build', `echo '${pw()}' | sudo -S -p '' bash -c ${shq(cmd)}`, timeout);
  const vroot = (cmd: string, timeout?: number) => vmsh('baron-test-clean', `echo '${pw()}' | sudo -S -p '' bash -c ${shq(cmd)}`, timeout);
  const backend = `baron-${SLUG}-backend-1`;
  const frappe = (args: string) => root(`docker exec ${backend} ${BENCH} --site ${SITE} ${args}`).trim().split('\n').pop()!;
  const todos = () => Number(frappe(`execute frappe.db.count --args '["ToDo"]'`));
  const todo = (text: string) => frappe(`execute frappe.client.insert --args '${JSON.stringify([{ doctype: 'ToDo', description: text }])}'`);
  /** Run a command with scripted answers; fails on a command error or an unused answer. */
  const run = async <T>(cmd: string, answers: unknown[], arg?: unknown): Promise<{ r: T; p: ScriptedPrompter }> => {
    const p = new ScriptedPrompter(answers as never);
    api.setPrompter(p);
    const before = api.commandErrors().at(-1);
    const n = api.commandErrors().length;
    const r = (await vscode.commands.executeCommand(cmd, arg)) as T;
    const errs = api.commandErrors();
    if (errs.length !== n || errs.at(-1) !== before) {
      throw new Error(`${cmd} failed: ${errs.at(-1)} (asked: ${p.asked.join(' | ')})`);
    }
    assert.equal(p.remaining, 0, `${cmd}: unused answers (asked: ${p.asked.join(' | ')})`);
    return { r, p };
  };
  const vaultDir = () => `/var/lib/baron/vault/${helperSid}/${SITE}`;

  async function server(name: string, ip: string, fp: string): Promise<string> {
    const id = (await api.store.add({ name, host: ip, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!, useAgent: false, environment: 'test', testTarget: true, tags: ['vm'] })).id;
    await run('baron.verifyHostKey', [{ pick: 'manual' }, fp], id);
    return id;
  }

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
      && root('docker info --format ok', 30_000).trim() === 'ok', 1_800_000, 'automatic updates finished and Docker up', 10_000);
    sid = await server('VM Build', BUILD_IP, process.env.BARON_VM_BUILD_FP!);
    await run('baron.server.prepare', [{ pick: 'password' }, pw(), true], sid);
    await run('baron.helper.install', [pw(), true, 'VM Build'], sid);
    assert.equal(api.helper.get(sid)!.state, 'helper-verified');
    const keep = { keep: true } as const;
    await run('baron.apps.add', [{ pick: 0 }, keep, keep, keep, keep, { pick: 'public' }, keep, keep]);
    await run('baron.profiles.new', ['offsite erp', { pick: 'head' }, { pickMany: ['erpnext — Trade'] }, { pick: 'head' }, true], { serverId: sid });
    const h = (await api.profiles.list(sid)).find((p) => p.id === 'p-offsite-erp')!.latest!.hash.slice(0, 12);
    assert.equal((await run<{ state: string }>('baron.profiles.buildImage', [true], { serverId: sid, profileId: 'p-offsite-erp' })).r.state, 'done');
    const st = (await run<SiteRecord>('baron.sites.new', [SITE, { pick: 'economy' }, { pick: 'small' }, { pickMany: [] }, PW, PW, true], { serverId: sid, hash12: h })).r;
    assert.equal(st?.state, 'ready', JSON.stringify(st));
    todo('before the backup');
    notes.push(`setup: image ${h} (frappe + erpnext); site ${SITE} with frappe only (Economy, Small); ToDos ${todos()}`);
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    try {
      root(`iptables -D OUTPUT -d ${CLEAN_IP} -p tcp --dport 22 -j REJECT 2>/dev/null || true`);
    } catch {
      /* best effort */
    }
    await api?.connections.disconnectAll();
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    await fs.writeFile(path.join(REPO, 'test/vm/last-run-notes-9.txt'), notes.join('\n\n') + '\n');
  });

  test('1 a server WITHOUT Docker becomes the backup server: receive-only account, root-owned keys file, key saved once', async () => {
    assert.equal(vroot('command -v docker || echo none').trim(), 'none');
    vid = await server('VM Vault', CLEAN_IP, process.env.BARON_VM_CLEAN_FP!);
    await run('baron.helper.install', [pw(), true, 'VM Vault'], vid);
    assert.equal(api.helper.get(vid)!.state, 'helper-verified', 'the helper works without Docker');
    const { r } = await run<{ prepared: boolean; newKey: boolean }>('baron.vault.prepare', [true, true], { serverId: vid, keySaved: true });
    assert.deepEqual(r, { prepared: true, newKey: true });
    assert.equal(api.store.get(vid)!.role, 'backup');
    const acct = vroot('getent passwd baron-vault; getent shadow baron-vault | cut -d: -f2; stat -c "%U %a" /var/lib/baron/vault-home /var/lib/baron/vault-home/.ssh /var/lib/baron/vault-home/.ssh/authorized_keys /var/lib/baron/vault; cat /etc/sudoers.d/baron-vault').trim();
    assert.match(acct, /^baron-vault:x:\d+:\d+:.*:\/var\/lib\/baron\/vault-home:\/bin\/sh$/m);
    assert.equal(acct.split('\n')[1], '*', 'no password at all (key login only), but not locked');
    assert.match(acct, /^root 755\nroot 755\nroot 644\nroot 700$/m);
    assert.match(acct, /baron-vault ALL=\(root\) NOPASSWD: \/opt\/baron\/bin\/baron-helper vault-receive \*/);
    assert.ok(await api.vault.vaultKey(vid));
    notes.push(`1 backup server without Docker: helper ${api.helper.get(vid)!.version} verified; account: ${acct.split('\n')[0]}; ${acct.split('\n')[1]}`);
  });

  let first: BackupInfo;
  test('2 Enable Offsite Backups: one plan; every new backup is sent ENCRYPTED; the vault never has the key', async () => {
    const { r } = await run<{ ok: boolean }>('baron.offsite.enable', [true], { serverId: sid, vaultId: vid, host: CLEAN_IP, port: 22 });
    assert.equal(r.ok, true);
    helperSid = (await api.vault.offsiteStatus(sid)).serverId;
    first = (await run<BackupInfo>('baron.backups.now', [true], { serverId: sid, site: SITE })).r;
    const files = await until(async () => {
      const ls = vroot(`ls ${vaultDir()}/${first.id} 2>/dev/null || true`).trim().split('\n').filter(Boolean);
      return ls.includes('meta.json') ? ls : undefined;
    }, 600_000, 'the offsite copy');
    assert.ok(files.every((f) => f.endsWith('.gpg') || f === 'meta.json'), files.join(','));
    const db = files.find((f) => f.endsWith('-database.sql.gz.gpg'))!;
    assert.match(vroot(`head -c 4 ${vaultDir()}/${first.id}/${db} | od -An -tx1`).trim(), /^8c 0d|^c3|^8c/, 'an OpenPGP symmetric packet, not gzip');
    const key = (await api.vault.vaultKey(vid))!;
    assert.equal(vroot(`grep -rl ${shq(key)} /var/lib/baron /etc/baron /var/log/baron 2>/dev/null | wc -l`).trim(), '0', 'the key is nowhere on the backup server');
    assert.equal(root(`stat -c '%a %U' /var/lib/baron/offsite/passphrase`).trim(), '600 root');
    const st = await api.vault.offsiteStatus(sid);
    assert.deepEqual(st.sites.find((x) => x.site === SITE)!.pending, []);
    notes.push(`2 offsite: ${first.id} → ${files.length} files on the vault (${files.join(', ')}); key not on the vault; pending 0`);
  });

  test('3 the site server key is receive-only: no shell, no other command, no delete, no overwrite', async () => {
    const ssh = `ssh -F /dev/null -i /var/lib/baron/offsite/id_ed25519 -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile=/var/lib/baron/offsite/known_hosts -o StrictHostKeyChecking=yes baron-vault@${CLEAN_IP}`;
    const shell = root(`${ssh} 'id; rm -rf /var/lib/baron/vault' </dev/null 2>&1; echo rc=$?`);
    assert.match(shell, /bad request|"ok": false/, `the forced command ignores the requested command: ${shell}`);
    const del = root(`printf '%s\\n' '{"op":"delete","site":"${SITE}","backup":"${first.id}"}' | ${ssh} 2>&1; echo rc=$?`);
    assert.match(del, /bad request/);
    const pty = root(`${ssh} -tt 'bash' </dev/null 2>&1 | head -3; true`);
    assert.doesNotMatch(pty, /baron-vault@/, 'no interactive shell');
    const before = vroot(`sha256sum ${vaultDir()}/${first.id}/*.gpg`);
    await run('baron.offsite.push', [true], { serverId: sid, site: SITE, backupId: first.id });
    await until(async () => !(await api.vault.offsiteStatus(sid)).running, 300_000, 'the push to end');
    assert.equal(vroot(`sha256sum ${vaultDir()}/${first.id}/*.gpg`), before, 'an existing offsite copy is never overwritten');
    assert.equal(vroot(`ls ${vaultDir()}/${first.id}`).trim().split('\n').length, before.trim().split('\n').length + 1);
    notes.push(`3 receive-only: shell → ${shell.trim().split('\n').pop()}; delete request refused; no pty; re-send kept the stored copy`);
  });

  test('4 backup server unreachable: the local backup still succeeds, an alert appears; the next push catches up', async () => {
    root(`iptables -I OUTPUT -d ${CLEAN_IP} -p tcp --dport 22 -j REJECT`);
    let second: BackupInfo;
    try {
      second = (await run<BackupInfo>('baron.backups.now', [true], { serverId: sid, site: SITE })).r;
      assert.match(second.id, /-manual$/);
      const st = await api.vault.offsiteStatus(sid);
      const me = st.sites.find((x) => x.site === SITE)!;
      assert.ok(me.pending.includes(second.id));
      assert.match(me.lastError!.message, /refused|unreachable|connect|answer/i);
      await api.monitor.refresh(sid, true);
      const alert = api.monitor.alerts(sid).find((a) => a.key.startsWith('offsite-failed:'));
      assert.ok(alert, JSON.stringify(api.monitor.alerts(sid)));
      notes.push(`4 vault blocked: backup ${second.id} OK locally; offsite error "${me.lastError!.message}"; alert "${alert.message}"`);
    } finally {
      root(`iptables -D OUTPUT -d ${CLEAN_IP} -p tcp --dport 22 -j REJECT`);
    }
    await run('baron.offsite.push', [true], { serverId: sid });
    const st = await until(async () => {
      const s = await api.vault.offsiteStatus(sid);
      return !s.running && s.sites.find((x) => x.site === SITE)!.pending.length === 0 ? s : undefined;
    }, 600_000, 'the catch-up');
    assert.equal(st.sites.find((x) => x.site === SITE)!.lastError, null);
    assert.equal(vroot(`test -f ${vaultDir()}/${second!.id}/meta.json && echo yes`).trim(), 'yes');
    notes.push(`4b Send Offsite Now: pending 0, error cleared, ${second!.id} on the vault`);
  });

  test('5 Restore Drill: a temporary site gets the backup, is checked, and disappears completely', async () => {
    const before = root('docker ps -a --format "{{.Names}}" | grep -c drill || true').trim();
    const { r } = await run<DrillReport>('baron.backups.drill', [true, SITE], { serverId: sid, site: SITE, backupId: first.id });
    assert.equal(r.ok, true, JSON.stringify(r.steps));
    assert.ok(r.check!.users > 0 && r.check!.doctypes > 100, JSON.stringify(r.check));
    assert.equal(root('docker ps -a --format "{{.Names}}" | grep -c drill || true').trim(), before);
    assert.equal(root(`ls /var/lib/baron/backups /var/lib/baron/sites | grep -c drill || true`).trim(), '0');
    assert.equal(root('docker volume ls --format "{{.Name}}" | grep -c drill || true').trim(), '0');
    assert.equal(vroot(`ls /var/lib/baron/vault/${helperSid} | grep -c drill || true`).trim(), '0', 'never sent offsite');
    assert.equal(todos(), 1, 'the real site was not touched');
    notes.push(`5 drill: ${r.steps.map((s) => `${s.step} ${s.ok ? '✔' : '✖'} ${s.seconds}s`).join(' · ')}; ${r.check!.users} users, ${r.check!.doctypes} DocTypes; nothing left`);
  });

  test('6 Restore from the offsite copy: encrypted through this computer, decrypted on the server, data back', async () => {
    todo('after the backup');
    assert.equal(todos(), 2);
    const { r } = await run<SiteRecord>('baron.offsite.restore', [true, SITE],
      { vaultId: vid, sourceId: helperSid, site: SITE, backupId: first.id, targetServerId: sid, targetSite: SITE });
    assert.equal(r.state, 'ready', r.message);
    assert.equal(todos(), 1, 'the state of the offsite backup');
    const kinds = (await api.sites.backups(sid, SITE)).backups.map((b) => b.kind);
    assert.ok(kinds.includes('uploaded') && kinds.includes('pre-restore'), kinds.join(','));
    notes.push(`6 restore from offsite ${first.id}: ToDos 2 → 1; backups now ${kinds.join(', ')}`);
  });

  test('7 maintenance buttons: clear cache, maintenance mode (503 for visitors), scheduler off/on, check', async () => {
    await run('baron.sites.clearCache', [true], { serverId: sid, site: SITE });
    await run('baron.sites.maintenanceOn', [true], { serverId: sid, site: SITE });
    const code = () => root(`docker exec ${backend} python -c "import urllib.request as u,urllib.error as e
try: print(u.urlopen(u.Request('http://frontend:8080/', headers={'Host': '${SITE}'}), timeout=10).status)
except e.HTTPError as x: print(x.code)"`).trim();
    assert.equal(code(), '503');
    await run('baron.sites.maintenanceOff', [true], { serverId: sid, site: SITE });
    assert.equal(code(), '200');
    await run('baron.sites.schedulerOff', [true], { serverId: sid, site: SITE });
    const off = (await run<{ scheduler: boolean }>('baron.sites.check', [], { serverId: sid, site: SITE })).r;
    assert.equal(off.scheduler, false);
    await run('baron.sites.schedulerOn', [true], { serverId: sid, site: SITE });
    const on = (await run<{ scheduler: boolean; users: number; installedApps: string[] }>('baron.sites.check', [], { serverId: sid, site: SITE })).r;
    assert.equal(on.scheduler, true);
    notes.push(`7 maintenance: page 503 while on, 200 after; scheduler off → check false, on → true; apps ${on.installedApps.join(', ')}`);
  });

  test('8 Migrate and Install / Remove App (erpnext from the image): backup first, apps updated', async () => {
    const m = (await run<SiteRecord>('baron.sites.migrate', [true], { serverId: sid, site: SITE })).r;
    assert.equal(m.state, 'ready', m.message);
    const i = (await run<SiteRecord>('baron.sites.installApp', [true], { serverId: sid, site: SITE, app: 'erpnext' })).r;
    assert.equal(i.state, 'ready', i.message);
    assert.deepEqual(i.apps, ['erpnext']);
    assert.ok((await api.sites.check(sid, SITE)).installedApps.includes('erpnext'));
    const u = (await run<SiteRecord>('baron.sites.uninstallApp', [true, 'erpnext'], { serverId: sid, site: SITE, app: 'erpnext' })).r;
    assert.equal(u.state, 'ready', u.message);
    assert.deepEqual(u.apps, []);
    assert.ok(!(await api.sites.check(sid, SITE)).installedApps.includes('erpnext'));
    const pre = (await api.sites.backups(sid, SITE)).backups.filter((b) => b.kind === ('pre-maint' as never));
    assert.equal(pre.length, 3, 'one backup before migrate, install and remove');
    notes.push(`8 migrate ✔; install erpnext ✔ (apps ${JSON.stringify(i.apps)}); remove ✔ (apps ${JSON.stringify(u.apps)}); ${pre.length} pre-maint backups`);
  });

  test('9 Backup Center shows the site protected; vault status and tree', async () => {
    await vscode.commands.executeCommand('baron.backupCenter.open');
    await until(async () => (api.backupCenter()?.body.includes(SITE) ? true : undefined), 120_000, 'the Backup Center');
    const body = api.backupCenter()!.body;
    assert.match(body, /VM Vault/);
    assert.match(body, /Restore…/);
    const v = await api.vault.vaultStatus(vid);
    assert.equal(v.servers!.find((x) => x.serverId === helperSid)!.authorized, true);
    notes.push(`9 Backup Center rendered (${body.length} chars); vault ${v.servers!.map((x) => `${x.name}: ${x.backups} copies`).join(', ')}`);
  });

  test('10 (1.1.8) browse the offsite copies in the tree: server → site → copy; Verify on a copy asks nothing', async () => {
    type N = Awaited<ReturnType<typeof api.tree.getChildren>>[number];
    const kids = async (n?: N) => api.tree.getChildren(n);
    const srv = (await kids()).find((n) => n.type === 'server' && n.server.id === vid)!;
    const storage = (await kids(srv)).find((n) => n.type === 'section' && n.kind === 'vault')!;
    const source = (await kids(storage)).find((n) => n.type === 'vaultSource' && n.sourceId === helperSid)!;
    assert.ok(source, 'the site server is a node');
    const site = await until(async () => (await kids(source)).find((n) => n.type === 'vaultSite' && n.site === SITE), 60_000, 'the copies to load');
    const copies = await kids(site);
    const listed = await api.vault.list(vid, helperSid);
    assert.deepEqual(copies.map((c) => (c.type === 'vaultBackup' ? c.backupId : '')), listed.filter((x) => x.site === SITE).map((x) => x.backup).sort().reverse(), 'every copy, newest first');
    const p = new ScriptedPrompter([]);
    api.setPrompter(p);
    const r = (await vscode.commands.executeCommand('baron.offsite.verify', copies[0])) as { intact: boolean };
    assert.equal(r.intact, true);
    assert.equal(p.asked.length, 0, 'started from a copy: no server / site / copy question');
    notes.push(`10 tree: ${SITE} has ${copies.length} offsite copies; Verify on ${copies[0].type === 'vaultBackup' ? copies[0].backupId : '?'} from the tree: intact, nothing asked`);
  });
});
