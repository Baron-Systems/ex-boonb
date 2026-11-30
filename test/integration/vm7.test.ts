import * as assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { promises as fs, mkdtempSync, readFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import type { BackupInfo, SiteRecord } from '../../src/sites/model';
import { ScriptedPrompter } from './scripted';

/**
 * Phase 7 on a REAL VM (opt-in: npm run test:vm7; reset baron-test-build first). One frappe-only image, one Economy site.
 * Backup Now + manifest, verify (and tampering), download → upload round trip, restore (data and files), the daily
 * timer with retention, the timer after a reboot, and the version-label override.
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-server-manager';
const REPO = path.resolve(__dirname, '../../..');
const SCRIPT = path.join(REPO, 'test/vm/baron-vms.sh');
const VMNAME = 'baron-test-build';
const SITE = 'bk.example.com';
const SLUG = 'bk-example-com';
const SITE2 = 'mv.example.com';
const PW = 'Baron-Admin-7-Secret!';
const BENCH = 'python -m frappe.utils.bench_helper frappe';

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

(VM ? suite : suite.skip)('Phase 7 on a REAL VM: backups and restore', function () {
  this.timeout(3_600_000);
  let api: BaronApi;
  let sid = '';
  const notes: string[] = [];
  const IP = process.env.BARON_VM_BUILD_IP!;
  const FP = process.env.BARON_VM_BUILD_FP!;
  const local = mkdtempSync(path.join(os.tmpdir(), 'baron-vm7-'));
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const root = (cmd: string, timeout?: number) => vmsh(`echo '${pw()}' | sudo -S -p '' bash -c ${shq(cmd)}`, timeout);
  const backend = `baron-${SLUG}-backend-1`;
  const frappe = (args: string) => root(`docker exec ${backend} ${BENCH} --site ${SITE} ${args}`).trim().split('\n').pop()!;
  const todos = () => Number(frappe(`execute frappe.db.count --args '["ToDo"]'`));
  const todo = (text: string) => frappe(`execute frappe.client.insert --args '${JSON.stringify([{ doctype: 'ToDo', description: text }])}'`);
  const privateFile = (name: string) => frappe(`execute frappe.client.insert --args '${JSON.stringify([{ doctype: 'File', file_name: name, content: 'secret-file-' + name, is_private: 1 }])}'`);
  const fileOnDisk = (name: string) => root(`docker exec ${backend} sh -c 'test -f /home/frappe/frappe-bench/sites/${SITE}/private/files/${name} && echo yes || echo no'`).trim();
  let h12 = '';
  const list = async () => (await api.sites.backups(sid, SITE)).backups;
  const bdir = (id: string) => `/var/lib/baron/backups/${SLUG}/${id}`;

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
    api.setPrompter(new ScriptedPrompter(['bk7', { pick: 'head' }, { pickMany: [] }, true]));
    await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
    const h = (h12 = (await api.profiles.list(sid)).find((p) => p.id === 'p-bk7')!.latest!.hash.slice(0, 12));
    api.setPrompter(new ScriptedPrompter([true]));
    assert.equal(((await vscode.commands.executeCommand('baron.profiles.buildImage', { serverId: sid, profileId: 'p-bk7' })) as { state: string }).state, 'done');
    api.setPrompter(new ScriptedPrompter([SITE, { pick: 'economy' }, { pick: 'small' }, PW, PW, true]));
    const st = (await vscode.commands.executeCommand('baron.sites.new', { serverId: sid, hash12: h })) as SiteRecord;
    assert.equal(st?.state, 'ready', JSON.stringify(st));
    todo('before the backup');
    privateFile('before.txt');
    notes.push(`setup: frappe-only image ${h}; site ${SITE} (Economy, Small); ToDos ${todos()}; private file before.txt ${fileOnDisk('before.txt')}`);
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    await api?.connections.disconnectAll();
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    await fs.writeFile(path.join(REPO, 'test/vm/last-run-notes-7.txt'), notes.join('\n\n') + '\n');
  });

  let first: BackupInfo;
  test('1 Backup Now: database + public and private files, manifest with sha256, verified; nothing left inside the site', async () => {
    api.setPrompter(new ScriptedPrompter([true]));
    first = (await vscode.commands.executeCommand('baron.backups.now', { serverId: sid, site: SITE })) as BackupInfo;
    assert.match(first.id, /^\d{8}-\d{6}-manual$/);
    assert.deepEqual(first.files.map((f) => f.replace(/^\d{8}_\d{6}-[a-z0-9_]+-/, '')).sort(), ['database.sql.gz', 'files.tar', 'private-files.tar', 'site_config_backup.json']);
    const man = JSON.parse(root(`cat ${bdir(first.id)}/manifest.json`));
    const sums = root(`cd ${bdir(first.id)} && sha256sum ${first.files.join(' ')}`);
    for (const f of man.files) {
      assert.ok(sums.includes(`${f.sha256}  ${f.name}`), f.name);
    }
    assert.equal(man.versions.frappe.split('.')[0], '16');
    const perms = root(`stat -c '%a %U' ${bdir(first.id)} ${bdir(first.id)}/*`).trim().split('\n');
    assert.ok(perms.every((p) => /^(600|700) root$/.test(p)), perms.join(', '));
    assert.equal(root(`docker exec ${backend} sh -c 'ls /home/frappe/frappe-bench/sites/${SITE}/private/backups | wc -l'`).trim(), '0', 'no second copy inside the site');
    api.setPrompter(new ScriptedPrompter([]));
    const v = (await vscode.commands.executeCommand('baron.backups.verify', { serverId: sid, site: SITE, backupId: first.id })) as { intact: boolean };
    assert.equal(v.intact, true);
    notes.push(`1 ${first.id}: ${man.files.map((f: { name: string; size: number }) => `${f.name.replace(/^\d{8}_\d{6}-[a-z0-9_]+-/, '')} ${f.size} B`).join(', ')}; manifest checksums = sha256sum; perms ${[...new Set(perms)].join('/')}; verify intact`);
  });

  let uploaded = '';
  test('2 Download to this computer (checked against the manifest) and upload back (verified before it is accepted)', async () => {
    const dest = path.join(local, first.id);
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.backups.download', { serverId: sid, site: SITE, backupId: first.id, localDir: dest });
    const man = JSON.parse(await fs.readFile(path.join(dest, 'manifest.json'), 'utf8')) as { files: Array<{ name: string; sha256: string }> };
    for (const f of man.files) {
      assert.equal(createHash('sha256').update(await fs.readFile(path.join(dest, f.name))).digest('hex'), f.sha256, f.name);
    }
    api.setPrompter(new ScriptedPrompter([true]));
    uploaded = (await vscode.commands.executeCommand('baron.backups.upload', { serverId: sid, site: SITE, localDir: dest })) as string;
    assert.match(uploaded, /^\d{8}-\d{6}-uploaded$/);
    assert.equal((await api.sites.verify(sid, SITE, uploaded)).intact, true);
    assert.equal(root(`ls -A /var/lib/baron/uploads/${SLUG} 2>/dev/null | wc -l`).trim(), '0', 'staging empty');
    notes.push(`2 downloaded ${first.id} → ${dest} (${man.files.length} files, sha256 ok); uploaded back as ${uploaded}, verified intact`);
  });

  test('3 a tampered backup is detected and cannot be restored', async () => {
    const db = first.files.find((f) => f.endsWith('-database.sql.gz'))!;
    root(`cp ${bdir(uploaded)}/${db} /root/keep.gz && printf X | dd of=${bdir(uploaded)}/${db} bs=1 seek=20 conv=notrunc status=none`);
    try {
      const v = await api.sites.verify(sid, SITE, uploaded);
      assert.equal(v.intact, false);
      assert.match(v.problems.join(' '), /checksum mismatch/);
      api.setPrompter(new ScriptedPrompter([true, SITE]));
      await vscode.commands.executeCommand('baron.backups.restore', { serverId: sid, site: SITE, backupId: uploaded });
      assert.equal((await api.sites.status(sid, SITE))!.state, 'ready', 'refused: site untouched');
      notes.push(`3 tampered ${uploaded}: verify → ${v.problems.join('; ')}; restore refused, site ready`);
    } finally {
      root(`mv /root/keep.gz ${bdir(uploaded)}/${db}`);
    }
  });

  test('4 Restore: data and files back as at the backup; the state before is kept as a pre-restore backup', async () => {
    todo('after the backup');
    privateFile('after.txt');
    assert.equal(todos(), 2);
    api.setPrompter(new ScriptedPrompter([true, SITE]));
    const st = (await vscode.commands.executeCommand('baron.backups.restore', { serverId: sid, site: SITE, backupId: first.id })) as SiteRecord;
    assert.equal(st?.state, 'ready', JSON.stringify(st));
    assert.equal(todos(), 1, 'the ToDo written after the backup is gone');
    assert.deepEqual([fileOnDisk('before.txt'), fileOnDisk('after.txt')], ['yes', 'no'], 'files as at the backup');
    const pre = (await list()).find((b) => b.kind === 'pre-restore');
    assert.ok(pre, 'pre-restore backup');
    api.setPrompter(new ScriptedPrompter([true, SITE]));
    await vscode.commands.executeCommand('baron.backups.restore', { serverId: sid, site: SITE, backupId: pre.id });
    assert.equal(todos(), 2, 'and back again from the pre-restore backup');
    assert.equal(fileOnDisk('after.txt'), 'yes');
    const log = root(`grep -E "^(database restored|private/files restored|public/files restored|RESTORED)" /var/lib/baron/sites/${SLUG}/update.log | tail -n 8`);
    notes.push(`4 restore ${first.id} → ToDos 1, before.txt yes, after.txt no; restore ${pre.id} → ToDos 2, after.txt yes\n${log.trim()}`);
  });

  test('4b a plain Frappe backup (no manifest.json) → uploaded into ANOTHER site: data and the encryption key come along (1.1.2)', async () => {
    const cfg = (site: string) => JSON.parse(root(`docker exec baron-${site.replace(/\./g, '-')}-backend-1 cat /home/frappe/frappe-bench/sites/${site}/site_config.json`)) as { encryption_key: string };
    const str = (x: string) => (x.startsWith('"') ? (JSON.parse(x) as string) : x); // bench execute prints strings as they are
    const enc = str(frappe(`execute frappe.utils.password.encrypt --args '["vm7-secret"]'`));
    frappe(`execute frappe.db.set_default --args '${JSON.stringify(['baron_vm7', enc])}'`);
    api.setPrompter(new ScriptedPrompter([true]));
    const b = (await vscode.commands.executeCommand('baron.backups.now', { serverId: sid, site: SITE })) as BackupInfo;
    const dl = path.join(local, 'dl-' + b.id);
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.backups.download', { serverId: sid, site: SITE, backupId: b.id, localDir: dl });
    const plain = path.join(local, 'plain-frappe-backup');
    await fs.mkdir(plain);
    for (const f of (await fs.readdir(dl)).filter((x) => x !== 'manifest.json')) {
      await fs.copyFile(path.join(dl, f), path.join(plain, f));
    }
    const before = (await fs.readdir(plain)).sort();
    api.setPrompter(new ScriptedPrompter([SITE2, { pick: 'economy' }, { pick: 'small' }, PW, PW, true]));
    assert.equal(((await vscode.commands.executeCommand('baron.sites.new', { serverId: sid, hash12: h12 })) as SiteRecord)?.state, 'ready');
    const key1 = cfg(SITE).encryption_key;
    assert.notEqual(cfg(SITE2).encryption_key, key1, 'a new site has its own key');
    api.setPrompter(new ScriptedPrompter([true]));
    const up = (await vscode.commands.executeCommand('baron.backups.upload', { serverId: sid, site: SITE2, localDir: plain })) as string;
    assert.match(up, /^\d{8}-\d{6}-uploaded$/);
    assert.deepEqual((await fs.readdir(plain)).sort(), before, 'the local folder is not changed (no manifest.json written)');
    const man = JSON.parse(root(`cat /var/lib/baron/backups/mv-example-com/${up}/manifest.json`)) as { installedApps: string[]; versions: Record<string, string> };
    assert.deepEqual(man.installedApps, ['frappe']);
    assert.match(man.versions.frappe, /^\d+\.\d+/);
    api.setPrompter(new ScriptedPrompter([true, SITE2]));
    const st = (await vscode.commands.executeCommand('baron.backups.restore', { serverId: sid, site: SITE2, backupId: up })) as SiteRecord;
    assert.equal(st?.state, 'ready', JSON.stringify(st));
    assert.equal(cfg(SITE2).encryption_key, key1, 'the key of the site that made the backup');
    const f2 = (args: string) => root(`docker exec baron-mv-example-com-backend-1 ${BENCH} --site ${SITE2} ${args}`).trim().split('\n').pop()!;
    const stored = str(f2(`execute frappe.db.get_default --args '["baron_vm7"]'`));
    assert.equal(stored, enc, 'the stored value came with the data');
    assert.equal(str(f2(`execute frappe.utils.password.decrypt --args '${JSON.stringify([stored])}'`)), 'vm7-secret', 'saved passwords still decrypt');
    assert.equal(Number(f2(`execute frappe.db.count --args '["ToDo"]'`)), todos(), 'the data of the other site');
    const leaks = root(`grep -rlF -- ${shq(key1)} /var/lib/baron/sites/mv-example-com/ /var/log/baron/ 2>/dev/null | wc -l`).trim();
    assert.equal(leaks, '0', 'the key is in no Baron log');
    const log = root(`grep -E "^encryption key" /var/lib/baron/sites/mv-example-com/update.log | tail -n 1`).trim();
    api.setPrompter(new ScriptedPrompter([{ pick: 'delete' }, `delete ${SITE2}`, true, SITE2]));
    await vscode.commands.executeCommand('baron.sites.remove', { serverId: sid, site: SITE2 });
    notes.push(`4b plain Frappe backup (${before.length} files, manifest.json removed) of ${SITE} → Upload Backup into ${SITE2} as ${up} (apps ${man.installedApps.join(', ')}; folder unchanged) → restore: key = ${SITE}'s, stored secret decrypts, ToDos equal; key in no log\n${log}\n${SITE2} removed with its data`);
  });

  test('5 daily timer on the server; retention deletes only old scheduled backups; the timer survives a reboot', async () => {
    api.setPrompter(new ScriptedPrompter(['02', '2', '1', true]));
    await vscode.commands.executeCommand('baron.backups.schedule', { serverId: sid, site: SITE });
    const unit = `baron-site-${SLUG}-backup`;
    assert.match(root(`systemctl is-enabled ${unit}.timer; systemctl show -p TimersCalendar ${unit}.timer`), /enabled[\s\S]*OnCalendar=\*-\*-\* 02:00:00/);
    const manual = (await list()).filter((b) => b.kind !== 'scheduled').length;
    for (let i = 0; i < 3; i++) {
      root(`systemctl start ${unit}.service`, 1_800_000); // what the timer starts at 02:00
      await new Promise((r) => setTimeout(r, 1500));
    }
    const after = await list();
    assert.equal(after.filter((b) => b.kind === 'scheduled').length, 2, 'keep 2 daily (+ the newest of this week)');
    assert.equal(after.filter((b) => b.kind !== 'scheduled').length, manual, 'other kinds untouched');
    await api.connections.disconnectAll();
    try {
      root('systemctl reboot', 20_000);
    } catch {
      /* the connection drops */
    }
    await new Promise((r) => setTimeout(r, 20_000));
    await until(async () => vmsh('uptime', 15_000).includes('up'), 300_000, 'VM back');
    const t = await until(async () => { const x = root(`systemctl is-enabled ${unit}.timer; systemctl list-timers ${unit}.timer --no-legend`); return /enabled/.test(x) && /02:0[0-5]/.test(x) && x; }, 120_000, 'timer after reboot');
    notes.push(`5 schedule 02:00 keep 2+1: after 3 runs ${after.filter((b) => b.kind === 'scheduled').map((b) => b.id).join(', ')}; other kinds ${manual}; after reboot: ${t.trim().replace(/\s+/g, ' ')}`);
  });

  test('6 a backup from NEWER frappe is refused; the version-label override (typed) lets frappe alone through', async () => {
    await until(async () => (await api.sites.status(sid, SITE))?.services?.filter((c) => c.State === 'running').length === 7, 300_000, 'site up after reboot');
    const b = (await list()).find((x) => x.kind === 'manual')!;
    root(`cd ${bdir(b.id)} && python3 -c "import json; m=json.load(open('manifest.json')); m['versions']['frappe']='16.99.0'; json.dump(m, open('manifest.json','w'))"`);
    api.setPrompter(new ScriptedPrompter([true, SITE, { pick: false }]));
    await vscode.commands.executeCommand('baron.backups.restore', { serverId: sid, site: SITE, backupId: b.id });
    assert.equal((await api.sites.status(sid, SITE))!.state, 'ready', 'refused without the override');
    const p = new ScriptedPrompter([true, SITE, { pick: true }, 'version label correction', true, SITE]);
    api.setPrompter(p);
    const st = (await vscode.commands.executeCommand('baron.backups.restore', { serverId: sid, site: SITE, backupId: b.id })) as SiteRecord;
    assert.equal(st?.state, 'ready', JSON.stringify(st));
    assert.equal(p.remaining, 0);
    const audit = root("grep site-restore /var/log/baron/helper.jsonl | tail -n 2 | grep -o '\"allowVersionLabel\":[a-z]*\\|\"result\":\"[a-z]*\"' | tr '\\n' ' '");
    notes.push(`6 backup reporting frappe 16.99.0: refused; with the typed override → restored (${st.message}); audit: ${audit.trim()}`);
  });

  test('6b Delete Backup (id typed): removed from the server and from the list', async () => {
    const victim = (await list()).find((x) => x.kind === 'uploaded')!;
    api.setPrompter(new ScriptedPrompter([true, victim.id]));
    const deleted = await vscode.commands.executeCommand('baron.backups.delete', { serverId: sid, site: SITE, backupId: victim.id });
    assert.equal(deleted, victim.id);
    assert.match(root(`test -e ${bdir(victim.id)} && echo present || echo gone`), /gone/);
    assert.ok(!(await list()).some((x) => x.id === victim.id));
    notes.push(`6b deleted ${victim.id} (typed id) → gone on the server and from the list`);
  });

  test('7 leftovers: no running backup/site job units, empty upload staging', async () => {
    const left = root([
      "systemctl list-units --plain --no-legend 'baron-site-*' --state=active,activating | grep -v '\\.timer' | wc -l",
      `ls -A /var/lib/baron/uploads/${SLUG} 2>/dev/null | wc -l`,
    ].join('; ')).trim().split('\n');
    assert.deepEqual(left, ['0', '0']);
    notes.push(`7 leftovers: job units ${left[0]}, upload staging ${left[1]}`);
  });
});
