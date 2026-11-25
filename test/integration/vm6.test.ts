import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import type { SiteRecord } from '../../src/sites/model';
import { ScriptedPrompter } from './scripted';

/**
 * Phase 6 on a REAL VM (opt-in: npm run test:vm6; reset baron-test-build first). Three images of ONE profile
 * (frappe version-16+ + the private test app on the VM's git server): v1, v2 (a patch that must run in migrate) and
 * v3 (a patch that fails). Update v1→v2, refused downgrade, failed update to v3 (site stays stopped), Rollback,
 * Change Size, Remove Unused Images.
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-frappe-manager';
const REPO = path.resolve(__dirname, '../../..');
const SCRIPT = path.join(REPO, 'test/vm/baron-vms.sh');
const VMNAME = 'baron-test-build';
const SITE = 'upd.example.com';
const PW = 'Baron-Admin-6-Secret!';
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

(VM ? suite : suite.skip)('Phase 6 on a REAL VM: site updates', function () {
  this.timeout(3_600_000);
  let api: BaronApi;
  let sid = '';
  const h: Record<'v1' | 'v2' | 'v3', string> = { v1: '', v2: '', v3: '' };
  const notes: string[] = [];
  const IP = process.env.BARON_VM_BUILD_IP!;
  const FP = process.env.BARON_VM_BUILD_FP!;
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const root = (cmd: string, timeout?: number) => vmsh(`echo '${pw()}' | sudo -S -p '' bash -c ${shq(cmd)}`, timeout);
  const status = async () => (await api.sites.status(sid, SITE))!;
  const svcUp = (s: SiteRecord) => (s.services ?? []).filter((c) => c.State === 'running').map((c) => c.Service).sort();
  const backend = 'baron-upd-example-com-backend-1';
  const frappe = (args: string) => root(`docker exec ${backend} ${BENCH} --site ${SITE} ${args}`).trim();
  const todos = () => Number(frappe(`execute frappe.db.count --args '["ToDo"]'`).split('\n').pop());
  /** Commit files to the private test app on the VM's git server (the "developer pushes a change"). */
  /** Commit files to the private test app on the VM's git server, as its owner (the "developer pushes a change"). */
  const push = (msg: string, files: Record<string, string>) => root([
    'set -e', 'W=$(mktemp -d)', 'chown git $W', 'G="sudo -u git env HOME=$W git"', '$G clone -q /srv/git/private_build.git $W/r', 'cd $W/r',
    ...Object.entries(files).map(([f, c]) => `mkdir -p "$(dirname ${f})" && printf %s ${shq(Buffer.from(c).toString('base64'))} | base64 -d > ${f}`),
    'chown -R git $W',
    `$G -c user.email=t@example.invalid -c user.name=tester add -A && $G -c user.email=t@example.invalid -c user.name=tester commit -qm ${shq(msg)}`,
    '$G push -q origin HEAD:main', 'cd /', 'rm -rf $W',
  ].join('\n'));
  const build = async (rev: number): Promise<string> => {
    const r = (await api.profiles.list(sid)).find((p) => p.id === 'p-upd')!;
    const latest = r.latest!;
    assert.equal(latest.revision, rev);
    api.setPrompter(new ScriptedPrompter([true]));
    const st = (await vscode.commands.executeCommand('baron.profiles.buildImage', { serverId: sid, profileId: 'p-upd' })) as { state: string };
    assert.equal(st.state, 'done', `image rev ${rev} built`);
    return latest.hash.slice(0, 12);
  };
  const newRevision = async () => {
    api.setPrompter(new ScriptedPrompter([{ pick: 'head' }, { pickMany: ['● private_build — Default'] }, { pick: 'head' }, true]));
    await vscode.commands.executeCommand('baron.profiles.newRevision', { serverId: sid, p: { id: 'p-upd' } });
  };
  const PATCH_V2 = 'import frappe\n\n\ndef execute():\n    frappe.db.set_default("baron_v2_mark", "applied")\n';
  const PATCH_V3 = 'def execute():\n    raise Exception("boom from v3 (test)")\n';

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
    vmsh('umask 077; cat > /tmp/baron-git-server.sh', 900_000, readFileSync(path.join(REPO, 'test/integration/fixtures/git-server.sh'), 'utf8'));
    root('bash /tmp/baron-git-server.sh; rm -f /tmp/baron-git-server.sh');
    sid = (await api.store.add({ name: 'VM Build', host: IP, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!, useAgent: false, environment: 'test', testTarget: true, tags: ['vm'] })).id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, FP]));
    await vscode.commands.executeCommand('baron.verifyHostKey', sid);
    api.setPrompter(new ScriptedPrompter([{ pick: 'password' }, pw(), true]));
    await vscode.commands.executeCommand('baron.server.prepare', sid);
    api.setPrompter(new ScriptedPrompter([pw(), true, 'VM Build']));
    await vscode.commands.executeCommand('baron.helper.install', sid);
    assert.equal(api.helper.get(sid)!.state, 'helper-verified');
    api.setPrompter(new ScriptedPrompter([{ pick: -1 }, 'private_build', 'Default', '', `git@${IP}:/srv/git/private_build.git`, { pick: 'private' }, 'main', '']));
    await vscode.commands.executeCommand('baron.apps.add');
    const privId = api.apps.list().find((a) => a.name === 'private_build')!.id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, FP, true, true]));
    await vscode.commands.executeCommand('baron.apps.setupKey', { serverId: sid, appId: privId });
    const pub = vmsh(`cat /opt/baron/secrets/deploy/${privId}.pub`).trim().split(' ').slice(0, 2).join(' ');
    root(`echo 'restrict ${pub}' >> /srv/git/.ssh/authorized_keys`);
    api.setPrompter(new ScriptedPrompter(['upd', { pick: 'head' }, { pickMany: ['private_build — Default'] }, { pick: 'head' }, true]));
    await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
    h.v1 = await build(1);
    push('v2: a patch that migrate must run', {
      'private_build/__init__.py': '__version__ = "1.1.0"\n', 'private_build/patches.txt': 'private_build.patches.v2_mark\n',
      'private_build/patches/__init__.py': '', 'private_build/patches/v2_mark.py': PATCH_V2,
    });
    await newRevision();
    h.v2 = await build(2);
    push('v3: a patch that fails', {
      'private_build/__init__.py': '__version__ = "1.2.0"\n', 'private_build/patches.txt': 'private_build.patches.v2_mark\nprivate_build.patches.v3_boom\n',
      'private_build/patches/v3_boom.py': PATCH_V3,
    });
    await newRevision();
    h.v3 = await build(3);
    api.setPrompter(new ScriptedPrompter([SITE, { pick: 'economy' }, { pick: 'small' }, { pickMany: ['private_build'] }, PW, PW, true]));
    const st = (await vscode.commands.executeCommand('baron.sites.new', { serverId: sid, hash12: h.v1 })) as SiteRecord;
    assert.equal(st?.state, 'ready', JSON.stringify(st));
    frappe(`execute frappe.client.insert --args '[{"doctype": "ToDo", "description": "written on v1"}]'`);
    notes.push(`setup: images v1 ${h.v1}, v2 ${h.v2}, v3 ${h.v3} (profile p-upd rev 1-3); site ${SITE} on v1 with private_build; ToDos ${todos()}`);
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    await api?.connections.disconnectAll();
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    await fs.writeFile(path.join(REPO, 'test/vm/last-run-notes-6.txt'), notes.join('\n\n') + '\n');
  });

  test('1 Update v1 → v2: pre-update backup, migrate runs the new patch, data kept, assets served, site answers', async () => {
    const t0 = Date.now();
    api.setPrompter(new ScriptedPrompter([true]));
    const st = (await vscode.commands.executeCommand('baron.sites.update', { serverId: sid, site: SITE, hash12: h.v2 })) as SiteRecord;
    const secs = Math.round((Date.now() - t0) / 1000);
    assert.equal(st?.state, 'ready', JSON.stringify(st));
    assert.equal(st.hash12, h.v2);
    assert.equal(st.previous?.hash12, h.v1);
    assert.match(root(`ls ${st.previous!.backup}`), /-database\.sql\.gz/);
    assert.equal(frappe(`execute frappe.db.get_default --args '["baron_v2_mark"]'`).split('\n').pop(), 'applied', 'the v2 patch ran in migrate');
    assert.equal(todos(), 1, 'data kept');
    assert.deepEqual(st.toVersions?.private_build, '1.1.0');
    const url = (await vscode.commands.executeCommand('baron.sites.open', { serverId: sid, site: SITE, noBrowser: true })) as string;
    const login = await (await fetch(`${url}/login`)).text();
    const css = /\/assets\/[^"]+\.css/.exec(login)![0];
    assert.equal((await fetch(url + css)).status, 200, 'assets from the new image');
    const log = root(`grep -E "^(backup →|assets refreshed|UPDATED)" /var/lib/baron/sites/upd-example-com/update.log`);
    frappe(`execute frappe.client.insert --args '[{"doctype": "ToDo", "description": "written on v2"}]'`);
    notes.push(`1 update v1→v2 in ${secs}s (server ${st.updatedIn}s): patch mark ${'applied'}, ToDos kept, ${css} 200\n${log.trim()}`);
  });

  test('2 a downgrade (v1) is refused; the site keeps running', async () => {
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.sites.update', { serverId: sid, site: SITE, hash12: h.v1 });
    const st = await status();
    assert.equal(st.state, 'ready');
    assert.equal(st.hash12, h.v2);
    const audit = root('grep site-update /var/log/baron/helper.jsonl | tail -n 1');
    assert.match(audit, /"code":"policy"/);
    notes.push(`2 downgrade to v1 refused (helper audit: ${/"result":"[a-z]+"/.exec(audit)?.[0]}); site still on v2, ready`);
  });

  test('3 update to v3 with a failing patch: the site stays STOPPED with the error (no old code on a half-migrated DB)', async () => {
    api.setPrompter(new ScriptedPrompter([true]));
    const st = (await vscode.commands.executeCommand('baron.sites.update', { serverId: sid, site: SITE, hash12: h.v3 })) as SiteRecord;
    assert.equal(st?.state, 'update-failed', JSON.stringify(st));
    assert.match(st.message ?? '', /migrate failed .* the site stays stopped/);
    assert.deepEqual(svcUp(st), ['redis-cache', 'redis-queue'], 'all application containers stopped');
    assert.equal(st.previous?.hash12, h.v2);
    const err = root('grep -c "boom from v3" /var/lib/baron/sites/upd-example-com/update.log');
    assert.notEqual(err.trim(), '0', 'the patch error is in the log');
    notes.push(`3 update to v3 → ${st.state}: "${st.message}"; running: ${svcUp(st).join(', ')}`);
  });

  test('4 Rollback Update: database and files restored with the site credentials, previous image, site answers', async () => {
    api.setPrompter(new ScriptedPrompter([true, SITE]));
    const st = (await vscode.commands.executeCommand('baron.sites.rollback', { serverId: sid, site: SITE })) as SiteRecord;
    assert.equal(st?.state, 'ready', JSON.stringify(st));
    assert.equal(st.hash12, h.v2);
    assert.equal(st.previous ?? null, null);
    assert.equal(todos(), 2, 'both ToDos (v1 and v2) — the database as of the v3 pre-update backup');
    assert.equal(frappe(`execute frappe.db.get_default --args '["baron_v2_mark"]'`).split('\n').pop(), 'applied');
    const log = root(`grep -E "^(database restored|private/files restored|public/files restored|ROLLED BACK)" /var/lib/baron/sites/upd-example-com/update.log`);
    assert.match(log, /database restored from .*-database\.sql\.gz/);
    const url = (await vscode.commands.executeCommand('baron.sites.open', { serverId: sid, site: SITE, noBrowser: true })) as string;
    assert.match(await (await fetch(`${url}/api/method/ping`)).text(), /pong/);
    notes.push(`4 rollback → ${st.state} on v2; ToDos ${todos()}; ${st.message}\n${log.trim()}`);
  });

  test('5 Change Size: Small → Medium (4 web workers, higher limits); the site answers', async () => {
    api.setPrompter(new ScriptedPrompter([{ pick: 'medium' }, true]));
    await vscode.commands.executeCommand('baron.sites.resize', { serverId: sid, site: SITE });
    const st = await status();
    assert.equal(st.tier, 'medium');
    const cmd = root(`docker inspect -f '{{json .Config.Cmd}} {{.HostConfig.Memory}}' ${backend}`);
    assert.match(cmd, /"-w","4"/);
    assert.match(cmd, / 1342177280$/m, '1280 MiB');
    const url = (await vscode.commands.executeCommand('baron.sites.open', { serverId: sid, site: SITE, noBrowser: true })) as string;
    await until(async () => /pong/.test(await (await fetch(`${url}/api/method/ping`)).text()), 120_000, 'ping after resize', 2000);
    notes.push(`5 resize → medium: ${cmd.trim()}`);
  });

  test('6 Remove Unused Images: only v1 is removable (v2 runs the site, v3 is the latest build); image-rm refuses a used image', async () => {
    const imgs = await api.sites.images(sid);
    const flags = Object.fromEntries(imgs.map((i) => [i.tag, i.removable]));
    assert.deepEqual(flags, { [h.v1]: true, [h.v2]: false, [h.v3]: false });
    api.setPrompter(new ScriptedPrompter([{ pickMany: [`baron/frappe:${h.v1}`] }, true, `baron/frappe:${h.v1}`]));
    const removed = (await vscode.commands.executeCommand('baron.images.removeUnused', { serverId: sid })) as string[];
    assert.deepEqual(removed, [h.v1]);
    assert.match(root(`docker image inspect baron/frappe:${h.v1} >/dev/null 2>&1 && echo present || echo gone`), /gone/);
    const id = root(`docker image inspect -f '{{.Id}}' baron/frappe:${h.v2}`).trim();
    const direct = vmsh(`sudo -n /opt/baron/bin/baron-helper image-rm ${id}; echo rc=$?`);
    assert.match(direct, /used by a site \(or kept for its rollback\)/);
    assert.match(direct, /rc=65/);
    notes.push(`6 images: ${JSON.stringify(flags)}; removed ${removed.join(', ')}; image-rm of v2 → ${/"message": "[^"]+"/.exec(direct)?.[0]}`);
  });
});
