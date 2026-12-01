import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, mkdtempSync, readFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import type { SiteRecord } from '../../src/sites/model';
import { ScriptedPrompter } from './scripted';

/**
 * Phase 10 on REAL VMs (opt-in: npm run test:vm10; reset baron-test-build AND baron-test-docker first).
 * baron-test-build = test / staging server (builds), baron-test-docker = "production". The framework is pinned one commit
 * behind its branch head so that Deploy has a real new commit: copy image, production site, Clone to Staging (mails
 * muted), Dev Site (working copy + reload), Deploy to Staging (new revision → build → update), Promote (same image).
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-server-manager';
const REPO = path.resolve(__dirname, '../../..');
const SCRIPT = path.join(REPO, 'test/vm/baron-vms.sh');
const PROD = 'shop.example.com';
const STG = 'staging.shop.example.com';
const DEV = 'dev.example.com';
const PW = 'Baron-Admin-10-Secret!';
const BENCH = 'python -m frappe.utils.bench_helper frappe';
const slug = (s: string) => s.replace(/\./g, '-');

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

(VM ? suite : suite.skip)('Phase 10 on REAL VMs: image copy, staging, dev site, deploy, promote', function () {
  this.timeout(7_200_000);
  let api: BaronApi;
  let sid = '';
  let pid = '';
  let h1 = '';
  let h2 = '';
  let oldSha = '';
  const notes: string[] = [];
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const root = (vm: string, cmd: string, timeout?: number) => vmsh(vm, `echo '${pw()}' | sudo -S -p '' bash -c ${shq(cmd)}`, timeout);
  const B = 'baron-test-build';
  const D = 'baron-test-docker';
  const frappe = (vm: string, site: string, args: string) => root(vm, `docker exec baron-${slug(site)}-backend-1 ${BENCH} --site ${site} ${args}`).trim().split('\n').pop()!;
  const todos = (vm: string, site: string) => Number(frappe(vm, site, `execute frappe.db.count --args '["ToDo"]'`));
  const run = async <T>(cmd: string, answers: unknown[], arg?: unknown): Promise<T> => {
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
    return r;
  };
  const imageId = (vm: string, h: string) => root(vm, `docker image inspect --format '{{.Id}}' baron/frappe:${h}`).trim();

  async function server(name: string, ip: string, fp: string, vm: string): Promise<string> {
    try {
      root(vm, 'systemctl start apt-daily.service apt-daily-upgrade.service', 1_800_000);
    } catch {
      /* the session may drop */
    }
    await until(async () => root(vm, "pgrep -fc '[/]usr/bin/unattended-upgrade|[a]pt.systemd.daily|[/]usr/bin/dpkg|[a]pt-get' || true", 30_000).trim() === '0'
      && root(vm, 'docker info --format ok', 30_000).trim() === 'ok', 1_800_000, `${vm}: updates finished, Docker up`, 10_000);
    const id = (await api.store.add({ name, host: ip, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!, useAgent: false, environment: 'test', testTarget: true, tags: ['vm'] })).id;
    await run('baron.verifyHostKey', [{ pick: 'manual' }, fp], id);
    await run('baron.server.prepare', [{ pick: 'password' }, pw(), true], id);
    await run('baron.helper.install', [pw(), true, name], id);
    return id;
  }

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    sid = await server('VM Build', process.env.BARON_VM_BUILD_IP!, process.env.BARON_VM_BUILD_FP!, B);
    pid = await server('VM Docker', process.env.BARON_VM_DOCKER_IP!, process.env.BARON_VM_DOCKER_FP!, D);
    // 1.1.7: VM Build is the Build Server; production runs there and staging on VM Docker, so Deploy to Staging must build
    // on the Build Server and copy the image to the staging server (the case that failed before 1.1.7)
    assert.equal(await run('baron.buildServer.set', [], { serverId: sid }), 'VM Build');
    // the framework one commit behind its branch head: Deploy then has a real new commit to bring
    const tmp = mkdtempSync(path.join(os.tmpdir(), 'baron-vm10-'));
    execFileSync('git', ['clone', '-q', '--depth', '2', '--single-branch', '--branch', 'version-16+', 'https://github.com/Baron-Systems/frappe', tmp], { timeout: 900_000 });
    oldSha = execFileSync('git', ['-C', tmp, 'rev-parse', 'HEAD~1']).toString().trim();
    await fs.rm(tmp, { recursive: true, force: true });
    await run('baron.profiles.new', ['shop10', { pick: 'pin' }, oldSha, true], { serverId: sid });
    h1 = (await api.profiles.list(sid)).find((p) => p.id === 'p-shop10')!.latest!.hash.slice(0, 12);
    assert.equal((await run<{ state: string }>('baron.profiles.buildImage', [true], { serverId: sid, profileId: 'p-shop10' })).state, 'done');
    notes.push(`setup: framework Baron-Systems/frappe version-16+ pinned to HEAD~1 ${oldSha.slice(0, 12)}; image ${h1} on VM Build`);
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    await api?.connections.disconnectAll();
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    await fs.writeFile(path.join(REPO, 'test/vm/last-run-notes-10.txt'), notes.join('\n\n') + '\n');
  });

  test('1 Copy Image to Server: byte-identical image on the other server (no build there)', async () => {
    const r = await run<{ hash12: string; size: number }>('baron.images.copyTo', [true], { serverId: sid, hash12: h1, targetServerId: pid });
    assert.ok(r.size > 100 * 1024 * 1024);
    assert.equal(imageId(D, h1), imageId(B, h1), 'same image id');
    assert.equal((await api.build.status(pid, h1))?.state, 'done', 'known like a local build');
    assert.equal(root(B, 'ls /var/lib/baron/images 2>/dev/null | wc -l').trim(), '0', 'export file dropped');
    assert.equal(root(D, 'ls /var/lib/baron/images/incoming 2>/dev/null | wc -l').trim(), '0', 'staging cleaned');
    notes.push(`1 copy ${h1}: ${Math.round(r.size / 1024 / 1024)} MiB, id ${imageId(D, h1).slice(0, 19)} on both`);
  });

  test('2 production site on the Build Server', async () => {
    const st = await run<SiteRecord>('baron.sites.new', [PROD, { pick: 'economy' }, { pick: 'small' }, PW, PW, true], { serverId: sid, hash12: h1 });
    assert.equal(st.state, 'ready', JSON.stringify(st));
    frappe(B, PROD, `execute frappe.client.insert --args '${JSON.stringify([{ doctype: 'ToDo', description: 'customer data' }])}'`);
    notes.push(`2 ${PROD} on VM Build: ToDos ${todos(B, PROD)}`);
  });

  test('3 Clone to Staging: the data on the other server, mails muted and scheduler off before the data arrives', async () => {
    const st = await run<SiteRecord & { staging?: unknown }>('baron.staging.clone', [true, STG], { serverId: sid, site: PROD, targetServerId: pid, targetSite: STG });
    assert.equal(st.state, 'ready', st.message);
    assert.ok(st.staging);
    assert.equal(todos(D, STG), todos(B, PROD));
    const cfg = JSON.parse(root(D, `docker exec baron-${slug(STG)}-backend-1 cat /home/frappe/frappe-bench/sites/${STG}/site_config.json`));
    assert.equal(cfg.mute_emails, 1);
    assert.equal((await api.sites.check(pid, STG)).scheduler, false);
    assert.equal(todos(B, PROD), 1, 'production untouched');
    notes.push(`3 staging ${STG} on VM Docker: ToDos ${todos(D, STG)}; mute_emails ${cfg.mute_emails}; scheduler off`);
  });

  test('4 Dev Site: working copy with git (https remote, branch), owned by the SSH user, writable by the containers, live reload', async () => {
    const created = await run<SiteRecord>('baron.sites.new', [DEV, { pick: 'economy' }, { pick: 'small' }, PW, PW, true], { serverId: sid, hash12: h1 });
    assert.equal(created.state, 'ready');
    const st = await run<{ dev: { dir: string } }>('baron.dev.make', [true], { serverId: sid, site: DEV, apps: ['frappe'], noOpen: true });
    const dir = `${st.dev.dir}/frappe`;
    assert.match(dir, /^\/home\/baron\/baron-dev\/dev-example-com\/frappe$/);
    const git = vmsh(B, `cd ${dir} && stat -c %U . && git remote get-url origin && git rev-parse --abbrev-ref HEAD && git rev-parse HEAD`).trim().split('\n');
    assert.deepEqual(git.slice(0, 3), ['baron', 'https://github.com/Baron-Systems/frappe', 'version-16+']);
    assert.equal(git[3], oldSha, 'the exact commit of the image');
    vmsh(B, `printf '%s\\n' 'import frappe' '' '@frappe.whitelist(allow_guest=True)' 'def ping():' '    return "dev-ok"' > ${dir}/frappe/baron_dev_probe.py`);
    const ping = () => root(B, `docker exec baron-${slug(DEV)}-backend-1 python -c "import urllib.request as u; print(u.urlopen(u.Request('http://frontend:8080/api/method/frappe.baron_dev_probe.ping', headers={'Host': '${DEV}'}), timeout=10).read().decode())"`);
    const out = await until(async () => (/dev-ok/.test(ping()) ? ping() : undefined), 180_000, 'the edited code to be live');
    root(B, `docker exec baron-${slug(DEV)}-backend-1 touch /home/frappe/frappe-bench/apps/frappe/frappe/zz_written_by_container`);
    vmsh(B, `rm ${dir}/frappe/zz_written_by_container ${dir}/frappe/baron_dev_probe.py && cd ${dir} && git status --porcelain | wc -l`);
    assert.equal(vmsh(B, `cd ${dir} && git status --porcelain | wc -l`).trim(), '0');
    // 1.12.2 (baron-builder/4): Build Assets on the real image — a JS change in the working copy is built and served
    const marker = `baron_assets_ok_${Date.now()}`;
    vmsh(B, `printf '\\nwindow.${marker} = 1;\\n' >> ${dir}/frappe/public/js/desk.bundle.js`);
    await run('baron.dev.buildAssets', [true], { serverId: sid, site: DEV });
    const built = vmsh(B, `grep -l ${marker} ${dir}/frappe/public/dist/js/desk.bundle.*.js | head -n 1`).trim();
    assert.match(built, /\/desk\.bundle\.[A-Z0-9]+\.js$/, 'the edited bundle was built');
    const served = root(B, `docker exec baron-${slug(DEV)}-backend-1 python -c "import urllib.request as u; print(u.urlopen(u.Request('http://frontend:8080/assets/frappe/dist/js/${built.split('/').pop()}', headers={'Host': '${DEV}'}), timeout=10).read().decode().count('${marker}'))"`).trim();
    assert.equal(served, '1', 'and served by the site');
    vmsh(B, `cd ${dir} && git checkout -q -- frappe/public/js/desk.bundle.js`);
    const target = await run<string>('baron.dev.open', [], { serverId: sid, site: DEV, noOpen: true });
    assert.equal(target, `vscode-remote://ssh-remote+baron%40${process.env.BARON_VM_BUILD_IP}${st.dev.dir}`);
    assert.equal(root(B, `docker exec baron-${slug(DEV)}-backend-1 ${BENCH} --site ${DEV} execute frappe.conf.get --args '["developer_mode"]'`).trim().split('\n').pop(), '1');
    notes.push(`4 dev: ${dir} (${git.slice(0, 3).join(', ')}, ${git[3].slice(0, 12)}); probe answered ${out.trim()} after a save; container + SSH user both write; ${target}\n  Build Assets: JS edit → ${built.split('/').pop()} built and served`);
  });

  test('5 (1.1.7) Deploy to Staging on a server that is NOT the Build Server: revision 2 saved and built on the Build Server → copied → staging updated', async () => {
    const r = await run<{ hash12: string; revision: number; site: SiteRecord }>('baron.deploy.staging', [true], { serverId: pid, site: STG, app: 'frappe' });
    h2 = r.hash12;
    assert.equal(r.revision, 2);
    assert.notEqual(h2, h1);
    assert.equal(r.site.hash12, h2);
    const rev = await api.profiles.read(sid, 'p-shop10', 2);
    assert.notEqual(rev.framework.commit, oldSha);
    assert.deepEqual((await api.profiles.list(pid)).map((p) => p.id), [], 'no profile on the staging server');
    assert.equal(root(D, `grep -c '"verb": *"build-start"' /var/log/baron/helper.jsonl || true`).trim(), '0', 'nothing built on the staging server');
    assert.equal(imageId(D, h2), imageId(B, h2), 'the Build Server image, copied byte-identical');
    assert.equal((await api.sites.check(pid, STG)).scheduler, false, 'still a staging copy after the update');
    assert.equal(todos(D, STG), 1);
    notes.push(`5 deploy on VM Docker: frappe ${oldSha.slice(0, 12)} → ${rev.framework.commit.slice(0, 12)}; rev 2 saved + image ${h2} built on VM Build, copied (id ${imageId(D, h2).slice(0, 19)}); ${STG} updated, scheduler still off`);
  });

  test('6 Promote: the SAME image to production, production site updated, its data kept', async () => {
    const r = await run<Array<{ site: string; state: string }>>('baron.deploy.promote', [true, 'VM Build'], { serverId: pid, site: STG, targetServerId: sid, sites: [PROD] });
    assert.deepEqual(r, [{ site: PROD, state: 'ready' }]);
    assert.equal(imageId(D, h2), imageId(B, h2), 'byte-identical image');
    const st = await api.sites.status(sid, PROD);
    assert.equal(st!.hash12, h2);
    assert.equal(todos(B, PROD), 1);
    assert.equal((await api.sites.check(sid, PROD)).scheduler, true, 'production keeps its scheduler');
    notes.push(`6 promote ${h2} from VM Docker: id ${imageId(B, h2).slice(0, 19)} on both; ${PROD} updated (ToDos ${todos(B, PROD)}, scheduler on)`);
  });
});
