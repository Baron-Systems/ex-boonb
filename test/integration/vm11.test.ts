import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { UpdateAppReport } from '../../src/commands/rolloutCommands';
import type { BaronApi } from '../../src/extension';
import type { SiteRecord } from '../../src/sites/model';
import { ScriptedPrompter } from './scripted';

/**
 * Phase 11 (1.1.0) on REAL VMs (opt-in: npm run test:vm11; reset baron-test-build AND baron-test-docker first).
 * baron-test-build = the Build Server (environment test; profiles, builds, the private test app's git server and its
 * deploy key), baron-test-docker = a staging server that never builds and has no deploy key. A production server cannot
 * be a test target, so the pause before production is covered by the unit tests (phase11.test.ts).
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-server-manager';
const REPO = path.resolve(__dirname, '../../..');
const SCRIPT = path.join(REPO, 'test/vm/baron-vms.sh');
const SITE_B = 'test.shop11.example.com';
const SITE_D = 'staging.shop11.example.com';
const PW = 'Baron-Admin-11-Secret!';
const B = 'baron-test-build';
const D = 'baron-test-docker';

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
function vmsh(vm: string, cmd: string, input?: string, timeout = 900_000): string {
  return execFileSync(SCRIPT, ['ssh', vm, cmd], { input, encoding: 'utf8', timeout, maxBuffer: 256 * 1024 * 1024 });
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

(VM ? suite : suite.skip)('Phase 11 on REAL VMs: Build Server, automatic image copy, Add App, Update App', function () {
  this.timeout(7_200_000);
  let api: BaronApi;
  let sid = '';
  let pid = '';
  let privId = '';
  let h1 = '';
  let h2 = '';
  const notes: string[] = [];
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const root = (vm: string, cmd: string, timeout?: number) => vmsh(vm, `echo '${pw()}' | sudo -S -p '' bash -c ${shq(cmd)}`, undefined, timeout);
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
  /** BuildKit plain progress: was the RUN step containing `needle` taken from the cache? */
  const cached = (log: string, needle: string) => {
    const m = new RegExp(`^#(\\d+) \\[build [^\\]]*\\] RUN .*${needle}`, 'm').exec(log);
    assert.ok(m, `step "${needle}" in the build log`);
    return new RegExp(`^#${m![1]} CACHED$`, 'm').test(log);
  };
  const buildMinutes = (vm: string, h: string) => Number(JSON.parse(root(vm, `cat /var/lib/baron/build/${h}/manifest.json`)).timings.total / 60).toFixed(1);

  async function server(name: string, ip: string, fp: string, vm: string, environment: 'test' | 'staging'): Promise<string> {
    try {
      root(vm, 'systemctl start apt-daily.service apt-daily-upgrade.service', 1_800_000);
    } catch {
      /* the session may drop */
    }
    await until(async () => root(vm, "pgrep -fc '[/]usr/bin/unattended-upgrade|[a]pt.systemd.daily|[/]usr/bin/dpkg|[a]pt-get' || true", 30_000).trim() === '0'
      && root(vm, 'docker info --format ok', 30_000).trim() === 'ok', 1_800_000, `${vm}: updates finished, Docker up`, 10_000);
    const id = (await api.store.add({ name, host: ip, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!, useAgent: false, environment, testTarget: true, tags: ['vm'] })).id;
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
    for (const a of api.apps.list()) {
      await api.apps.remove(a.id);
    }
    sid = await server('VM Build', process.env.BARON_VM_BUILD_IP!, process.env.BARON_VM_BUILD_FP!, B, 'test');
    pid = await server('VM Docker', process.env.BARON_VM_DOCKER_IP!, process.env.BARON_VM_DOCKER_FP!, D, 'staging');
    assert.equal(await run('baron.buildServer.set', [], { serverId: sid }), 'VM Build');
    // the private test app: git server and deploy key on the Build Server ONLY
    vmsh(B, 'umask 077; cat > /tmp/baron-git-server.sh', readFileSync(path.join(REPO, 'test/integration/fixtures/git-server.sh'), 'utf8'));
    root(B, 'bash /tmp/baron-git-server.sh; rm -f /tmp/baron-git-server.sh');
    const ip = process.env.BARON_VM_BUILD_IP!;
    await run('baron.apps.add', [{ pick: -1 }, 'private_build', 'Default', '', `git@${ip}:/srv/git/private_build.git`, { pick: 'private' }, 'main', '']);
    privId = api.apps.list().find((a) => a.name === 'private_build')!.id;
    await run('baron.apps.setupKey', [{ pick: 'manual' }, process.env.BARON_VM_BUILD_FP!, true, true], { serverId: sid, appId: privId });
    const pub = vmsh(B, `cat /opt/baron/secrets/deploy/${privId}.pub`).trim().split(' ').slice(0, 2).join(' ');
    root(B, `echo 'restrict ${pub}' >> /srv/git/.ssh/authorized_keys`);
    // a profile and its first build WITHOUT naming a server: both go to the Build Server
    await run('baron.profiles.new', ['shop11', { pick: 'head' }, { pickMany: [] }, true]);
    assert.ok((await api.profiles.list(sid)).some((p) => p.id === 'p-shop11'), 'profile saved on the Build Server');
    h1 = (await api.profiles.list(sid)).find((p) => p.id === 'p-shop11')!.latest!.hash.slice(0, 12);
    assert.equal((await run<{ state: string }>('baron.profiles.buildImage', [true], { profileId: 'p-shop11' })).state, 'done');
    notes.push(`setup: Build Server VM Build; private_build on its git server (deploy key there only); profile p-shop11 rev 1 (frappe) → ${h1} in ${buildMinutes(B, h1)} min`);
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    await api?.connections.disconnectAll();
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    await fs.writeFile(path.join(REPO, 'test/vm/last-run-notes-11.txt'), notes.join('\n\n') + '\n');
  });

  test('1 New Site on the other server from the Build Server image: copied automatically, no profile and no build there', async () => {
    const st = await run<SiteRecord>('baron.sites.new', [SITE_D, { pick: 'economy' }, { pick: 'small' }, PW, PW, true, true], { serverId: pid, hash12: h1 });
    assert.equal(st.state, 'ready', JSON.stringify(st));
    assert.equal(imageId(D, h1), imageId(B, h1), 'byte-identical image');
    assert.equal(root(D, 'ls /opt/baron/profiles 2>/dev/null | wc -l').trim(), '0', 'no profile on the other server');
    assert.equal(root(D, 'ls /var/lib/baron/build 2>/dev/null | grep -c . || true').trim(), '1', 'only the imported image record');
    const b = await run<SiteRecord>('baron.sites.new', [SITE_B, { pick: 'economy' }, { pick: 'small' }, PW, PW, true], { serverId: sid, hash12: h1 });
    assert.equal(b.state, 'ready');
    notes.push(`1 ${SITE_D} on VM Docker from ${h1} (copied, same image id ${imageId(D, h1).slice(0, 19)}); ${SITE_B} on VM Build`);
  });

  test('2 Add App to Site: new revision with private_build → built on the Build Server (frappe layer cached) → update → install', async () => {
    const t0 = Date.now();
    const st = await run<SiteRecord>('baron.sites.addApp', [true], { serverId: sid, site: SITE_B, appIds: [privId] });
    const mins = ((Date.now() - t0) / 60000).toFixed(1);
    h2 = st.hash12;
    assert.notEqual(h2, h1);
    const rev = (await api.profiles.list(sid)).find((p) => p.id === 'p-shop11')!.latest!;
    assert.equal(rev.revision, 2);
    assert.deepEqual(rev.apps.map((a) => a.name), ['private_build']);
    const r1 = await api.profiles.read(sid, 'p-shop11', 1);
    assert.equal(rev.builder.baseImageDigest, r1.builder.baseImageDigest, 'base image pin kept');
    assert.equal(rev.framework.commit, r1.framework.commit, 'frappe commit kept');
    const log = await api.build.log(sid, h2);
    assert.equal(cached(log, 'frappe build --app frappe '), true, 'frappe layer from the cache');
    assert.equal(cached(log, 'frappe build --app private_build '), false);
    const c = await api.sites.check(sid, SITE_B);
    assert.ok(c.installedApps.some((a) => a.startsWith('private_build')), c.installedApps.join(','));
    notes.push(`2 Add App on ${SITE_B}: rev 2 → ${h2}; build ${buildMinutes(B, h2)} min (frappe layer CACHED); whole command ${mins} min; installed: ${c.installedApps.join(', ')}`);
  });

  test('3 Add App on the other server: the same revision and image reused, copied there, installed — no build, no deploy key there', async () => {
    const builds = root(B, 'ls /var/lib/baron/build | sort').trim();
    const st = await run<SiteRecord>('baron.sites.addApp', [true], { serverId: pid, site: SITE_D, appIds: [privId] });
    assert.equal(st.hash12, h2, 'the image of test 2');
    assert.deepEqual((await api.profiles.list(sid)).find((p) => p.id === 'p-shop11')!.revisions, [1, 2], 'no duplicate revision');
    assert.equal(root(B, 'ls /var/lib/baron/build | sort').trim(), builds, 'nothing built');
    assert.equal(imageId(D, h2), imageId(B, h2));
    assert.equal(root(D, 'ls /opt/baron/secrets/deploy 2>/dev/null | wc -l').trim(), '0', 'no deploy key on the other server');
    const c = await api.sites.check(pid, SITE_D);
    assert.ok(c.installedApps.some((a) => a.startsWith('private_build')));
    notes.push(`3 Add App on ${SITE_D}: rev 2 reused, ${h2} copied; VM Docker has no deploy key`);
  });

  test('4 Update App: a new commit → one build (only the app rebuilt) → every site that runs it, the Build Server\'s first', async () => {
    root(B, `runuser -u git -- sh -c 'set -e; w=$(mktemp -d); cd $w; git clone -q /srv/git/private_build.git r; cd r; printf "# v11\\n" >> README.md; git add -A; git -c user.email=t@example.invalid -c user.name=tester commit -qm "baron 11 update"; git push -q origin HEAD:main; rm -rf $w'`);
    const r = await run<UpdateAppReport>('baron.apps.update', [{ pickMany: 'all' }, true], { app: 'private_build' });
    assert.deepEqual(r.rows.map((x) => `${x.server}:${x.site}:${x.result}`), [`VM Build:${SITE_B}:done`, `VM Docker:${SITE_D}:done`]);
    const rev = (await api.profiles.list(sid)).find((p) => p.id === 'p-shop11')!.latest!;
    assert.equal(rev.revision, 3);
    const h3 = rev.hash.slice(0, 12);
    const log = await api.build.log(sid, h3);
    assert.equal(cached(log, 'frappe build --app frappe '), true);
    assert.equal(cached(log, 'frappe build --app private_build '), false);
    for (const [vm, site, id] of [[B, SITE_B, sid], [D, SITE_D, pid]] as const) {
      assert.equal((await api.sites.list(id)).find((x) => x.site === site)!.hash12, h3);
      // the containers were just recreated by the update: retry briefly
      await until(async () => /baron 11 update/.test(root(vm, `docker exec baron-${site.replace(/\./g, '-')}-backend-1 git -C ../apps/private_build log -1 --format=%s 2>&1`)), 120_000, `${site}: the new commit in the container`);
    }
    notes.push(`4 Update App private_build → rev 3 ${h3}: build ${buildMinutes(B, h3)} min (frappe CACHED); ${r.rows.map((x) => `${x.site} ${x.result}`).join(', ')}`);
  });

  test('5 leftovers: no exported archive, no incoming upload, nothing left in the build directories', async () => {
    for (const vm of [B, D]) {
      assert.equal(root(vm, 'find /var/lib/baron/images -type f 2>/dev/null | wc -l').trim(), '0', vm);
    }
    assert.equal(root(B, 'find /var/lib/baron/build -mindepth 2 -maxdepth 2 \\( -name src -o -name git -o -name home \\) | wc -l').trim(), '0');
    notes.push('5 no archive or upload left; no sources / git context / key copies left');
  });
});
