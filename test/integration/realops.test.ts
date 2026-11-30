import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { DrillReport } from '../../src/commands/backupCommands';
import type { BaronApi } from '../../src/extension';
import type { SiteRecord } from '../../src/sites/model';
import { ScriptedPrompter } from './scripted';

/**
 * 1.0.0 on the owner's REAL disposable test server (opt-in ONLY: npm run test:realops, after the owner's approval; same
 * real.env as test:real, no Cloudflare needed). Phases 9 and 10 on a real LXC server behind NAT: a new site has its
 * scheduler on, maintenance buttons, restore drill, Clone to Staging on the same server, Dev Site; everything removed.
 */
const REAL = process.env.BARON_REAL === '1';
const EXT_ID = 'baron-systems.baron-server-manager';
const REPO = path.resolve(__dirname, '../../..');
const SITE = 'ops.example.com';
const STG = 'staging.ops.example.com';
const PW = 'Baron-Real-Ops-Secret!';
const E = (k: string) => {
  const v = process.env[k];
  if (!v) {
    throw new Error(`${k} missing in real.env`);
  }
  return v;
};

(REAL ? suite : suite.skip)('REAL server: 1.0.0 operations (drill, maintenance, staging, dev site)', function () {
  this.timeout(3_600_000);
  let api: BaronApi;
  let sid = '';
  const notes: string[] = [];
  const sudo = () => readFileSync(E('BARON_REAL_SUDO_FILE'), 'utf8').trim();
  const ssh = (cmd: string) => execFileSync('ssh', ['-i', E('BARON_REAL_KEY'), '-o', 'BatchMode=yes', '-o', `UserKnownHostsFile=${E('BARON_REAL_KNOWN_HOSTS')}`, '-o', 'StrictHostKeyChecking=yes', `${E('BARON_REAL_USER')}@${E('BARON_REAL_IP')}`, cmd], { encoding: 'utf8', timeout: 600_000 });
  const root = (cmd: string) => ssh(`echo '${sudo()}' | sudo -S -p '' bash -c '${cmd.replace(/'/g, `'\\''`)}'`);
  const run = async <T>(cmd: string, answers: unknown[], arg?: unknown, setup = false): Promise<T> => {
    const p = new ScriptedPrompter(answers as never);
    api.setPrompter(p);
    const before = api.commandErrors().at(-1);
    const n = api.commandErrors().length;
    const r = (await vscode.commands.executeCommand(cmd, arg)) as T;
    const errs = api.commandErrors();
    if (errs.length !== n || errs.at(-1) !== before) {
      throw new Error(`${cmd} failed: ${errs.at(-1)} (asked: ${p.asked.join(' | ')})`);
    }
    // setup steps depend on the server's earlier state (already prepared, helper current…): only later steps must use every answer
    assert.ok(setup || p.remaining === 0, `${cmd}: unused answers (asked: ${p.asked.join(' | ')})`);
    return r;
  };
  const remove = async (site: string) => {
    if ((await api.sites.list(sid)).some((x) => x.site === site)) {
      await run('baron.sites.remove', [{ pick: 'delete' }, `delete ${site}`, true, site], { serverId: sid, site });
    }
  };

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    sid = (await api.store.add({ name: 'Real test', host: E('BARON_REAL_IP'), port: 22, username: E('BARON_REAL_USER'), identityFile: E('BARON_REAL_KEY'), useAgent: false, environment: 'test', testTarget: true, tags: ['real'] })).id;
    await run('baron.verifyHostKey', [{ pick: 'manual' }, E('BARON_REAL_FP')], sid);
    await run('baron.server.prepare', [{ pick: 'password' }, sudo(), true], sid, true);
    await run('baron.helper.install', [sudo(), true, 'Real test'], sid, true);
    assert.equal(api.helper.get(sid)!.state, 'helper-verified');
    // 1.1.0: this server is the Build Server; a revision for the layered builder with yarn (baron-builder/4) when the last one is older
    await run('baron.buildServer.set', [], { serverId: sid }, true);
    if (!(await api.profiles.list(sid)).some((x) => x.id === 'p-real1')) {
      await run('baron.profiles.new', ['real1', { pick: 'head' }, { pickMany: [] }, true], { serverId: sid }, true);
    }
    if ((await api.profiles.list(sid)).find((p) => p.id === 'p-real1')!.latest!.builder.version !== 'baron-builder/4') {
      await run('baron.profiles.newRevision', [{ pick: 'keep' }, { pickMany: [] }, true], { serverId: sid, profileId: 'p-real1' }, true);
    }
    const h = (await api.profiles.list(sid)).find((p) => p.id === 'p-real1')!.latest!.hash.slice(0, 12);
    assert.equal((await run<{ state: string }>('baron.profiles.buildImage', [true], { serverId: sid, profileId: 'p-real1' })).state, 'done');
    for (const s of [STG, SITE]) {
      await remove(s);
    }
    const st = await run<SiteRecord>('baron.sites.new', [SITE, { pick: 'economy' }, { pick: 'small' }, PW, PW, true], { serverId: sid, hash12: h });
    assert.equal(st.state, 'ready', JSON.stringify(st));
    const rev = (await api.profiles.list(sid)).find((p) => p.id === 'p-real1')!.latest!;
    assert.equal(rev.builder.version, 'baron-builder/4');
    notes.push(`setup: server ${E('BARON_REAL_IP')} = Build Server (helper ${api.helper.get(sid)!.version}), p-real1 rev ${rev.revision} (${rev.builder.version}), image ${h}, site ${SITE}`);
  });

  suiteTeardown(async () => {
    try {
      if (process.env.BARON_REALOPS_KEEP === '1') {
        notes.push('cleanup skipped (BARON_REALOPS_KEEP=1, diagnosis)');
        return;
      }
      for (const s of [STG, SITE]) {
        await remove(s);
      }
      ssh(`rm -rf ~/baron-dev/${SITE.replace(/\./g, '-')}`);
      notes.push(`cleanup: ${STG} and ${SITE} removed with their data; ~/baron-dev copy removed; sites left: ${(await api.sites.list(sid)).filter((x) => x.state !== 'removed').map((x) => x.site).join(', ') || 'none'}`);
    } finally {
      api?.setPrompter(undefined);
      await api?.connections.disconnectAll();
      await fs.writeFile(path.join(REPO, 'test/vm/last-run-notes-realops.txt'), notes.join('\n\n') + '\n');
    }
  });

  test('1 a new site runs its scheduler (1.0.0 fix); maintenance buttons on the real server', async () => {
    assert.equal((await api.sites.check(sid, SITE)).scheduler, true);
    await run('baron.sites.clearCache', [true], { serverId: sid, site: SITE });
    await run('baron.sites.maintenanceOn', [true], { serverId: sid, site: SITE });
    const code = () => root(`docker exec baron-ops-example-com-backend-1 python -c "import urllib.request as u,urllib.error as e
try: print(u.urlopen(u.Request('http://frontend:8080/', headers={'Host': '${SITE}'}), timeout=10).status)
except e.HTTPError as x: print(x.code)"`).trim();
    assert.equal(code(), '503');
    await run('baron.sites.maintenanceOff', [true], { serverId: sid, site: SITE });
    assert.equal(code(), '200');
    notes.push('1 scheduler on after creation; clear cache; maintenance 503 → 200');
  });

  test('2 Restore Drill on the real server', async () => {
    const b = await run<{ id: string }>('baron.backups.now', [true], { serverId: sid, site: SITE });
    const r = await run<DrillReport>('baron.backups.drill', [true, SITE], { serverId: sid, site: SITE, backupId: b.id });
    assert.equal(r.ok, true, JSON.stringify(r.steps));
    assert.equal(root('ls /var/lib/baron/sites /var/lib/baron/backups | grep -c drill || true').trim(), '0');
    notes.push(`2 drill ${b.id}: ${r.steps.map((s) => `${s.step} ${s.ok ? '✔' : '✖'} ${s.seconds}s`).join(' · ')}`);
  });

  test('3 Clone to Staging on the same server (backup copy path): mails muted, scheduler off', async () => {
    const st = await run<SiteRecord & { staging?: unknown }>('baron.staging.clone', [true, STG], { serverId: sid, site: SITE, targetServerId: sid, targetSite: STG });
    assert.equal(st.state, 'ready', st.message);
    assert.equal((await api.sites.check(sid, STG)).scheduler, false);
    assert.equal((await api.sites.check(sid, SITE)).scheduler, true, 'the original keeps its scheduler');
    notes.push(`3 staging ${STG} on the same server: scheduler off; ${SITE} unchanged`);
  });

  test('4 Dev Site: working copy, live reload, git ready for Remote-SSH', async () => {
    const st = await run<{ dev: { dir: string } }>('baron.dev.make', [true], { serverId: sid, site: SITE, apps: ['frappe'], noOpen: true });
    const dir = `${st.dev.dir}/frappe`;
    const git = ssh(`cd ${dir} && git remote get-url origin && git rev-parse --abbrev-ref HEAD`).trim().split('\n');
    assert.deepEqual(git, ['https://github.com/Baron-Systems/frappe', 'version-16+']);
    ssh(`printf '%s\\n' 'import frappe' '' '@frappe.whitelist(allow_guest=True)' 'def ping():' '    return "real-dev-ok"' > ${dir}/frappe/baron_dev_probe.py`);
    const ping = () => root(`docker exec baron-ops-example-com-backend-1 python -c "import urllib.request as u; print(u.urlopen(u.Request('http://frontend:8080/api/method/frappe.baron_dev_probe.ping', headers={'Host': '${SITE}'}), timeout=10).read().decode())"`);
    let out = '';
    for (let i = 0; i < 60 && !/real-dev-ok/.test(out); i++) {
      await new Promise((r) => setTimeout(r, 3000));
      out = (() => {
        try {
          return ping();
        } catch {
          return '';
        }
      })();
    }
    assert.match(out, /real-dev-ok/);
    ssh(`rm ${dir}/frappe/baron_dev_probe.py`);
    notes.push(`4 dev: ${dir} (${git.join(', ')}); edited code live: ${out.trim()}`);
  });
});
