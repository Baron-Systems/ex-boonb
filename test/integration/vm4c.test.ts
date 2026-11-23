import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import { Answer, ScriptedPrompter } from './scripted';

/**
 * Phase 4c on a REAL VM (opt-in: npm run test:vm4c; reset VMs first).
 * baron-test-docker is both the deployment server (has Docker → base image digest) and the private Git server.
 * Also uses the real public repositories Baron-Systems/frappe (version-16+) and frappe/erpnext (version-16).
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-frappe-manager';
const SCRIPT = path.resolve(__dirname, '../../../test/vm/baron-vms.sh');
const GIT_FIXTURE = path.resolve(__dirname, '../../../test/integration/fixtures/git-server.sh');
const VMNAME = 'baron-test-docker';
const P = '/opt/baron/profiles';

function vmsh(cmd: string, input?: string): string {
  return execFileSync(SCRIPT, ['ssh', VMNAME, cmd], { input, encoding: 'utf8', timeout: 300_000 });
}

(VM ? suite : suite.skip)('Phase 4c on a REAL VM: Framework Profiles', function () {
  this.timeout(1_200_000);
  let api: BaronApi;
  let sid = '';
  const ids: Record<string, string> = {};
  const notes: string[] = [];
  const IP = process.env.BARON_VM_DOCKER_IP!;
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const asRoot = (cmd: string) => vmsh(`echo '${pw()}' | sudo -S -p '' bash -c ${JSON.stringify(cmd)}`);
  const gitRev = (repo: string, ref: string) => asRoot(`sudo -u git git -C /srv/git/${repo}.git rev-parse ${ref}`).trim();
  const lsRemote = (url: string, branch: string) => vmsh(`git ls-remote --heads ${url} refs/heads/${branch}`).split(/\s/)[0];
  const profileDirs = () => vmsh(`ls -A ${P}`).trim().split('\n').filter(Boolean).sort();
  const sha = (f: string) => vmsh(`sha256sum ${f}`).split(' ')[0];
  const newProfileScript = (name: string, apps: string[], perApp: Answer[], framework: Answer[] = [{ pick: 'head' }]): Answer[] => [name, ...framework, { pickMany: apps }, ...perApp];
  const lastAudit = async (op: string) => (await api.audit.read(10_000)).filter((e) => e.op === op).pop();

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    for (const a of api.apps.list()) {
      await api.apps.remove(a.id);
    }
    vmsh('umask 077; cat > /tmp/baron-git-server.sh', readFileSync(GIT_FIXTURE, 'utf8'));
    notes.push(asRoot('bash /tmp/baron-git-server.sh; rm -f /tmp/baron-git-server.sh').trim());
    const s = await api.store.add({
      name: 'VM Build', host: IP, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!,
      useAgent: false, environment: 'test', testTarget: true, tags: ['vm'],
    });
    sid = s.id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, process.env.BARON_VM_DOCKER_FP!]));
    await vscode.commands.executeCommand('baron.verifyHostKey', sid);
    api.setPrompter(new ScriptedPrompter([{ pick: 'password' }, pw(), true]));
    await vscode.commands.executeCommand('baron.server.prepare', sid);
    assert.equal(api.baron.get(sid)?.prepared, true);
    // Registry: ERPNext (official) + private test apps on the VM's git server, each with an authorised deploy key.
    api.setPrompter(new ScriptedPrompter([{ pick: 0 }, 'erpnext', 'ERPNext', 'https://github.com/frappe/erpnext', { pick: 'public' }, 'version-16', '']));
    await vscode.commands.executeCommand('baron.apps.add');
    ids.erpnext = api.apps.list().find((a) => a.name === 'erpnext')!.id;
    let first = true;
    for (const n of ['demo_app', 'needs_erp', 'future_app', 'py_old', 'cyc_a', 'cyc_b']) {
      api.setPrompter(new ScriptedPrompter([{ pick: -1 }, n, '', `git@${IP}:/srv/git/${n}.git`, { pick: 'private' }, 'main', '']));
      await vscode.commands.executeCommand('baron.apps.add');
      ids[n] = api.apps.list().find((a) => a.name === n)!.id;
      api.setPrompter(new ScriptedPrompter(first ? [{ pick: 'manual' }, process.env.BARON_VM_DOCKER_FP!, true, true] : [true]));
      await vscode.commands.executeCommand('baron.apps.setupKey', { serverId: sid, appId: ids[n] });
      first = false;
      const pub = vmsh(`cat /opt/baron/secrets/deploy/${ids[n]}.pub`).trim().split(' ').slice(0, 2).join(' ');
      asRoot(`echo 'restrict ${pub}' >> /srv/git/.ssh/authorized_keys`);
    }
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    await api?.connections.disconnectAll();
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    await fs.writeFile(path.resolve(__dirname, '../../../test/vm/last-run-notes-4c.txt'), notes.join('\n\n') + '\n');
  });

  test('1 builder pins: base image index digest and Node 24 tarball sha256 match independent checks', async () => {
    const b = await api.profiles.resolveBuilder(sid);
    assert.deepEqual(b.errors, []);
    const indep = vmsh('docker buildx imagetools inspect docker.io/library/python:3.14-slim-trixie --format "{{.Manifest.Digest}}"').trim();
    assert.equal(b.baseImageDigest, indep);
    const shasums = vmsh(`curl -fsS https://nodejs.org/dist/v${b.nodeVersion}/SHASUMS256.txt | grep ' ${b.nodeFile}$'`).split(/\s+/)[0];
    assert.equal(b.nodeSha256, shasums);
    notes.push(`1 builder: arch ${b.arch}; ${b.baseImage}@${b.baseImageDigest}; ${b.nodeFile} sha256 ${b.nodeSha256} (== independent checks)`);
  });

  test('2a REAL finding: Baron frappe version-16+ (16.23.0) + ERPNext version-16 (needs frappe >=16.60.0) is refused', async () => {
    api.setPrompter(new ScriptedPrompter(newProfileScript('v16 with erpnext', ['erpnext'], [{ pick: 'head' }])));
    await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
    const doc = vscode.workspace.textDocuments.filter((d) => d.uri.scheme === 'baron-doc' && d.getText().includes('Profile "v16 with erpnext" cannot be saved')).pop();
    assert.ok(doc);
    const fwVersion = vmsh('curl -fsS https://raw.githubusercontent.com/Baron-Systems/frappe/version-16%2B/frappe/__init__.py | grep __version__').trim();
    const erpDep = vmsh('curl -fsS https://raw.githubusercontent.com/frappe/erpnext/version-16/pyproject.toml | grep -A1 frappe-dependencies | tail -1').trim();
    assert.match(doc.getText(), /\*\*erpnext\*\* — erpnext requires frappe >=16\.60\.0,<17\.0\.0; the framework is 16\.23\.0/);
    assert.ok(!profileDirs().includes('p-v16-with-erpnext'));
    notes.push(`2a independent sources: Baron-Systems/frappe version-16+ ${fwVersion}; erpnext version-16 ${erpDep} → Baron refused: ${doc.getText().split('\n').find((l) => l.startsWith('- **erpnext'))}`);
  });

  test('2b create "v16 standard": Baron frappe version-16+ + private demo_app → immutable rev-1', async () => {
    api.setPrompter(new ScriptedPrompter([...newProfileScript('v16 standard', ['demo_app'], [{ pick: 'head' }]), true]));
    await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
    const list = await api.profiles.list(sid);
    const p = list.find((x) => x.id === 'p-v16-standard')!;
    assert.ok(p, 'profile saved');
    assert.deepEqual(p.revisions, [1]);
    assert.deepEqual(p.integrity['1'], [], 'server + extension integrity');
    const r = p.latest!;
    assert.equal(r.framework.repoUrl, 'https://github.com/Baron-Systems/frappe');
    assert.equal(r.framework.branch, 'version-16+');
    assert.equal(r.framework.commit, lsRemote('https://github.com/Baron-Systems/frappe', 'version-16+'), 'framework commit = branch head (independent ls-remote)');
    assert.equal(r.framework.version, '16.23.0');
    assert.equal(r.apps.find((a) => a.name === 'demo_app')!.commit, gitRev('demo_app', 'main'));
    assert.match(vmsh(`stat -c '%U %a' ${P}/p-v16-standard/rev-1.json`), /^baron 440/);
    notes.push(`2b v16 standard rev1: framework ${r.framework.version} @ ${r.framework.commit}; ${r.apps.map((a) => `${a.name} ${a.version ?? ''} @ ${a.commit.slice(0, 12)}`).join(', ')}; python ${r.runtime.python}, node ${r.runtime.node}; hash ${r.hash}; warnings: ${r.validation.warnings.length ? r.validation.warnings.join(' | ') : 'none'}`);
  });

  test('2c Baron ERP (Baron-Systems/erp @ trade) through the real pipeline: registrable, checks pass, profile with Baron frappe saves', async () => {
    // Test environment only: the TEST registry's "erpnext" entry is pointed at Baron ERP, then restored.
    const official = api.apps.require(ids.erpnext);
    await api.apps.update(official.id, { ...official, title: 'Baron ERP', repoUrl: 'https://github.com/Baron-Systems/erp', defaultBranch: 'trade' });
    try {
      api.setPrompter(new ScriptedPrompter([]));
      await vscode.commands.executeCommand('baron.apps.check', { serverId: sid, appId: ids.erpnext });
      const c = api.access.lastCheck(sid, ids.erpnext)!;
      assert.equal(c.ok, true, JSON.stringify(c.errors));
      assert.equal(c.target, lsRemote('https://github.com/Baron-Systems/erp', 'trade'));
      api.setPrompter(new ScriptedPrompter([...newProfileScript('v16 baron erp', ['erpnext'], [{ pick: 'head' }]), true]));
      await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
      const p = (await api.profiles.list(sid)).find((x) => x.id === 'p-v16-baron-erp');
      if (!p) {
        const doc = vscode.workspace.textDocuments.filter((d) => d.uri.scheme === 'baron-doc' && d.getText().includes('"v16 baron erp" cannot be saved')).pop();
        notes.push(`2c NOT SAVED:\n${doc?.getText()}`);
      }
      assert.ok(p, 'Baron ERP profile saved');
      const erp = p.latest!.apps[0];
      assert.equal(erp.repoUrl, 'https://github.com/Baron-Systems/erp');
      assert.equal(erp.branch, 'trade');
      assert.deepEqual(p.integrity['1'], []);
      notes.push(`2c Baron ERP: git.check ok (target ${c.target}); metadata version ${erp.version}, requires-python ${erp.requiresPython}, frappe-dependencies ${JSON.stringify(erp.frappeDependencies)}, required_apps ${JSON.stringify(erp.requiredApps)}; profile "v16 baron erp" saved with framework ${p.latest!.framework.version} @ ${p.latest!.framework.commit.slice(0, 12)}, hash ${p.latest!.hash}; warnings: ${p.latest!.validation.warnings.join(' | ') || 'none'}`);
    } finally {
      await api.apps.update(official.id, { ...official });
    }
    assert.equal(api.apps.require(ids.erpnext).repoUrl, 'https://github.com/frappe/erpnext', 'test registry restored');
  });

  test('3 incompatible or invalid selections are refused before saving — each error names the app', async () => {
    const before = profileDirs();
    const cases: [string, string[], Answer[], RegExp][] = [
      ['bad future', ['future_app'], [{ pick: 'head' }], /future_app/],
      ['bad python', ['py_old'], [{ pick: 'head' }], /py_old/],
      ['bad deps', ['needs_erp'], [{ pick: 'head' }], /needs_erp/],
      ['bad cycle', ['cyc_a', 'cyc_b'], [{ pick: 'head' }, { pick: 'head' }], /cyc_a/],
      ['bad commit', ['demo_app'], [{ pick: 'commit' }, gitRev('demo_app', 'dev')], /demo_app/],
    ];
    for (const [name, apps, per, culprit] of cases) {
      api.setPrompter(new ScriptedPrompter(newProfileScript(name, apps, per)));
      await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
      const doc = vscode.workspace.textDocuments.filter((d) => d.uri.scheme === 'baron-doc' && d.getText().includes(`Profile "${name}" cannot be saved`)).pop();
      assert.ok(doc, `failure report shown for ${name}`);
      assert.match(doc.getText(), culprit);
      notes.push(`3 ${name}: ${doc.getText().split('\n').filter((l) => l.startsWith('- **')).join(' / ')}`);
    }
    assert.deepEqual(profileDirs(), before, 'nothing written');
    assert.equal((await api.audit.read(10_000)).filter((e) => e.op === 'profiles.save').length, 4, 'only v16 standard + v16 baron erp (approved + succeeded each); no save requested for refused profiles');
  });

  test('4 immutability: an existing revision cannot be rewritten; gaps and forged hashes are refused by the server', async () => {
    const f = `${P}/p-v16-standard/rev-1.json`;
    const h = sha(f);
    const op = api.testing!.catalog.get('profiles.save')!;
    const r1 = (await api.profiles.list(sid)).find((x) => x.id === 'p-v16-standard')!.latest!;
    const tryWrite = async (obj: unknown, rev: string) => {
      const a = ['p-v16-standard', rev, Buffer.from(JSON.stringify(obj)).toString('base64')];
      return api.connections.run(sid, op, a, { approval: api.testing!.mintApproval(op, sid, a) });
    };
    const again = await tryWrite({ ...r1, createdAt: 'changed' }, '1');
    assert.equal(again.code, 3);
    assert.match(again.stdout, /revision-conflict expected 2/);
    const gap = await tryWrite({ ...r1, revision: 3 }, '3');
    assert.match(gap.stdout, /revision-conflict expected 2/);
    const forged = await tryWrite({ ...r1, revision: 2, hash: 'f'.repeat(64) }, '2');
    assert.match(forged.stdout, /rejected .*hash/);
    const swapped = { ...r1, revision: 2, apps: r1.apps.map((a) => ({ ...a, commit: 'a'.repeat(40) })) };
    assert.match((await tryWrite(swapped, '2')).stdout, /rejected .*hashInput\.apps/);
    await assert.rejects(api.connections.run(sid, op, ['p-v16-standard', '2', Buffer.from('{}x').toString('base64')]), /explicit approval/);
    assert.equal(sha(f), h, 'rev-1 byte-identical');
    assert.deepEqual(vmsh(`ls ${P}/p-v16-standard`).trim().split('\n'), ['rev-1.json']);
    notes.push('4 rewrite rev-1 → conflict; skip to rev-3 → conflict; forged hash → rejected(hash); swapped commits → rejected(hashInput.apps); no approval → refused; rev-1 byte-identical');
  });

  test('5 out-of-band tampering is detected (server verifier + extension), Validate reports it', async () => {
    const f = `${P}/p-v16-standard/rev-1.json`;
    vmsh(`cp ${f} /tmp/rev1.good && chmod u+w ${f} && sed -i 's/"commit": *"[0-9a-f]\\{40\\}"/"commit":"${'0'.repeat(40)}"/' ${f} && chmod 0440 ${f}`);
    const p = (await api.profiles.list(sid)).find((x) => x.id === 'p-v16-standard')!;
    assert.ok(p.integrity['1'].length > 0, JSON.stringify(p.integrity));
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.profiles.validate', { serverId: sid, profileId: 'p-v16-standard' });
    const doc = vscode.workspace.textDocuments.filter((d) => d.uri.scheme === 'baron-doc' && d.getText().includes('# Validation of')).pop()!;
    assert.match(doc.getText(), /rev 1: \*\*.*hash/);
    vmsh(`chmod u+w ${f} && cp /tmp/rev1.good ${f} && chmod 0440 ${f} && rm -f /tmp/rev1.good`);
    assert.deepEqual((await api.profiles.list(sid)).find((x) => x.id === 'p-v16-standard')!.integrity['1'], []);
    notes.push(`5 tampered rev-1 detected: ${p.integrity['1'].join(', ')}; restored`);
  });

  test('6 changing an app in the registry never changes a saved profile; a new revision is explicit', async () => {
    const f = `${P}/p-v16-standard/rev-1.json`;
    const h = sha(f);
    const demo = api.apps.require(ids.demo_app);
    await api.apps.update(demo.id, { ...demo, defaultBranch: 'dev' });
    assert.equal(sha(f), h, 'rev-1 unchanged after registry edit');
    api.setPrompter(new ScriptedPrompter([]));
    const v = (await vscode.commands.executeCommand('baron.profiles.validate', { serverId: sid, profileId: 'p-v16-standard' })) as { drift: { app: string; kind: string }[] };
    assert.ok(v.drift.some((x) => x.app === 'demo_app' && x.kind === 'registry-changed'));
    assert.ok(v.drift.filter((x) => x.kind === 'ok').length >= 2, 'pinned commits still reachable');
    // Nothing to change → nothing saved
    api.setPrompter(new ScriptedPrompter([{ pick: 'keep' }, { pickMany: ['● demo_app'] }, { pick: 'keep' }]));
    await vscode.commands.executeCommand('baron.profiles.newRevision', { serverId: sid, profileId: 'p-v16-standard' });
    assert.deepEqual(vmsh(`ls ${P}/p-v16-standard`).trim().split('\n'), ['rev-1.json']);
    // Explicitly adopt the registry change
    api.setPrompter(new ScriptedPrompter([{ pick: 'keep' }, { pickMany: ['● demo_app'] }, { pick: 'head' }, true]));
    await vscode.commands.executeCommand('baron.profiles.newRevision', { serverId: sid, profileId: 'p-v16-standard' });
    const p = (await api.profiles.list(sid)).find((x) => x.id === 'p-v16-standard')!;
    assert.deepEqual(p.revisions, [1, 2]);
    const d2 = p.latest!.apps.find((a) => a.name === 'demo_app')!;
    assert.equal(d2.branch, 'dev');
    assert.equal(d2.commit, gitRev('demo_app', 'dev'));
    assert.equal(sha(f), h, 'rev-1 still byte-identical');
    notes.push(`6 registry edit left rev-1 identical; validate → drift "registry-changed"; no-op revision not saved; explicit rev-2 demo_app main→dev (${d2.commit.slice(0, 12)})`);
  });

  test('7 identical content under another name → identical hash (image reuse key)', async () => {
    const r1 = await api.profiles.read(sid, 'p-v16-standard', 1);
    const demo = r1.apps.find((a) => a.name === 'demo_app')!;
    api.setPrompter(new ScriptedPrompter([...newProfileScript('v16 copy', ['demo_app'], [{ pick: 'branch' }, 'main'], [{ pick: 'pin' }, r1.framework.commit]), true]));
    // demo_app on branch main head == rev-1 commit (main did not move)
    await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
    const copy = (await api.profiles.list(sid)).find((x) => x.id === 'p-v16-copy')!.latest!;
    assert.equal(copy.apps.find((a) => a.name === 'demo_app')!.commit, demo.commit);
    assert.equal(copy.hash, r1.hash);
    notes.push(`7 "v16 copy" hash ${copy.hash} == "v16 standard" rev-1 hash`);
  });

  test('8 removing an app from the registry leaves every saved profile intact and readable', async () => {
    const before = vmsh(`sha256sum ${P}/*/rev-*.json`);
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.apps.remove', { appId: ids.demo_app });
    assert.equal(vmsh(`sha256sum ${P}/*/rev-*.json`), before);
    const r = await api.profiles.read(sid, 'p-v16-standard', 2);
    assert.ok(r.apps.some((a) => a.name === 'demo_app'));
    api.setPrompter(new ScriptedPrompter([]));
    const v = (await vscode.commands.executeCommand('baron.profiles.validate', { serverId: sid, profileId: 'p-v16-standard' })) as { drift: { app: string; kind: string }[] };
    assert.ok(v.drift.some((x) => x.app === 'demo_app' && x.kind === 'removed-from-registry'));
    assert.ok(v.drift.some((x) => x.app === 'demo_app' && x.kind === 'ok'), 'its pinned commit is still reachable with the server key');
    notes.push('8 demo_app removed from registry: all rev files byte-identical; profile still lists demo_app; validate → removed-from-registry + still reachable');
  });

  test('9 no keys or credentials in any profile file; profiles only mark auth mode', async () => {
    const all = vmsh(`cat ${P}/*/rev-*.json`);
    assert.doesNotMatch(all, /BEGIN|PRIVATE KEY|ssh-ed25519 AAAA|password|token|ghp_|:\/\/[^/\s:@]+:[^/\s@]+@/i);
    const priv = vmsh(`cat /opt/baron/secrets/deploy/${ids.needs_erp}`).split('\n').filter((l) => l && !l.startsWith('-----')).join('');
    assert.ok(!all.includes(priv.slice(0, 40)));
    assert.match(all, /"auth": *"deployKey"/);
    assert.ok((await lastAudit('profiles.save'))!.outcome === 'succeeded');
  });

  test('10 nothing left behind (self-excluding probes)', async () => {
    await api.connections.disconnectAll();
    await new Promise((r) => setTimeout(r, 1500));
    const out = vmsh([
      'ls -d /tmp/baron-gitcheck.* 2>/dev/null | wc -l',
      `find ${P} -name '.rev.*' | wc -l`,
      'pgrep -fc "[g]it (clone|fetch|ls-remote|upload-pack|index-pack)|[s]sh -F /dev/null|[d]ocker buildx imagetools" || true',
      'ls -A /opt/baron/jobs | wc -l',
      'systemctl list-units --all "baron-job-*" --no-legend | wc -l',
      'pgrep -u baron -f "^sshd: baron" | grep -vx "$PPID" | wc -l',
      'pgrep -u git -fc "^sshd: git" || true',
    ].join('; '));
    const [gitTmp, revTmp, procs, jobs, units, sessions, gitSessions] = out.trim().split('\n').map(Number);
    const established = execFileSync('ss', ['-Htn', 'state', 'established', 'dst', `${IP}:22`]).toString().split('\n').filter((l) => l.trim()).length;
    const report = { gitTmp, revTmp, procs, jobs, units, sessions, gitSessions, localConnections: established };
    notes.push(`10 leftovers (all 0): ${JSON.stringify(report)}`);
    assert.deepEqual(report, { gitTmp: 0, revTmp: 0, procs: 0, jobs: 0, units: 0, sessions: 0, gitSessions: 0, localConnections: 0 });
  });
});
