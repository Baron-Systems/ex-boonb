import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import { ScriptedPrompter } from './scripted';

/**
 * Phase 4b on REAL VMs (opt-in: npm run test:vm4b; reset both VMs first).
 *   baron-test-docker = private Git server over SSH (user "git", git-shell), built by fixtures/git-server.sh
 *   baron-test-clean  = deployment server (prepared by 4a); deploy keys are generated here
 * Out-of-band checks use the admin helper. Also checks Baron Systems' public repositories (Baron-Systems/erp, Baron-Systems/frappe); no external application repository.
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-frappe-manager';
const SCRIPT = path.resolve(__dirname, '../../../test/vm/baron-vms.sh');
const GIT_FIXTURE = path.resolve(__dirname, '../../../test/integration/fixtures/git-server.sh');
type Vm = 'baron-test-docker' | 'baron-test-clean';

function vmsh(vm: Vm, cmd: string, input?: string): string {
  return execFileSync(SCRIPT, ['ssh', vm, cmd], { input, encoding: 'utf8', timeout: 300_000 });
}

(VM ? suite : suite.skip)('Phase 4b on REAL VMs: Applications, deploy keys, git.check', function () {
  this.timeout(900_000);
  let api: BaronApi;
  let sid = '';
  const ids: Record<string, string> = {};
  const notes: string[] = [];
  const GIT = process.env.BARON_VM_DOCKER_IP!;
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const asRootOn = (vm: Vm, cmd: string, input?: string) => vmsh(vm, `echo '${pw()}' | sudo -S -p '' bash -c ${JSON.stringify(cmd)}`, input);
  const authorize = (pub: string) => asRootOn('baron-test-docker', `echo 'restrict ${pub}' >> /srv/git/.ssh/authorized_keys`);
  const deauthorize = (pub: string) => asRootOn('baron-test-docker', `grep -vF '${pub.split(' ')[1]}' /srv/git/.ssh/authorized_keys > /tmp/ak || true; install -o git -g git -m 0600 /tmp/ak /srv/git/.ssh/authorized_keys; rm -f /tmp/ak`);
  const gitRev = (ref: string) => asRootOn('baron-test-docker', `sudo -u git git -C /srv/git/demo_app.git rev-parse ${ref}`).trim();
  const pubOnServer = (appId: string) => vmsh('baron-test-clean', `cat /opt/baron/secrets/deploy/${appId}.pub`).trim().split(' ').slice(0, 2).join(' ');
  const check = async (name: string, override?: { branch?: string; commit?: string }) => {
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.apps.check', { serverId: sid, appId: ids[name] }, override);
    return api.access.lastCheck(sid, ids[name])!;
  };
  const addPrivate = async (name: string) => {
    api.setPrompter(new ScriptedPrompter([{ pick: -1 }, name, 'Default', '', `git@${GIT}:/srv/git/${name}.git`, { pick: 'private' }, 'main', '']));
    await vscode.commands.executeCommand('baron.apps.add');
    ids[name] = api.apps.list().find((a) => a.name === name)!.id;
  };

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    for (const a of api.apps.list()) {
      await api.apps.remove(a.id);
    }
    // The sudo password occupies stdin of the root shell, so the fixture is copied to a file first.
    vmsh('baron-test-docker', 'umask 077; cat > /tmp/baron-git-server.sh', readFileSync(GIT_FIXTURE, 'utf8'));
    notes.push(asRootOn('baron-test-docker', 'bash /tmp/baron-git-server.sh; rm -f /tmp/baron-git-server.sh').trim());
    assert.match(vmsh('baron-test-docker', 'ls /srv/git 2>/dev/null || sudo -n true 2>/dev/null; getent passwd git'), /git:x:\d+:\d+::\/srv\/git:\/usr\/bin\/git-shell/);
    const s = await api.store.add({
      name: 'VM Deploy', host: process.env.BARON_VM_CLEAN_IP!, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!,
      useAgent: false, environment: 'test', testTarget: true, tags: ['vm'],
    });
    sid = s.id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, process.env.BARON_VM_CLEAN_FP!]));
    await vscode.commands.executeCommand('baron.verifyHostKey', sid);
    api.setPrompter(new ScriptedPrompter([{ pick: 'password' }, pw(), true]));
    await vscode.commands.executeCommand('baron.server.prepare', sid);
    assert.equal(api.baron.get(sid)?.prepared, true, 'deployment server prepared (4a)');
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    await api?.connections.disconnectAll();
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    await fs.writeFile(path.resolve(__dirname, '../../../test/vm/last-run-notes-4b.txt'), notes.join('\n\n') + '\n');
  });

  test('1 register applications from the UI (private SSH apps + the default Baron ERP template); frappe is refused', async () => {
    await addPrivate('demo_app');
    await addPrivate('wrong_pkg');
    await addPrivate('needs_erp');
    const keep = { keep: true } as const;
    api.setPrompter(new ScriptedPrompter([{ pick: 0 }, keep, keep, keep, keep, { pick: 'public' }, keep, keep]));
    await vscode.commands.executeCommand('baron.apps.add');
    ids.erpnext = api.apps.list().find((a) => a.name === 'erpnext' && a.variant === 'Trade')!.id;
    assert.equal(api.apps.require(ids.erpnext).repoUrl, 'https://github.com/Baron-Systems/erp');
    await assert.rejects(api.apps.add({ name: 'frappe', variant: 'Default', title: 'x', repoUrl: 'https://github.com/Baron-Systems/frappe', defaultBranch: 'version-16+', visibility: 'public', auth: 'none' }), /Framework Profile/);
    const list = api.apps.list().map((a) => `${a.name}:${a.auth}`);
    notes.push(`1 registry: ${list.join(', ')}`);
    assert.deepEqual(list, ['demo_app:deployKey', 'erpnext:none', 'needs_erp:deployKey', 'wrong_pkg:deployKey']);
  });

  test('2 check without a deploy key → clear "no-key" error', async () => {
    const r = await check('demo_app');
    assert.equal(r.ok, false);
    assert.equal(r.errors[0].code, 'no-key');
  });

  test('3 Git host key: a wrong fingerprint pins nothing; the out-of-band fingerprint pins it; key created on the server', async () => {
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, 'SHA256:' + 'Q'.repeat(43)]));
    await vscode.commands.executeCommand('baron.apps.setupKey', { serverId: sid, appId: ids.demo_app });
    assert.equal(vmsh('baron-test-clean', 'test -e /opt/baron/secrets/git_known_hosts && echo yes || echo no').trim(), 'no');
    assert.equal(vmsh('baron-test-clean', `test -e /opt/baron/secrets/deploy/${ids.demo_app} && echo yes || echo no`).trim(), 'no');

    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, process.env.BARON_VM_DOCKER_FP!, true, true]));
    await vscode.commands.executeCommand('baron.apps.setupKey', { serverId: sid, appId: ids.demo_app });
    const perms = vmsh('baron-test-clean', `stat -c '%n %U %a' /opt/baron/secrets/deploy/${ids.demo_app} /opt/baron/secrets/deploy/${ids.demo_app}.pub /opt/baron/secrets/git_known_hosts`);
    notes.push(`3 key files:\n${perms}`);
    assert.match(perms, new RegExp(`deploy/${ids.demo_app} baron 600`));
    assert.match(perms, /git_known_hosts baron 644/);
    const st = api.access.statusOf(sid)!;
    assert.ok(st.keys.get(ids.demo_app));
    assert.equal(st.hosts.get(GIT)![0].sha256, process.env.BARON_VM_DOCKER_FP);
  });

  test('4 key not yet authorised on the Git server → access denied', async () => {
    const r = await check('demo_app');
    notes.push(`4 before authorisation: ${JSON.stringify(r.errors)}${r.diagnostic ? ` diag=${r.diagnostic}` : ''}`);
    assert.equal(r.errors[0].code, 'access');
    assert.match(r.errors[0].message, /deploy key/);
  });

  test('5 authorised → OK: head matches the Git server, metadata read from the repo', async () => {
    authorize(pubOnServer(ids.demo_app));
    const r = await check('demo_app');
    assert.equal(r.ok, true, JSON.stringify(r.errors));
    const head = gitRev('main');
    assert.equal(r.target, head);
    assert.deepEqual(r.metadata!.requiredApps, ['frappe']);
    assert.equal(r.metadata!.requiresPython, '>=3.14,<3.15');
    notes.push(`5 demo_app OK at ${head}; frappe-dependencies ${JSON.stringify(r.metadata!.frappeDependencies)}`);
  });

  test('6 wrong branch / wrong commit / commit from another branch / valid older commit', async () => {
    const b = await check('demo_app', { branch: 'nope' });
    assert.equal(b.errors[0].code, 'branch');
    assert.deepEqual(b.availableBranches.sort(), ['dev', 'main']);
    const c = await check('demo_app', { commit: 'f'.repeat(40) });
    assert.equal(c.errors[0].code, 'commit-not-found');
    const devOnly = gitRev('dev');
    const d = await check('demo_app', { commit: devOnly });
    assert.equal(d.errors[0].code, 'commit-not-on-branch');
    const older = gitRev('main~1');
    const o = await check('demo_app', { commit: older });
    assert.equal(o.ok, true, JSON.stringify(o.errors));
    assert.equal(o.target, older);
    notes.push('6 branch "nope" → branch (lists dev, main); ffff… → commit-not-found; dev-only commit → commit-not-on-branch; main~1 → OK');
  });

  test('7 identity from structure: wrong package dir fails; dependencies extracted from required_apps', async () => {
    for (const n of ['wrong_pkg', 'needs_erp']) {
      api.setPrompter(new ScriptedPrompter([true]));
      await vscode.commands.executeCommand('baron.apps.setupKey', { serverId: sid, appId: ids[n] });
      authorize(pubOnServer(ids[n]));
    }
    const w = await check('wrong_pkg');
    assert.equal(w.ok, false);
    assert.ok(w.errors.some((e) => e.code === 'structure' && /other_name/.test(e.message)), JSON.stringify(w.errors));
    const n = await check('needs_erp');
    assert.equal(n.ok, true);
    assert.deepEqual(n.metadata!.requiredApps, ['frappe', 'erpnext']);
  });

  test('8 rotation: new key is denied until authorised; old key retired (0600) and removable at the Git server', async () => {
    const oldPub = pubOnServer(ids.demo_app);
    api.setPrompter(new ScriptedPrompter([true, 'demo_app']));
    await vscode.commands.executeCommand('baron.apps.rotateKey', { serverId: sid, appId: ids.demo_app });
    const newPub = pubOnServer(ids.demo_app);
    assert.notEqual(newPub, oldPub);
    assert.equal((await check('demo_app')).errors[0].code, 'access', 'new key not yet authorised');
    authorize(newPub);
    deauthorize(oldPub);
    assert.equal((await check('demo_app')).ok, true);
    const retired = vmsh('baron-test-clean', `stat -c '%n %a' /opt/baron/secrets/deploy/.retired-${ids.demo_app}-* | grep -v pub`);
    assert.match(retired, / 600$/m);
    assert.equal(api.access.statusOf(sid)!.keys.get(ids.demo_app)!.retired, 1);
    notes.push(`8 rotated: retired copy kept → ${retired.trim()}`);
  });

  test('9 delete: current + retired keys shredded; check reports no-key', async () => {
    api.setPrompter(new ScriptedPrompter([true, 'demo_app']));
    await vscode.commands.executeCommand('baron.apps.deleteKey', { serverId: sid, appId: ids.demo_app });
    assert.equal(vmsh('baron-test-clean', `ls -A /opt/baron/secrets/deploy | grep -c ${ids.demo_app} || true`).trim(), '0');
    assert.equal((await check('demo_app')).errors[0].code, 'no-key');
  });

  test('10 a tampered Git host key blocks access; re-pinning a CHANGED key needs the fingerprint and the typed host', async () => {
    const good = vmsh('baron-test-clean', 'cat /opt/baron/secrets/git_known_hosts');
    vmsh('baron-test-clean', `ssh-keygen -q -t ed25519 -N '' -f /tmp/fakehk && printf '%s %s\\n' '${GIT}' "$(cut -d' ' -f1,2 /tmp/fakehk.pub)" > /opt/baron/secrets/git_known_hosts && rm -f /tmp/fakehk /tmp/fakehk.pub`);
    const r = await check('needs_erp');
    assert.equal(r.errors[0].code, 'hostkey');
    const p = new ScriptedPrompter([{ pick: 'manual' }, process.env.BARON_VM_DOCKER_FP!, true, GIT]);
    api.setPrompter(p);
    await api.access.ensureHostKey(p, sid, api.apps.require(ids.needs_erp));
    assert.deepEqual(p.offered[0], ['manual'], 'no trust-on-first-use for a changed key');
    assert.equal((await check('needs_erp')).ok, true);
    assert.equal(vmsh('baron-test-clean', 'cat /opt/baron/secrets/git_known_hosts').trim().split(' ').slice(0, 3).join(' '), good.trim().split(' ').slice(0, 3).join(' '));
    notes.push('10 tampered known_hosts → hostkey error; changed key re-pinned only via manual fingerprint + typed host');
  });

  test('11 public GitHub: Baron ERP (trade) and the Baron framework repository are reachable and structurally valid', async () => {
    const e = await check('erpnext');
    notes.push(`11 Baron ERP (erpnext — Trade): ok=${e.ok} target=${e.target} requires-python=${e.metadata?.requiresPython} frappe-deps=${JSON.stringify(e.metadata?.frappeDependencies)} required_apps=${e.metadata?.requiredApps.join(',')} warnings=${e.warnings.join(' | ')}`);
    assert.equal(e.ok, true, JSON.stringify(e.errors));
    const fw = await api.access.check(sid, {
      id: 'app-framework00000000', name: 'frappe', variant: 'Framework', title: 'Frappe (framework)', repoUrl: 'https://github.com/Baron-Systems/frappe', defaultBranch: 'version-16+',
      visibility: 'public', auth: 'none', createdAt: '', updatedAt: '',
    });
    notes.push(`11 Baron-Systems/frappe version-16+: ok=${fw.ok} target=${fw.target} requires-python=${fw.metadata?.requiresPython}`);
    assert.equal(fw.ok, true, JSON.stringify(fw.errors));
    assert.equal(fw.metadata!.requiresPython, '>=3.14,<3.15');
  });

  test('12 private keys never leave the server: not in audit log, Baron outputs or documents', async () => {
    const priv = vmsh('baron-test-clean', `cat /opt/baron/secrets/deploy/${ids.needs_erp}`);
    const body = priv.split('\n').filter((l) => l && !l.startsWith('-----')).join('');
    assert.ok(body.length > 100);
    const audit = await fs.readFile(api.audit.path, 'utf8');
    assert.ok(!audit.includes(body.slice(0, 40)) && !/PRIVATE KEY/.test(audit));
    const docs = vscode.workspace.textDocuments.filter((d) => d.uri.scheme === 'baron-doc').map((d) => d.getText()).join('\n');
    assert.ok(docs.length > 0);
    assert.ok(!docs.includes(body.slice(0, 40)) && !/PRIVATE KEY/.test(docs));
    assert.ok(!(await fs.readFile(api.apps.filePath, 'utf8')).includes(body.slice(0, 40)));
    assert.ok(!vmsh('baron-test-clean', 'sudo -n true 2>/dev/null; cat /opt/baron/state/state.json').includes('PRIVATE'));
    notes.push('12 private key body absent from audit.jsonl, opened documents, apps.json and state.json');
  });

  test('13 registry removal: sends nothing to the server; saved profiles and server keys untouched; export/import has no secrets', async () => {
    // A saved profile holding a snapshot of wrong_pkg (Framework Profiles arrive in 4c; the invariant is tested now).
    const snapshot = JSON.stringify({ id: 'p-test', apps: [{ appId: ids.wrong_pkg, name: 'wrong_pkg', repoUrl: `git@${GIT}:/srv/git/wrong_pkg.git`, commit: 'c'.repeat(40) }] });
    vmsh('baron-test-clean', 'umask 027; mkdir -p /opt/baron/profiles/p-test && cat > /opt/baron/profiles/p-test/profile.json', snapshot);
    const before = vmsh('baron-test-clean', 'sha256sum /opt/baron/profiles/p-test/profile.json; ls -A /opt/baron/secrets/deploy | sort | sha256sum');
    const exp = path.join(os.tmpdir(), `baron-apps-${Date.now()}.json`);
    await vscode.commands.executeCommand('baron.apps.export', vscode.Uri.file(exp));
    const text = await fs.readFile(exp, 'utf8');
    assert.doesNotMatch(text, /PRIVATE KEY|ssh-ed25519 AAAA|BEGIN OPENSSH/);
    const auditBefore = (await api.audit.read(10_000)).length;
    const runsBefore = api.connections.state(sid);
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.apps.remove', { appId: ids.wrong_pkg });
    assert.ok(!api.apps.list().some((a) => a.id === ids.wrong_pkg));
    assert.equal(vmsh('baron-test-clean', 'sha256sum /opt/baron/profiles/p-test/profile.json; ls -A /opt/baron/secrets/deploy | sort | sha256sum'), before, 'profile + keys byte-identical');
    assert.equal((await api.audit.read(10_000)).length, auditBefore, 'no server operation was performed');
    assert.deepEqual(api.connections.state(sid), runsBefore);
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.apps.import', vscode.Uri.file(exp));
    assert.ok(api.apps.list().some((a) => a.name === 'wrong_pkg' && a.id === ids.wrong_pkg), 're-imported with the same id → existing server key matches again');
    await fs.rm(exp);
    vmsh('baron-test-clean', 'rm -rf /opt/baron/profiles/p-test');
    notes.push('13 registry removal: profile.json + deploy keys byte-identical (sha256), no audit entry / server op; export has no key material; import restores the same id');
  });

  test('14 no leftover jobs, units, SSH sessions, git processes, temp files or local connections', async () => {
    await api.connections.disconnectAll();
    await new Promise((r) => setTimeout(r, 1500)); // let sshd reap the sessions that were just closed
    // Every probe excludes itself: [x] patterns never match their own command line, and the session running the probe
    // is excluded by its own sshd PID ($PPID of the probing shell).
    const deploy = vmsh(
      'baron-test-clean',
      [
        'ls -d /tmp/baron-gitcheck.* 2>/dev/null | wc -l',
        'pgrep -fc "[g]it (clone|fetch|ls-remote|upload-pack|index-pack)|[s]sh -F /dev/null" || true',
        'ls -A /opt/baron/secrets/deploy | grep -c "^\\.new-" || true',
        'ls -A /opt/baron/secrets | grep -c "^\\.kh\\." || true',
        'ls -A /opt/baron/jobs | wc -l',
        'systemctl list-units --all "baron-job-*" --no-legend | wc -l',
        'pgrep -u baron -f "^sshd: baron" | grep -vx "$PPID" | wc -l',
      ].join('; '),
    );
    const [gitTmp, gitProcs, newKeys, khTmp, jobFiles, units, otherSessions] = deploy.trim().split('\n').map(Number);
    const gitsrv = vmsh('baron-test-docker', 'pgrep -fc "[g]it-upload-pack|[g]it-shell" || true; pgrep -u git -fc "^sshd: git" || true').trim().split('\n').map(Number);
    // Established TCP connections from this machine to the VMs' SSH port (also catches ControlMaster "[mux]" processes).
    const established = (ip: string) =>
      execFileSync('ss', ['-Htn', 'state', 'established', 'dst', `${ip}:22`]).toString().split('\n').filter((l) => l.trim()).length;
    const localDeploy = established(process.env.BARON_VM_CLEAN_IP!);
    const localGit = established(GIT);
    const report = { gitTmp, gitProcs, newKeys, khTmp, jobFiles, units, otherSessions, gitServerProcs: gitsrv[0], gitServerSessions: gitsrv[1], localDeploy, localGit };
    notes.push(`14 leftovers (all must be 0): ${JSON.stringify(report)}`);
    assert.deepEqual(report, { gitTmp: 0, gitProcs: 0, newKeys: 0, khTmp: 0, jobFiles: 0, units: 0, otherSessions: 0, gitServerProcs: 0, gitServerSessions: 0, localDeploy: 0, localGit: 0 });
  });
});
