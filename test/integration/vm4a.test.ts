import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import { ScriptedPrompter } from './scripted';

/**
 * Phase 4a on a REAL VM (opt-in: npm run test:vm4a; baron-test-clean reset to its clean snapshot first).
 * Out-of-band checks go through the admin helper (test/vm/baron-vms.sh ssh), independent of Baron.
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-server-manager';
const SCRIPT = path.resolve(__dirname, '../../../test/vm/baron-vms.sh');
const VMNAME = 'baron-test-clean';

function vmsh(cmd: string): string {
  return execFileSync(SCRIPT, ['ssh', VMNAME, cmd], { encoding: 'utf8', timeout: 120_000 });
}
function vmshStatus(cmd: string): number {
  try {
    execFileSync(SCRIPT, ['ssh', VMNAME, cmd], { stdio: 'ignore', timeout: 60_000 });
    return 0;
  } catch (e) {
    return (e as { status?: number }).status ?? -1;
  }
}

(VM ? suite : suite.skip)('Phase 4a on a REAL VM: prepare server + state', function () {
  this.timeout(300_000);
  let api: BaronApi;
  let sid = '';
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const asRoot = (cmd: string) => vmsh(`echo '${pw()}' | sudo -S -p '' bash -c ${JSON.stringify(cmd)}`);
  const notes: string[] = [];
  const stat = () => vmsh("stat -c '%n %U:%G %a %F' /opt/baron /opt/baron/* /opt/baron/secrets/deploy /opt/baron/state/state.json 2>&1 || true");
  const prepareScript = (password: string) => [{ pick: 'password' }, password, true];
  const approveCas = (args: string[]) => Promise.resolve(api.testing!.mintApproval(api.testing!.catalog.get('baron.state.cas')!, sid, args));

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    const s = await api.store.add({
      name: 'VM 4a', host: process.env.BARON_VM_CLEAN_IP!, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!,
      useAgent: false, environment: 'test', testTarget: true, tags: ['vm'],
    });
    sid = s.id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, process.env.BARON_VM_CLEAN_FP!]));
    await vscode.commands.executeCommand('baron.verifyHostKey', sid);
    assert.equal(api.store.get(sid)!.status, 'verified');
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    await api?.connections.disconnectAll();
    await fs.writeFile(path.resolve(__dirname, '../../../test/vm/last-run-notes-4a.txt'), notes.join('\n\n') + '\n');
  });

  test('1 inspect on a clean server: not prepared, pristine (read-only)', async () => {
    const r = await api.baron.inspect(sid);
    assert.equal(r.prepared, false);
    assert.equal(r.pristine, true);
    assert.equal(r.sshUser, 'baron');
    notes.push(`1 inspect: prepared=${r.prepared} pristine=${r.pristine}`);
  });

  test('2 a symlink planted at a layout path makes preparation refuse — nothing else is created', async () => {
    asRoot('install -d -m 0755 /opt/baron && mkdir -p /tmp/evil && ln -s /tmp/evil /opt/baron/state');
    try {
      api.setPrompter(new ScriptedPrompter(prepareScript(pw())));
      await vscode.commands.executeCommand('baron.server.prepare', sid);
      const s = stat();
      notes.push(`2 symlink attack:\n${s}`);
      assert.match(s, /\/opt\/baron\/state root:root 777 symbolic link/);
      assert.doesNotMatch(s, /\/opt\/baron\/secrets /, 'no other directory was created');
      assert.equal(vmsh('ls -A /tmp/evil').trim(), '', 'nothing written through the symlink');
    } finally {
      asRoot('rm -f /opt/baron/state; rmdir /opt/baron; rm -rf /tmp/evil');
    }
  });

  test('2b defence in depth: the server script itself refuses a symlink even if the UI check were bypassed', async () => {
    asRoot('install -d -m 0755 /opt/baron && mkdir -p /tmp/evil2 && ln -s /tmp/evil2 /opt/baron/secrets');
    try {
      const op = api.testing!.catalog.get('baron.prepare')!;
      const args = ['baron', Buffer.from(JSON.stringify({ x: 1 })).toString('base64')];
      const r = await api.connections.run(sid, op, args, { approval: api.testing!.mintApproval(op, sid, args), sudo: { mode: 'password', password: pw() } });
      notes.push(`2b direct prepare with planted symlink: exit ${r.code}, ${r.stdout.trim()}`);
      assert.equal(r.code, 21);
      assert.match(r.stdout, /refusing symlink at \/opt\/baron\/secrets/);
      assert.doesNotMatch(stat(), /\/opt\/baron\/state /);
      assert.equal(vmsh('ls -A /tmp/evil2').trim(), '');
    } finally {
      asRoot('rm -f /opt/baron/secrets; rmdir /opt/baron; rm -rf /tmp/evil2');
    }
  });

  test('3 wrong sudo password: refused, nothing created', async () => {
    api.setPrompter(new ScriptedPrompter(prepareScript('wrong-password-123')));
    await vscode.commands.executeCommand('baron.server.prepare', sid);
    assert.equal(vmshStatus('test -e /opt/baron'), 1, '/opt/baron must not exist');
    const last = (await api.audit.read()).filter((e) => e.op === 'baron.prepare').pop()!;
    assert.equal(last.outcome, 'failed');
  });

  test('4 prepare: exact layout, owners and modes; state.json valid (rev 0)', async () => {
    api.setPrompter(new ScriptedPrompter(prepareScript(pw())));
    await vscode.commands.executeCommand('baron.server.prepare', sid);
    const s = stat();
    notes.push(`4 layout after prepare:\n${s}`);
    for (const line of [
      '/opt/baron root:root 755 directory',
      '/opt/baron/jobs root:root 755 directory',
      '/opt/baron/state baron:baron 750 directory',
      '/opt/baron/profiles baron:baron 750 directory',
      '/opt/baron/sites baron:baron 750 directory',
      '/opt/baron/secrets baron:baron 700 directory',
      '/opt/baron/secrets/deploy baron:baron 700 directory',
      '/opt/baron/state/state.json baron:baron 640 regular file',
    ]) {
      assert.ok(s.includes(line), `missing: ${line}`);
    }
    const r = api.baron.get(sid)!;
    assert.equal(r.prepared, true, r.issues.join('; '));
    assert.equal(r.state!.revision, 0);
    assert.equal(r.state!.infra.mariadb.targetVersion, '11.8');
  });

  test('5 preparing again is a no-op (no sudo prompt, state untouched)', async () => {
    const uuid = api.baron.get(sid)!.state!.serverUuid;
    const p = new ScriptedPrompter([]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.server.prepare', sid);
    assert.ok(p.infos.some((m) => /already prepared/.test(m)));
    assert.equal((await api.baron.inspect(sid)).state!.serverUuid, uuid);
  });

  test('6 drift is detected and repaired without touching state.json', async () => {
    const before = vmsh('sha256sum /opt/baron/state/state.json');
    vmsh('chmod 0755 /opt/baron/secrets');
    const r = await api.baron.inspect(sid);
    assert.ok(r.issues.some((i) => /secrets mode is 755/.test(i)));
    api.setPrompter(new ScriptedPrompter(prepareScript(pw())));
    await vscode.commands.executeCommand('baron.server.prepare', sid);
    assert.match(vmsh("stat -c '%a' /opt/baron/secrets"), /^700/);
    assert.equal(vmsh('sha256sum /opt/baron/state/state.json'), before, 'state.json unchanged');
    notes.push('6 drift (secrets 755) detected and repaired; state.json hash unchanged');
  });

  test('7 the SSH user cannot tamper with root-owned levels', () => {
    assert.notEqual(vmshStatus('mv /opt/baron/jobs /opt/baron/jobs2'), 0);
    assert.notEqual(vmshStatus('touch /opt/baron/x'), 0);
    assert.notEqual(vmshStatus('ln -s /tmp /opt/baron/evil'), 0);
    notes.push('7 as baron: mv jobs / touch / ln -s at /opt/baron all refused by the OS');
  });

  test('8 state updates need approval; CAS writes revision+1 and keeps a backup', async () => {
    await assert.rejects(api.baron.update(sid, (d) => d.allocations.ports.push({ port: 18000, owner: 't' }), async () => undefined as never), /explicit approval/);
    const next = await api.baron.update(sid, (d) => d.allocations.ports.push({ port: 18000, owner: 'test:a' }), approveCas);
    assert.equal(next.revision, 1);
    const disk = JSON.parse(vmsh('cat /opt/baron/state/state.json'));
    assert.equal(disk.revision, 1);
    assert.deepEqual(disk.allocations.ports, [{ port: 18000, owner: 'test:a' }]);
    assert.equal(JSON.parse(vmsh('cat /opt/baron/state/state.json.bak')).revision, 0);
  });

  test('9 a stale revision is refused (conflict), nothing written', async () => {
    const op = api.testing!.catalog.get('baron.state.cas')!;
    const stale = { ...api.baron.get(sid)!.state!, revision: 1, updatedAt: 'stale' };
    const args = ['0', Buffer.from(JSON.stringify(stale)).toString('base64')];
    const r = await api.connections.run(sid, op, args, { approval: api.testing!.mintApproval(op, sid, args) });
    assert.equal(r.code, 3);
    assert.match(r.stdout, /conflict 1/);
    assert.equal(JSON.parse(vmsh('cat /opt/baron/state/state.json')).revision, 1);
  });

  test('10 two concurrent writers from the same revision: exactly one wins', async () => {
    const results = await Promise.allSettled([
      api.baron.update(sid, (d) => d.allocations.ports.push({ port: 18001, owner: 'writer:A' }), approveCas),
      api.baron.update(sid, (d) => d.allocations.ports.push({ port: 18002, owner: 'writer:B' }), approveCas),
    ]);
    const ok = results.filter((r) => r.status === 'fulfilled').length;
    const conflicts = results.filter((r) => r.status === 'rejected' && /revision conflict/.test(String(r.reason))).length;
    const disk = JSON.parse(vmsh('cat /opt/baron/state/state.json'));
    notes.push(`10 concurrent writers: ${ok} succeeded, ${conflicts} conflict; final revision ${disk.revision}, ports ${JSON.stringify(disk.allocations.ports)}`);
    assert.equal(ok, 1);
    assert.equal(conflicts, 1);
    assert.equal(disk.revision, 2);
    assert.equal(disk.allocations.ports.length, 2);
  });

  test('11 a corrupt state file is reported and never overwritten blindly', async () => {
    vmsh('cp /opt/baron/state/state.json /tmp/state.good && printf "{broken" > /opt/baron/state/state.json');
    const r = await api.baron.inspect(sid);
    assert.equal(r.prepared, false);
    assert.ok(r.issues.some((i) => /not valid JSON/.test(i)));
    await assert.rejects(api.baron.update(sid, () => undefined, approveCas), /not prepared/);
    const op = api.testing!.catalog.get('baron.state.cas')!;
    const args = ['2', Buffer.from(JSON.stringify({ ...JSON.parse(vmsh('cat /tmp/state.good')), revision: 3 })).toString('base64')];
    const res = await api.connections.run(sid, op, args, { approval: api.testing!.mintApproval(op, sid, args) });
    assert.equal(res.code, 7);
    assert.equal(vmsh('cat /opt/baron/state/state.json'), '{broken');
    vmsh('cp /tmp/state.good /opt/baron/state/state.json && rm -f /tmp/state.good');
    assert.equal((await api.baron.inspect(sid)).prepared, true);
    notes.push('11 corrupt state: reported by inspect, CAS refused (exit 7), file left as found; restored out-of-band');
  });

  test('12 secrets: sudo password never in audit log; prepare audited', async () => {
    const audit = await fs.readFile(api.audit.path, 'utf8');
    assert.ok(!audit.includes(pw()));
    const outcomes = (await api.audit.read()).filter((e) => e.op === 'baron.prepare').map((e) => e.outcome);
    notes.push(`12 prepare audit trail: ${outcomes.join(', ')}`);
    assert.ok(outcomes.includes('succeeded'));
  });
});
