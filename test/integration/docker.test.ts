import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import type { BaronNode } from '../../src/ui/tree/nodes';
import { ScriptedPrompter } from './scripted';
import { TestSshd } from './sshd';

const EXT_ID = 'baron-systems.baron-frappe-manager';
const H = (c: string) => c.repeat(64);
const ID = { mariadb: H('a'), siteA: H('b'), siteB: H('c'), oldTool: H('d') };

async function until(cond: () => boolean | Promise<boolean>, ms = 15_000, what = 'condition'): Promise<void> {
  const start = Date.now();
  while (!(await cond())) {
    if (Date.now() - start > ms) {
      throw new Error(`timed out waiting for ${what}`);
    }
    await new Promise((r) => setTimeout(r, 100));
  }
}

function remoteProcs(pattern: string): number {
  try {
    return execFileSync('pgrep', ['-fc', pattern]).toString().trim().split('\n').map(Number)[0] ?? 0;
  } catch {
    return 0;
  }
}

/**
 * Phase 3 end-to-end against the disposable local sshd with a FAKE docker CLI on its PATH.
 * The fake simulates: a shared MariaDB used by two compose projects, a stopped standalone container, unused resources.
 * No real Docker, no real server is touched.
 *
 * Phase 4d.0: first the server is shown as LEGACY (docker group) → read-only, every change refused before any prompt.
 * Then the REAL baron-helper runs from an unprivileged test root (same program, test-root mode) and every Phase 3
 * operation goes through it with a signed approval.
 */
suite('Phase 3: Docker management (local sshd + fake docker)', function () {
  this.timeout(90_000);
  let api: BaronApi;
  const sshd = new TestSshd({ fakeDocker: true });
  let sid = '';
  let helperCommand = '';
  const readHelperAudit = (): { verb: string; result: string; approval?: string }[] => {
    const root = helperCommand.split("'")[1];
    return readFileSync(path.join(root, 'var/log/baron/helper.jsonl'), 'utf8').trim().split('\n').map((l: string) => JSON.parse(l));
  };
  const labels = (nodes: BaronNode[]) => nodes.map((n) => String(n.toTreeItem().label));

  suiteSetup(async function () {
    if (!TestSshd.available()) {
      this.skip();
    }
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    await sshd.start();
    const s = await api.store.add({
      name: 'Docker VM', host: '127.0.0.1', port: sshd.port, username: sshd.user, identityFile: sshd.clientKey,
      useAgent: false, environment: 'test', testTarget: true, tags: [],
    });
    sid = s.id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, sshd.hostKeyFingerprint()]));
    await vscode.commands.executeCommand('baron.verifyHostKey', sid);
    assert.equal(api.store.get(sid)!.status, 'verified');
  });

  suiteTeardown(async () => {
    delete process.env.BARON_TEST_HELPER_COMMAND;
    if (api) {
      api.setPrompter(undefined);
      api.docker.stopAll();
      await api.connections.disconnectAll();
      for (const s of api.store.list()) {
        await api.store.remove(s.id);
      }
    }
    for (const t of vscode.window.terminals) {
      t.dispose();
    }
    await sshd.dispose();
  });

  test('4d.0: without a verified helper Docker is READ-ONLY (no fallback to direct access, no prompt)', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.connect', sid);
    await until(() => !!api.helper.get(sid), 10_000, 'helper probe');
    assert.notEqual(api.helper.get(sid)!.state, 'helper-verified', 'the local test account has no helper at the real path');
    const real = api.helper.get(sid)!;
    api.helper.setStatusForTesting(sid, { ...real, state: 'legacy-group', readVia: 'group', installed: false, keyOk: false, inDockerGroup: true });
    api.docker.forget(sid);
    const inv = await api.docker.refresh(sid);
    assert.equal(inv.containers.length, 4, 'reads still work (docker group)');
    const auditBefore = (await api.audit.read()).length;
    const p = new ScriptedPrompter([]);
    api.setPrompter(p);
    for (const [cmd, a] of [
      ['baron.container.stop', { serverId: sid, containerId: ID.siteB }],
      ['baron.container.restart', { serverId: sid, containerId: ID.mariadb }],
      ['baron.container.remove', { serverId: sid, containerId: ID.oldTool }],
      ['baron.volume.remove', { serverId: sid, volumeName: 'orphan_vol' }],
      ['baron.image.remove', { serverId: sid, imageId: `sha256:${H('4')}` }],
      ['baron.network.remove', { serverId: sid, networkId: H('9') }],
      ['baron.container.shell', { serverId: sid, containerId: ID.siteA }],
    ] as const) {
      await vscode.commands.executeCommand(cmd, a);
    }
    assert.equal(p.asked.length, 0, 'no confirmation was even shown');
    assert.equal((await api.audit.read()).length, auditBefore, 'nothing approved or executed');
    const st = await sshd.fakeDockerState();
    assert.equal(st.containers.length, 4);
    assert.equal(st.volumes.length, 2);
    assert.equal(st.containers.find((c) => c.name === 'site-b-backend')!.state, 'running');
    assert.equal(vscode.window.terminals.length, 0);
  });

  test('4d.0: with the verified helper, inventory comes through it (Env values never leave the server)', async () => {
    const h = await sshd.installHelperRoot();
    helperCommand = h.command;
    process.env.BARON_TEST_HELPER_COMMAND = h.command;
    await api.secrets.set(sid, 'approvalKey', JSON.stringify({ ...h.key, helperServerId: h.serverId, alg: 'ed25519' }));
    const real = api.helper.get(sid)!;
    api.helper.setStatusForTesting(sid, {
      ...real, state: 'helper-verified', readVia: 'helper', installed: true, problems: [], warnings: [], keyOk: true, inDockerGroup: false,
      helperServerId: h.serverId, approvalKid: h.key.kid, approvalPub: h.key.pub, version: '1.1.0',
    });
    api.docker.stopLive(sid);
    api.docker.forget(sid);
    await api.docker.refresh(sid);
    api.docker.startLive(sid);
    const out = await api.connections.run(sid, api.testing!.catalog.get('helper.inventory')!, []);
    assert.match(out.stdout, /DB_PASSWORD/);
    assert.ok(!out.stdout.includes('hunter2-env'), 'env values redacted by the helper');
  });

  test('connecting starts live Docker updates and fills the tree', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    await until(() => api.docker.isLive(sid) && (api.docker.get(sid)?.containers.length ?? 0) === 4, 20_000, 'live inventory');
    const inv = api.docker.get(sid)!;
    assert.equal(inv.serverVersion, '27.3.1');
    assert.equal(inv.containers.find((c) => c.id === ID.mariadb)?.stats?.cpu, '0.50%');

    const [server] = api.tree.getChildren();
    const infra = api.tree.getChildren(server)[2];
    assert.match(String(infra.toTreeItem().description), /live/);
    const [containers, images, , , networks, volumes] = api.tree.getChildren(infra);
    assert.deepEqual(labels(api.tree.getChildren(containers)), ['project: infra', 'project: site-a', 'project: site-b', 'standalone']);
    assert.equal(api.tree.getChildren(images).length, 4);
    assert.ok(labels(api.tree.getChildren(networks)).includes('shared_db'));
    assert.deepEqual(labels(api.tree.getChildren(volumes)), ['dbdata', 'orphan_vol']);
  });

  test('restarting a SHARED database shows the impact on other sites and needs the typed name', async () => {
    const p = new ScriptedPrompter([true, 'mariadb']);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.container.restart', { serverId: sid, containerId: ID.mariadb });
    assert.equal(p.remaining, 0, 'confirmation + typed name were both requested');
    const audit = await api.audit.read();
    const last = audit.slice(-2);
    assert.deepEqual(last.map((e) => e.outcome), ['approved', 'succeeded']);
    assert.match(last[0].command, new RegExp(`^sudo -n /opt/baron/bin/baron-helper container-restart ${ID.mariadb.slice(0, 12)}`));
    const audit2 = readHelperAudit();
    const rec = audit2.filter((r) => r.verb === 'container-restart').pop()!;
    assert.equal(rec.result, 'ok');
    assert.equal(rec.approval, 'valid');
    assert.ok(!JSON.stringify(audit2).includes('v1.'), 'no tokens in the server audit');
  });

  test('impact text names the affected projects', async () => {
    const { impact } = await api.docker.containerImpact(sid, ID.mariadb, 'stop');
    assert.equal(impact.level, 'shared');
    assert.deepEqual(impact.affectedGroups.sort(), ['project: site-a', 'project: site-b']);
  });

  test('declining leaves the container untouched (and is audited)', async () => {
    api.setPrompter(new ScriptedPrompter([false]));
    await vscode.commands.executeCommand('baron.container.stop', { serverId: sid, containerId: ID.siteB });
    assert.equal((await sshd.fakeDockerState()).containers.find((c) => c.name === 'site-b-backend')!.state, 'running');
    assert.equal((await api.audit.read()).pop()!.outcome, 'declined');
  });

  test('starting a stopped isolated container updates the tree live (docker events)', async () => {
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.container.start', { serverId: sid, containerId: ID.oldTool });
    await until(() => api.docker.get(sid)!.containers.find((c) => c.id === ID.oldTool)!.state === 'running', 10_000, 'running state');
  });

  test('in-use volumes / images are blocked without any prompt; unused ones need typed confirmation', async () => {
    const p1 = new ScriptedPrompter([]);
    api.setPrompter(p1);
    await vscode.commands.executeCommand('baron.volume.remove', { serverId: sid, volumeName: 'dbdata' });
    assert.ok((await sshd.fakeDockerState()).volumes.some((v) => v.name === 'dbdata'));
    assert.equal((await api.audit.read()).pop()!.outcome, 'blocked');

    await vscode.commands.executeCommand('baron.image.remove', { serverId: sid, imageId: `sha256:${H('2')}` });
    assert.equal((await sshd.fakeDockerState()).images.length, 4);

    api.setPrompter(new ScriptedPrompter([true, 'orphan_vol']));
    await vscode.commands.executeCommand('baron.volume.remove', { serverId: sid, volumeName: 'orphan_vol' });
    assert.ok(!(await sshd.fakeDockerState()).volumes.some((v) => v.name === 'orphan_vol'));

    api.setPrompter(new ScriptedPrompter([true, 'old/unused:1.0']));
    await vscode.commands.executeCommand('baron.image.remove', { serverId: sid, imageId: `sha256:${H('4')}` });
    assert.equal((await sshd.fakeDockerState()).images.length, 3);

    api.setPrompter(new ScriptedPrompter([true, 'unused_net']));
    await vscode.commands.executeCommand('baron.network.remove', { serverId: sid, networkId: H('9') });
    assert.ok(!(await sshd.fakeDockerState()).networks.some((n) => n.name === 'unused_net'));
  });

  test('running containers are never removed', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.container.remove', { serverId: sid, containerId: ID.siteA });
    assert.equal((await sshd.fakeDockerState()).containers.length, 4);
  });

  test('live logs: follow, filter, save (secrets masked), stop kills the remote stream', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    const uri = (await vscode.commands.executeCommand('baron.container.logs', { serverId: sid, containerId: ID.siteA, tail: '5', since: '', follow: true })) as vscode.Uri;
    assert.equal(uri.scheme, 'baron-log');
    await api.logs.waitForLines(uri, 8);
    await until(() => remoteProcs(`fake-docker.cjs logs`) >= 1, 5000, 'remote logs process');
    const text = api.logs.text(uri);
    assert.match(text, /FOLLOWING \(live\)/);
    assert.match(text, /site-a-backend log line 7/);
    assert.ok(!text.includes('hunter2'), 'secret masked');

    await vscode.commands.executeCommand('baron.logs.filter', uri, 'line 3');
    const filtered = api.logs.text(uri).split('\n').filter((l) => l && !l.startsWith('#'));
    assert.ok(filtered.length >= 1 && filtered.every((l) => l.includes('line 3')));

    const dest = vscode.Uri.file(path.join(os.tmpdir(), `baron-log-${Date.now()}.log`));
    await vscode.commands.executeCommand('baron.logs.save', uri, dest);
    const saved = await fs.readFile(dest.fsPath, 'utf8');
    assert.match(saved, /filter "line 3"/);
    assert.ok(!saved.includes('hunter2'));
    await fs.rm(dest.fsPath);

    await vscode.commands.executeCommand('baron.logs.stop', uri);
    await until(() => api.logs.stateOf(uri) === 'stopped', 5000, 'stopped state');
    await until(() => remoteProcs(`fake-docker.cjs logs`) === 0, 5000, 'remote logs process to exit');
    await until(() => remoteProcs(`baron-helper logs`) === 0, 5000, 'helper logs process to exit');
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
  });

  test('terminals: warning first; declining opens nothing; accepting opens a pinned ssh terminal', async () => {
    const before = vscode.window.terminals.length;
    const p = new ScriptedPrompter([false]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.server.terminal', sid);
    assert.equal(vscode.window.terminals.length, before);

    api.setPrompter(new ScriptedPrompter([true]));
    const term = (await vscode.commands.executeCommand('baron.container.shell', { serverId: sid, containerId: ID.siteA })) as vscode.Terminal;
    assert.ok(term);
    assert.match(term.name, /site-a-backend @ Docker VM/);
    const args = (term.creationOptions as vscode.TerminalOptions).shellArgs as string[];
    assert.ok(args.includes('-t') && args.includes('StrictHostKeyChecking=yes'));
    assert.match(args[args.length - 1], new RegExp(`baron-helper' exec-shell ${ID.siteA} [0-9a-f]{32}$`), 'shell only via the helper with a one-time ticket');
    term.dispose();
    const last = (await api.audit.read()).pop()!;
    assert.equal(last.op, 'terminal.open');
    assert.ok(!/[0-9a-f]{32}/.test(last.command.replace(ID.siteA.slice(0, 12), '')), 'ticket not in the local audit');
    assert.ok(readHelperAudit().some((r) => r.verb === 'exec-authorize' && r.result === 'ok' && r.approval === 'valid'));
  });

  test('Docker install: existing Docker is detected, nothing is changed', async () => {
    const p = new ScriptedPrompter([]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.docker.install', sid);
    assert.ok(p.infos.some((m) => /already installed/.test(m)));
    assert.ok(!(await api.audit.read()).some((e) => e.op === 'docker.install.run'));
  });

  test('disconnect stops live updates and the remote events stream', async () => {
    await until(() => remoteProcs('fake-docker.cjs events') >= 1, 5000, 'events stream');
    await vscode.commands.executeCommand('baron.disconnect', sid);
    assert.equal(api.docker.isLive(sid), false);
    await until(() => remoteProcs('fake-docker.cjs events') === 0, 5000, 'events stream to exit');
    await until(() => remoteProcs('baron-helper events') === 0, 5000, 'helper events process to exit');
  });

  test('4d.0: the private approval key never appears in local or server logs/audit', async () => {
    const key = JSON.parse((await api.secrets.get(sid, 'approvalKey'))!).seed as string;
    assert.ok(key && key.length === 44);
    const local = await fs.readFile(api.audit.path, 'utf8');
    assert.ok(!local.includes(key));
    const server = await fs.readFile(path.join(helperCommand.split("'")[1], 'var/log/baron/helper.jsonl'), 'utf8');
    assert.ok(server.length > 0 && !server.includes(key), 'server audit has no key');
  });
});
