import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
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
 */
suite('Phase 3: Docker management (local sshd + fake docker)', function () {
  this.timeout(90_000);
  let api: BaronApi;
  const sshd = new TestSshd({ fakeDocker: true });
  let sid = '';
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

  test('connecting starts live Docker updates and fills the tree', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.connect', sid);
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
    assert.equal(last[0].command, `docker restart ${ID.mariadb.slice(0, 12)}`);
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
    await vscode.commands.executeCommand('baron.network.remove', { serverId: sid, networkId: '9'.repeat(12) });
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
    assert.match(args[args.length - 1], new RegExp(`^docker exec -it -- ${ID.siteA}`));
    term.dispose();
    assert.equal((await api.audit.read()).pop()!.op, 'terminal.open');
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
  });
});
