import * as assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import type { BaronNode, ServerNode } from '../../src/ui/tree/nodes';
import { ScriptedPrompter } from './scripted';
import { TestSshd } from './sshd';

const EXT_ID = 'baron-systems.baron-frappe-manager';

/**
 * Phase 2 end-to-end against a disposable local sshd (127.0.0.1, random port, throwaway keys).
 * The extension runs with BARON_TEST_MODE=1, so it refuses every server that is not a test target.
 */
suite('Phase 2: SSH, host keys, preflight (local disposable sshd)', function () {
  this.timeout(60_000);
  let api: BaronApi;
  const sshd = new TestSshd();
  let serverId = '';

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
  });

  suiteTeardown(async () => {
    if (api) {
      api.setPrompter(undefined);
      await api.connections.disconnectAll();
      for (const s of api.store.list()) {
        await api.store.remove(s.id);
      }
    }
    await sshd.dispose();
  });

  test('add the disposable server as a test target', async () => {
    api.setPrompter(
      new ScriptedPrompter([
        'Local VM', '127.0.0.1', String(sshd.port), sshd.user, { pick: 'key' }, sshd.clientKey, { pick: 'test' }, { pick: true }, 'local',
      ]),
    );
    await vscode.commands.executeCommand('baron.addServer');
    const s = api.store.list().find((x) => x.name === 'Local VM');
    assert.ok(s);
    assert.equal(s.testTarget, true);
    assert.equal(s.status, 'unverified');
    serverId = s.id;
  });

  test('connecting without verification is impossible', async () => {
    await assert.rejects(api.connections.connect(serverId), /not verified/);
  });

  test('wrong fingerprint is refused; nothing pinned', async () => {
    const p = new ScriptedPrompter([{ pick: 'manual' }, 'SHA256:' + 'A'.repeat(43)]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.verifyHostKey', serverId);
    assert.equal(api.store.get(serverId)!.status, 'unverified');
    assert.equal(p.remaining, 0);
    // IP address → no SSHFP option; first use → TOFU offered.
    assert.deepEqual(p.offered[0], ['manual', 'tofu']);
  });

  test('correct out-of-band fingerprint pins the key', async () => {
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, sshd.hostKeyFingerprint()]));
    await vscode.commands.executeCommand('baron.verifyHostKey', serverId);
    const s = api.store.get(serverId)!;
    assert.equal(s.status, 'verified');
    assert.equal(s.hostKey!.sha256, sshd.hostKeyFingerprint());
    assert.equal(s.hostKey!.method, 'manual');
    const kh = await fs.readFile(api.connections.knownHostsFile, 'utf8');
    assert.match(kh, new RegExp(`^baron-${serverId} ssh-ed25519 `, 'm'));
  });

  test('connect + test connection', async () => {
    const p = new ScriptedPrompter([]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.connect', serverId);
    assert.equal(api.connections.state(serverId).state, 'connected');
    assert.ok(p.infos.some((m) => m.includes(`as ${sshd.user}@`)));
    const r = (await api.connections.test(serverId)) as { remoteUser: string };
    assert.equal(r.remoteUser, sshd.user);
    const [node] = api.tree.getChildren() as ServerNode[];
    assert.equal(node.toTreeItem().contextValue, 'server.verified.test.connected');
  });

  test('read-only preflight produces a report, tree data and a script-free webview', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.runPreflight', serverId);
    const report = api.preflight.get(serverId);
    assert.ok(report);
    assert.equal(report.facts.probeVersion, 1);
    assert.ok(report.facts.os.prettyName);
    assert.ok((report.facts.mem.totalBytes ?? 0) > 0);
    assert.ok(report.checks.some((c) => c.id === 'docker'));
    assert.ok(report.facts.listeners.some((l) => l.port === sshd.port), 'sees the test sshd listener');

    const html = api.panels.html(serverId)!;
    assert.match(html, /Preflight — Local VM/);
    assert.doesNotMatch(html, /<script/i);

    const [node] = api.tree.getChildren() as ServerNode[];
    const [overview, , infra] = api.tree.getChildren(node);
    assert.ok(labels(api.tree.getChildren(overview)).includes('Preflight'));
    const containers = api.tree.getChildren(api.tree.getChildren(infra)[0]);
    assert.ok(containers.length >= 1);

    // Cached report survives a reload of the cache.
    await api.preflight.loadCache();
    assert.equal(api.preflight.get(serverId)?.collectedAt, report.collectedAt);
  });

  test('disconnect closes the shared master', async () => {
    await vscode.commands.executeCommand('baron.disconnect', serverId);
    assert.equal(api.connections.state(serverId).state, 'disconnected');
  });

  test('a changed host key blocks all connections; TOFU is not offered; manual re-verification restores access', async () => {
    const oldFp = api.store.get(serverId)!.hostKey!.sha256;
    await sshd.rotateHostKey();
    assert.notEqual(sshd.hostKeyFingerprint(), oldFp);

    await assert.rejects(api.connections.connect(serverId), (e: unknown) => (e as { kind?: string }).kind === 'HostKey');
    assert.equal(api.connections.state(serverId).state, 'error');

    // Declining the warning leaves the old pin in place.
    api.setPrompter(new ScriptedPrompter([false]));
    await vscode.commands.executeCommand('baron.verifyHostKey', serverId);
    assert.equal(api.store.get(serverId)!.hostKey!.sha256, oldFp);

    const p = new ScriptedPrompter([true, { pick: 'manual' }, sshd.hostKeyFingerprint()]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.verifyHostKey', serverId);
    assert.deepEqual(p.offered[0], ['manual'], 'only out-of-band verification for a changed key');
    assert.equal(api.store.get(serverId)!.hostKey!.sha256, sshd.hostKeyFingerprint());

    await api.connections.connect(serverId);
    assert.equal(api.connections.state(serverId).state, 'connected');
    await api.connections.disconnect(serverId);
  });

  test('test mode refuses servers that are not test targets', async () => {
    const prod = await api.store.add({
      name: 'Prod Guard', host: '127.0.0.1', port: sshd.port, username: sshd.user, identityFile: sshd.clientKey,
      useAgent: false, environment: 'production', testTarget: false, tags: [],
    });
    const pinned = api.store.get(serverId)!.hostKey!;
    await api.store.pinHostKey(prod.id, { algorithm: pinned.algorithm, publicKey: pinned.publicKey, sha256: pinned.sha256, method: 'manual' });
    await assert.rejects(api.connections.connect(prod.id), /Test mode/);
    await api.store.remove(prod.id);
  });

  test('import from an ssh config file: valid entries imported, invalid and duplicate skipped', async () => {
    const cfgDir = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-cfg-'));
    const cfg = path.join(cfgDir, 'config');
    await fs.writeFile(
      cfg,
      [
        'Host *', '  ServerAliveInterval 30',
        'Host web1', '  HostName 203.0.113.21', '  User baron', '  Port 2222',
        'Host 192.168.0.110', '  HostName 192.168.0.110', '  Port 7311', '  User baron',
        'Host 192.168.0.110', '  User other',
        'Host 1692.168.1.201', '  HostName 1692.168.1.201', '  User baron',
        'Host already', `  HostName 127.0.0.1`, `  Port ${sshd.port}`, `  User ${sshd.user}`,
        '',
      ].join('\n'),
    );
    const p = new ScriptedPrompter([{ pickMany: 'all' }, { pick: 'test' }]);
    api.setPrompter(p);
    const before = api.store.list().length;
    await vscode.commands.executeCommand('baron.importSshConfig', { configPath: cfg });
    const imported = api.store.list().filter((s) => s.tags.includes('imported'));
    assert.deepEqual(imported.map((s) => s.name).sort(), ['192.168.0.110', 'web1']);
    const web1 = imported.find((s) => s.name === 'web1')!;
    assert.equal(web1.port, 2222);
    assert.equal(web1.sshConfigAlias, undefined, 'alias only kept for the default ~/.ssh/config');
    assert.equal(web1.status, 'unverified');
    assert.equal(imported.find((s) => s.name === '192.168.0.110')!.port, 7311);
    assert.equal(api.store.list().length, before + 2);
    assert.ok(p.warnings.some((w) => w.includes('1692.168.1.201')));
    assert.deepEqual(p.offered[0].sort(), ['192.168.0.110', 'web1'], '"already" (same endpoint as Local VM) is not offered');
    await fs.rm(cfgDir, { recursive: true, force: true });
  });

  test('removing a server drops its connection and preflight cache', async () => {
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.removeServer', serverId);
    assert.equal(api.store.get(serverId), undefined);
    assert.equal(api.preflight.get(serverId), undefined);
  });
});
