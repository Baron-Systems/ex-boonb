import * as assert from 'node:assert/strict';
import * as path from 'node:path';
import * as vscode from 'vscode';
import { ServerStore } from '../../src/core/config/serverStore';
import type { BaronApi } from '../../src/extension';
// Type-only: runtime node instances come from the extension bundle.
import type { ServerNode } from '../../src/ui/tree/nodes';
import { ScriptedPrompter } from './scripted';

export const EXT_ID = 'baron-systems.baron-server-manager';

/** name, host, port, user, auth, key path, environment, [testTarget], tags */
export const addScript = (name: string, env: 'production' | 'staging' | 'test' = 'production') => [
  name,
  '203.0.113.10',
  '2222',
  'baron',
  { pick: 'agentAndKey' },
  '~/.ssh/id_ed25519',
  { pick: env },
  ...(env === 'production' ? [] : [{ pick: true }]),
  'eu, hetzner',
];

suite('Baron extension (integration)', () => {
  let api: BaronApi;

  suiteSetup(async () => {
    const ext = vscode.extensions.getExtension<BaronApi>(EXT_ID);
    assert.ok(ext, 'extension is installed in the test host');
    api = await ext.activate();
  });

  teardown(async () => {
    api.setPrompter(undefined);
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
      await api.secrets.deleteAllForServer(s.id);
    }
  });

  test('all contributed commands are registered', async () => {
    const pkg = vscode.extensions.getExtension(EXT_ID)!.packageJSON as { contributes: { commands: { command: string }[] } };
    const all = await vscode.commands.getCommands(true);
    for (const { command } of pkg.contributes.commands) {
      assert.ok(all.includes(command), `${command} registered`);
      assert.ok(api.commandIds.includes(command), `${command} wrapped by registry`);
    }
  });

  test('Baron view container opens', async () => {
    await vscode.commands.executeCommand('workbench.view.extension.baron');
    await vscode.commands.executeCommand('baron.servers.focus');
  });

  test('add server → appears in tree with sections, becomes active, persists to disk', async () => {
    const p = new ScriptedPrompter(addScript('Prod 1'));
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.addServer');

    const roots = api.tree.getChildren();
    assert.equal(roots.length, 1);
    const node = roots[0] as ServerNode;
    assert.equal(node.server.name, 'Prod 1');
    assert.equal(node.server.port, 2222);
    assert.equal(node.server.status, 'unverified');
    assert.equal(node.toTreeItem().contextValue, 'server.unverified.production.disconnected');

    const sections = api.tree.getChildren(node).map((n) => (n.toTreeItem().label as string));
    assert.deepEqual(sections, ['Overview', 'Sites', 'Infrastructure', 'Framework Profiles']);
    const infra = api.tree.getChildren(api.tree.getChildren(node)[2]).map((n) => n.toTreeItem().label);
    assert.deepEqual(infra, ['Containers', 'Images', 'Databases', 'Redis', 'Networks', 'Volumes', 'Reverse Proxy']);

    assert.equal(api.activeServer.id, node.server.id);
    assert.match(api.activeServer.text, /Baron: Prod 1/);

    const reloaded = new ServerStore(path.dirname(api.store.filePath));
    await reloaded.load();
    assert.deepEqual(reloaded.list(), api.store.list());
  });

  test('Escape during the form adds nothing and shows no error', async () => {
    const p = new ScriptedPrompter(['Half done', undefined]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.addServer');
    assert.equal(api.store.list().length, 0);
  });

  test('edit server via tree node arg; endpoint change keeps it unverified', async () => {
    api.setPrompter(new ScriptedPrompter(addScript('Stage', 'staging')));
    await vscode.commands.executeCommand('baron.addServer');
    const [node] = api.tree.getChildren() as ServerNode[];
    assert.equal(node.server.testTarget, true);

    api.setPrompter(
      new ScriptedPrompter(['Stage Renamed', 'stage.example.com', '22', 'deploy', { pick: 'alias' }, 'stage-alias', { pick: 'test' }, { pick: false }, '']),
    );
    await vscode.commands.executeCommand('baron.editServer', node);
    const s = api.store.get(node.server.id)!;
    assert.equal(s.name, 'Stage Renamed');
    assert.equal(s.host, 'stage.example.com');
    assert.equal(s.sshConfigAlias, 'stage-alias');
    assert.equal(s.useAgent, false);
    assert.equal(s.identityFile, undefined);
    assert.equal(s.status, 'unverified');
  });

  test('remove: cancelled confirmation keeps the server; confirmed removal deletes it and its secrets', async () => {
    api.setPrompter(new ScriptedPrompter(addScript('To Remove')));
    await vscode.commands.executeCommand('baron.addServer');
    const [node] = api.tree.getChildren() as ServerNode[];
    await api.secrets.set(node.server.id, 'deployKey', 'integration-test-secret');
    assert.ok(await api.secrets.has(node.server.id, 'deployKey'));

    api.setPrompter(new ScriptedPrompter([false]));
    await vscode.commands.executeCommand('baron.removeServer', node);
    assert.equal(api.store.list().length, 1);

    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.removeServer', node);
    assert.equal(api.store.list().length, 0);
    assert.equal(await api.secrets.has(node.server.id, 'deployKey'), false);
    assert.equal(api.activeServer.id, undefined);
    assert.match(api.activeServer.text, /Baron: 0 servers/);
  });

  test('invalid values are rejected by the form validators', async () => {
    api.setPrompter(new ScriptedPrompter(['Bad', '1692.168.1.201']));
    // The scripted prompter throws when a validator rejects; the registry turns that into an error message, not a crash.
    await vscode.commands.executeCommand('baron.addServer');
    assert.equal(api.store.list().length, 0);
  });

  test('dashboard renders servers without scripts and updates on change', async () => {
    api.setPrompter(new ScriptedPrompter(addScript('Dash <b>Srv</b>')));
    await vscode.commands.executeCommand('baron.addServer');
    await vscode.commands.executeCommand('baron.openDashboard');
    assert.ok(api.dashboard.isOpen);
    const html = api.dashboard.html!;
    assert.match(html, /Dash &lt;b&gt;Srv&lt;\/b&gt;/);
    assert.doesNotMatch(html, /<script/i);

    const [node] = api.tree.getChildren() as ServerNode[];
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.removeServer', node);
    assert.match(api.dashboard.html!, /No servers registered/);
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
  });

  test('servers.json never contains secrets', async () => {
    api.setPrompter(new ScriptedPrompter(addScript('Secret Check')));
    await vscode.commands.executeCommand('baron.addServer');
    const [node] = api.tree.getChildren() as ServerNode[];
    await api.secrets.set(node.server.id, 'sudoPassword', 'never-on-disk-123');
    const raw = await vscode.workspace.fs.readFile(vscode.Uri.file(api.store.filePath));
    const text = Buffer.from(raw).toString('utf8');
    assert.ok(!text.includes('never-on-disk-123'));
    assert.ok(!/password|passphrase|BEGIN/i.test(text));
  });
});
