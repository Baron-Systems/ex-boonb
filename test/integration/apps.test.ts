import * as assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import { ScriptedPrompter } from './scripted';

const EXT_ID = 'baron-systems.baron-frappe-manager';

/** Phase 4b local integration: the Applications view and registry commands (no server involved). */
suite('Phase 4b: Applications registry (local)', () => {
  let api: BaronApi;
  const label = (n: { toTreeItem(): vscode.TreeItem }) => String(n.toTreeItem().label);

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const a of api.apps.list()) {
      await api.apps.remove(a.id);
    }
  });

  suiteTeardown(async () => {
    api.setPrompter(undefined);
    for (const a of api.apps.list()) {
      await api.apps.remove(a.id);
    }
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
  });

  test('Applications view is contributed with localisable name (en/ar)', async () => {
    const pkg = vscode.extensions.getExtension(EXT_ID)!.packageJSON as { contributes: { views: { baron: { id: string; name: string }[] } } };
    assert.ok(pkg.contributes.views.baron.some((v) => v.id === 'baron.apps'));
    const root = vscode.extensions.getExtension(EXT_ID)!.extensionPath;
    assert.equal(JSON.parse(await fs.readFile(path.join(root, 'package.nls.ar.json'), 'utf8'))['baron.apps.viewName'], 'التطبيقات');
    assert.equal(JSON.parse(await fs.readFile(path.join(root, 'package.nls.json'), 'utf8'))['baron.apps.viewName'], 'Applications');
    await vscode.commands.executeCommand('baron.apps.focus');
  });

  test('add a private app (SSH) and Baron ERP from its template (pre-filled, unchanged)', async () => {
    api.setPrompter(new ScriptedPrompter([{ pick: -1 }, 'my_private', 'Default', 'My Private', 'git@git.example.com:team/my_private.git', { pick: 'private' }, 'main', '']));
    await vscode.commands.executeCommand('baron.apps.add');
    const keep = { keep: true } as const;
    const p = new ScriptedPrompter([{ pick: 0 }, keep, keep, keep, keep, { pick: 'public' }, keep, keep]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.apps.add');
    assert.deepEqual(p.offered[0], ['-1', '0'], 'templates offered: Blank + Baron ERP only');
    const erp = api.apps.list().find((a) => a.name === 'erpnext')!;
    assert.deepEqual([erp.variant, erp.title, erp.repoUrl, erp.defaultBranch, erp.auth, erp.visibility], ['Trade', 'Baron ERP', 'https://github.com/Baron-Systems/erp', 'trade', 'none', 'public']);
    // another variant of the same package, added manually (any repository can still be added by hand)
    api.setPrompter(new ScriptedPrompter([{ pick: -1 }, 'erpnext', 'Upstream', 'ERP (local copy)', 'git@git.example.com:team/erp.git', { pick: 'private' }, 'main', '']));
    await vscode.commands.executeCommand('baron.apps.add');
    assert.deepEqual(api.apps.list().filter((a) => a.name === 'erpnext').map((a) => a.variant), ['Trade', 'Upstream']);
    assert.deepEqual(api.appsTree.getChildren().map(label), ['erpnext — Trade', 'erpnext — Upstream', 'my_private — Default']);
  });

  test('form validators reject the framework name, credentials in URLs and short commits', async () => {
    for (const script of [
      [{ pick: -1 }, 'frappe'],
      [{ pick: -1 }, 'ok_name', 'Default', '', 'https://user:token@github.com/x/y'],
      [{ pick: -1 }, 'ok_name', 'Default', '', 'https://github.com/x/y', { pick: 'public' }, 'main', 'abc123'],
      [{ pick: 0 }, 'erpnext', 'upstream'],
    ]) {
      api.setPrompter(new ScriptedPrompter(script));
      await vscode.commands.executeCommand('baron.apps.add'); // validator failure → error message, nothing added
    }
    assert.equal(api.apps.list().length, 3, 'duplicate variant (case-insensitive) refused');
  });

  test('a private app over https is refused by the store (tokens are never stored)', async () => {
    api.setPrompter(new ScriptedPrompter([{ pick: -1 }, 'https_priv', 'Default', '', 'https://github.com/x/https_priv', { pick: 'private' }, 'main', '']));
    await vscode.commands.executeCommand('baron.apps.add');
    assert.ok(!api.apps.list().some((a) => a.name === 'https_priv'));
  });

  test('edit: pin a commit; tree shows repository, branch, pinned commit and access', async () => {
    const id = api.apps.list().find((a) => a.name === 'my_private')!.id;
    api.setPrompter(new ScriptedPrompter(['my_private', 'Default', 'My Private', 'git@git.example.com:team/my_private.git', { pick: 'private' }, 'release', 'b'.repeat(40)]));
    await vscode.commands.executeCommand('baron.apps.edit', { appId: id });
    const a = api.apps.require(id);
    assert.equal(a.defaultBranch, 'release');
    assert.equal(a.pinnedCommit, 'b'.repeat(40));
    const node = api.appsTree.getChildren().find((n) => label(n) === 'my_private — Default')!;
    assert.match(String(node.toTreeItem().description), /private · release · pinned bbbbbbb/);
    assert.equal(node.toTreeItem().contextValue, 'app.private');
    const kids = api.appsTree.getChildren(node).map((n) => [label(n), String(n.toTreeItem().description)]);
    assert.deepEqual(kids.slice(0, 4), [
      ['Repository', 'git@git.example.com:team/my_private.git'],
      ['Branch', 'release'],
      ['Pinned commit', 'b'.repeat(40)],
      ['Access', 'deploy key per server'],
    ]);
  });

  test('export → remove → import restores the same ids; export contains no secrets', async () => {
    const file = vscode.Uri.file(path.join(os.tmpdir(), `baron-apps-it-${Date.now()}.json`));
    await vscode.commands.executeCommand('baron.apps.export', file);
    const before = api.apps.list();
    const text = await fs.readFile(file.fsPath, 'utf8');
    assert.doesNotMatch(text, /PRIVATE KEY|-----BEGIN|ssh-ed25519 AAAA|token|password/i);
    for (const a of before) {
      api.setPrompter(new ScriptedPrompter([true]));
      await vscode.commands.executeCommand('baron.apps.remove', { appId: a.id });
    }
    assert.equal(api.apps.list().length, 0);
    await vscode.commands.executeCommand('baron.apps.import', file);
    assert.deepEqual(api.apps.list().map((a) => a.id).sort(), before.map((a) => a.id).sort());
    await vscode.commands.executeCommand('baron.apps.import', file);
    assert.equal(api.apps.list().length, before.length, 're-import does not duplicate or overwrite');
    await fs.rm(file.fsPath);
  });
});
