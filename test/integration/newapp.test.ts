import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import { fakeGitHubServer } from '../fakes/github';
import { ScriptedPrompter } from './scripted';

/** Phase 10 New App against a fake GitHub API and a local bare repository (no network, no account). */
suite('Phase 10: New App (fake GitHub)', function () {
  this.timeout(120_000);
  let api: BaronApi;
  let gh: Awaited<ReturnType<typeof fakeGitHubServer>>;
  const appsDir = mkdtempSync(path.join(os.tmpdir(), 'baron-apps-'));
  const bare = mkdtempSync(path.join(os.tmpdir(), 'baron-bare-'));

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>('baron-systems.baron-server-manager')!.activate();
    gh = await fakeGitHubServer();
    execFileSync('git', ['init', '-q', '--bare', bare]);
    process.env.BARON_GITHUB_API = gh.url;
    process.env.BARON_GITHUB_TEST_TOKEN = 'ghp_FAKE_TOKEN_123456';
    process.env.BARON_GITHUB_TEST_REMOTE = bare;
    await vscode.workspace.getConfiguration('baron').update('appsDir', appsDir, vscode.ConfigurationTarget.Global);
  });

  suiteTeardown(async () => {
    delete process.env.BARON_GITHUB_API;
    delete process.env.BARON_GITHUB_TEST_TOKEN;
    delete process.env.BARON_GITHUB_TEST_REMOTE;
    await vscode.workspace.getConfiguration('baron').update('appsDir', undefined, vscode.ConfigurationTarget.Global);
    api?.setPrompter(undefined);
    await gh?.close();
  });

  test('skeleton + EMPTY private repository + first push + registry entry with a deploy key', async () => {
    const p = new ScriptedPrompter([true]);
    api.setPrompter(p);
    const spec = { name: 'baron_crm', title: 'Baron CRM', description: 'CRM', publisher: 'Baron Systems', email: 'dev@example.com', license: 'MIT', owner: 'baron-systems', private: true };
    const r = (await vscode.commands.executeCommand('baron.apps.newApp', { spec, noOpen: true })) as { dir: string; repo: string; commit: string; appId: string };
    assert.deepEqual(api.commandErrors().filter((e) => e.startsWith('baron.apps.newApp')), []);
    assert.equal(r.repo, 'https://github.com/baron-systems/baron_crm');
    assert.equal(gh.repos.get('baron-systems/baron_crm')?.private, true);
    assert.ok(gh.tokens.every((t) => t === 'Bearer ghp_FAKE_TOKEN_123456'));
    assert.equal(execFileSync('git', ['-C', bare, 'rev-parse', 'main']).toString().trim(), r.commit);
    const files = execFileSync('git', ['-C', bare, 'ls-tree', '-r', '--name-only', 'main']).toString().trim().split('\n');
    assert.ok(files.includes('pyproject.toml') && files.includes('baron_crm/hooks.py') && files.includes('baron_crm/baron_crm/__init__.py'), files.join(','));
    const entry = api.apps.list().find((a) => a.id === r.appId)!;
    assert.deepEqual([entry.name, entry.repoUrl, entry.auth, entry.visibility, entry.defaultBranch], ['baron_crm', 'git@github.com:baron-systems/baron_crm.git', 'deployKey', 'private', 'main']);
    assert.doesNotMatch(await fs.readFile(path.join(r.dir, '.git/config'), 'utf8'), /ghp_/);
    // the same name again is refused before anything is created
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.apps.newApp', { spec, noOpen: true });
    assert.match(api.commandErrors().at(-1)!, /already in the registry/);
    await api.apps.remove(r.appId);
  });
});
