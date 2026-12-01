import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { checkNewAppName, scaffold, scrub } from '../../src/apps/scaffold';
import { deployToStaging, devRemoteTarget, promote } from '../../src/commands/devCommands';
import { BaronError } from '../../src/core/errors';
import type { ServerRecord } from '../../src/core/model/server';
import { GitHubClient, githubRepoOf, pushNewRepo } from '../../src/github/github';
import { Approval } from '../../src/ops/approval';
import { CATALOG, checkArgs, OP_H_IMAGE_IMPORT, OP_H_IMAGE_UPLOAD, OP_H_SITE_DEV, OP_H_SITE_STAGING } from '../../src/ops/catalog';
import { SafetyGate } from '../../src/ops/safety';

const spec = { name: 'baron_crm', title: 'Baron CRM', description: 'Customers "and" leads', publisher: 'Baron Systems', email: 'dev@example.com', license: 'MIT' as const };

function server(id: string, over: Partial<ServerRecord> = {}): ServerRecord {
  return { id, name: id, host: `${id}.example.net`, port: 22, username: 'baron', useAgent: true, environment: 'test', testTarget: true, tags: [], status: 'verified', createdAt: '', updatedAt: '', ...over };
}

suite('10: New App scaffold', () => {
  test('the files bench new-app creates for Frappe 16; values are quoted, the module name is derived from the title', () => {
    const f = scaffold(spec);
    assert.deepEqual(Object.keys(f).sort(), [
      '.gitignore', 'README.md', 'baron_crm/__init__.py', 'baron_crm/baron_crm/__init__.py', 'baron_crm/config/__init__.py', 'baron_crm/hooks.py',
      'baron_crm/modules.txt', 'baron_crm/patches.txt', 'baron_crm/public/.gitkeep', 'baron_crm/templates/__init__.py', 'baron_crm/templates/pages/__init__.py',
      'baron_crm/www/.gitkeep', 'license.txt', 'pyproject.toml',
    ]);
    assert.match(f['pyproject.toml'], /^name = "baron_crm"$/m);
    assert.match(f['pyproject.toml'], /build-backend = "flit_core.buildapi"/);
    assert.match(f['pyproject.toml'], /\[tool\.bench\.frappe-dependencies\]\nfrappe = ">=16\.0\.0-dev,<17\.0\.0"/);
    assert.match(f['baron_crm/hooks.py'], /^app_description = "Customers \\"and\\" leads"$/m, 'quotes escaped');
    assert.equal(f['baron_crm/__init__.py'], '__version__ = "0.0.1"\n');
    assert.equal(f['baron_crm/modules.txt'], 'Baron CRM\n');
    assert.match(f['baron_crm/patches.txt'], /\[pre_model_sync\][\s\S]*\[post_model_sync\]/);
    assert.equal(scrub('  Sales & Leads! '), 'sales_leads');
    for (const bad of ['Baron', '1app', 'a', 'frappe', 'baron-crm', 'x'.repeat(64)]) {
      assert.ok(checkNewAppName(bad), bad);
    }
    assert.equal(checkNewAppName('baron_crm'), undefined);
  });

  test('a real first commit pushed to a (local) remote: the token only in the environment, never an argument', async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'baron-newapp-'));
    const bare = mkdtempSync(path.join(os.tmpdir(), 'baron-remote-'));
    execFileSync('git', ['init', '-q', '--bare', bare]);
    for (const [f, text] of Object.entries(scaffold(spec))) {
      await fs.mkdir(path.dirname(path.join(dir, f)), { recursive: true });
      await fs.writeFile(path.join(dir, f), text);
    }
    const calls: Array<{ args: string[]; env: NodeJS.ProcessEnv }> = [];
    const { runGit } = await import('../../src/github/github');
    process.env.BARON_GITHUB_TEST_REMOTE = bare;
    try {
      const sha = await pushNewRepo(dir, 'https://github.com/baron/baron_crm.git', 'ghp_SECRETTOKEN1234', { name: 'T', email: 't@example.com' },
        async (args, o) => (calls.push({ args, env: o.env }), runGit(args, o)));
      assert.match(sha, /^[0-9a-f]{40}$/);
      assert.equal(execFileSync('git', ['-C', bare, 'rev-parse', 'main']).toString().trim(), sha);
      assert.match(execFileSync('git', ['-C', bare, 'ls-tree', '-r', '--name-only', 'main']).toString(), /baron_crm\/hooks\.py/);
      assert.ok(calls.every((c) => !c.args.join(' ').includes('SECRETTOKEN')), 'never in an argument');
      assert.ok(calls.every((c) => c.env.BARON_GH_TOKEN === 'ghp_SECRETTOKEN1234' && /askpass\.sh$/.test(String(c.env.GIT_ASKPASS))));
      assert.equal(execFileSync('git', ['-C', dir, 'remote', 'get-url', 'origin']).toString().trim(), 'https://github.com/baron/baron_crm.git');
      assert.doesNotMatch(await fs.readFile(path.join(dir, '.git/config'), 'utf8'), /SECRETTOKEN/);
    } finally {
      delete process.env.BARON_GITHUB_TEST_REMOTE;
    }
    await assert.rejects(pushNewRepo(dir, 'https://evil.example/x.git', 't', { name: 'a', email: 'b' }), /Unexpected repository URL/);
    const failing = pushNewRepo(dir, 'https://github.com/a/b.git', 'ghp_LEAKCHECK99', { name: 'a', email: 'b' }, async () => ({ code: 128, stdout: '', stderr: 'fatal: bad token ghp_LEAKCHECK99' }));
    await assert.rejects(failing, (e: Error) => !e.message.includes('ghp_LEAKCHECK99') && /\*\*\*/.test(e.message));
  });
});

suite('10: GitHub', () => {
  test('repository URLs; API calls with the bearer token; user vs organization; errors', async () => {
    assert.deepEqual(githubRepoOf('https://github.com/baron/crm.git'), { owner: 'baron', name: 'crm' });
    assert.deepEqual(githubRepoOf('git@github.com:baron/crm.git'), { owner: 'baron', name: 'crm' });
    assert.equal(githubRepoOf('https://gitlab.com/a/b.git'), undefined);
    const calls: Array<{ url: string; method: string; auth: string; body?: string }> = [];
    const fetchImpl = async (url: string, init: { method: string; headers: Record<string, string>; body?: string }) => {
      calls.push({ url, method: init.method, auth: init.headers.Authorization, ...(init.body ? { body: init.body } : {}) });
      if (url.endsWith('/repos/baron/missing')) {
        return { status: 404, json: async () => ({ message: 'Not Found' }) };
      }
      if (url.includes('/orgs/denied/')) {
        return { status: 403, json: async () => ({ message: 'Resource not accessible' }) };
      }
      return { status: 201, json: async () => ({ full_name: 'baron/crm', clone_url: 'https://github.com/baron/crm.git', html_url: 'https://github.com/baron/crm', private: true, default_branch: 'main' }) };
    };
    const c = new GitHubClient('tok', 'https://api.test', fetchImpl);
    assert.equal(await c.repo('baron', 'missing'), undefined);
    const r = await c.createRepo('me', 'me', 'crm', true, 'd');
    assert.equal(r.cloneUrl, 'https://github.com/baron/crm.git');
    await c.createRepo('acme', 'me', 'crm', false, 'd');
    assert.deepEqual(calls.slice(1).map((x) => `${x.method} ${x.url}`), ['POST https://api.test/user/repos', 'POST https://api.test/orgs/acme/repos']);
    assert.equal(JSON.parse(calls[1].body!).auto_init, false, 'an EMPTY repository');
    assert.ok(calls.every((x) => x.auth === 'Bearer tok'));
    await assert.rejects(c.createRepo('denied', 'me', 'x', true, ''), (e: BaronError) => e.kind === 'Auth' && /not accessible/.test(e.message));
  });
});

suite('10: dev, staging, image transfer', () => {
  test('operations: risks, grammar, chunk upload without approval', () => {
    assert.equal(OP_H_SITE_DEV.risk, 'change');
    assert.ok(checkArgs(OP_H_SITE_DEV, ['erp.example.com', 'none']));
    assert.equal(checkArgs(OP_H_SITE_DEV, ['erp.example.com', 'frappe,baron_crm']), undefined);
    assert.ok(checkArgs(OP_H_SITE_STAGING, ['erp.example.com', 'maybe']));
    assert.equal(OP_H_IMAGE_UPLOAD.risk, 'read', 'staging area only; nothing loads before image-import');
    assert.equal(OP_H_IMAGE_IMPORT.risk, 'change');
    assert.ok(checkArgs(OP_H_IMAGE_IMPORT, ['aaaaaaaaaaaa', 'z'.repeat(64)]));
    assert.ok(CATALOG.has('helper.image-export-drop'));
    assert.equal(devRemoteTarget(server('vm'), '/home/baron/baron-dev/erp-example-com'), 'vscode-remote://ssh-remote+baron%40vm.example.net/home/baron/baron-dev/erp-example-com');
    assert.equal(devRemoteTarget(server('vm', { sshConfigAlias: 'devbox' }), '/d'), 'vscode-remote://ssh-remote+devbox/d');
  });

  test('promote: transfer once, then one site after another; the first failure stops the rest', async () => {
    const order: string[] = [];
    const prompter = {
      confirm: async () => true, input: async (o: { prompt: string }) => /Type "([^"]+)"/.exec(o.prompt)?.[1] ?? 'x', pick: async <T>(i: Array<{ value: T }>) => i[0].value,
      pickMany: async <T>(i: Array<{ value: T }>) => i.map((x) => x.value), info: () => undefined, warn: (m: string) => order.push(`warn ${m}`),
      progress: async <T>(_t: string, f: (tok: never) => Promise<T>) => f({} as never),
    };
    const gate = new SafetyGate(() => prompter as never, { append: async () => undefined } as never, { info: () => undefined } as never);
    const site = (name: string, hash12: string) => ({ site: name, hash12, state: 'ready', apps: [], mode: 'economy', tier: 'small' });
    const d = {
      servers: { require: (id: string) => server(id, id === 'prod' ? { environment: 'production' } : {}), list: () => [server('stg'), server('prod', { environment: 'production' })] },
      sites: {
        list: async (id: string) => (id === 'stg' ? [site('staging.erp.example.com', 'bbbbbbbbbbbb')] : [site('erp.example.com', 'aaaaaaaaaaaa'), site('shop.example.com', 'aaaaaaaaaaaa')]),
        runApproved: async (_s: string, op: { id: string }, args: string[], a: Approval) => (assert.ok(a instanceof Approval), order.push(`${op.id} ${args[0]}`), { ok: true }),
        waitIdle: async (_s: string, name: string) => ({ ...site(name, 'bbbbbbbbbbbb'), state: name === 'erp.example.com' ? 'update-failed' : 'ready' }),
      },
      build: { status: async (id: string) => (id === 'stg' ? { state: 'done', manifest: { profile: { id: 'p-erp', revision: 3 } } } : undefined) },
      profiles: { read: async () => ({ name: 'erp', revision: 3 }), list: async () => [{ id: 'p-erp', revisions: [1, 2, 3] }] },
      images: { transfer: async (s: string, t: string, h: string) => void order.push(`transfer ${s}→${t} ${h}`) },
      gate, prompter: () => prompter, output: { append: () => undefined, show: () => undefined }, pollMs: 1,
    };
    const r = await promote(d as never, { serverId: 'stg', site: 'staging.erp.example.com', targetServerId: 'prod', sites: ['erp.example.com', 'shop.example.com'] });
    assert.deepEqual(r.map((x) => `${x.site}:${x.state}`), ['erp.example.com:update-failed', 'shop.example.com:not started']);
    assert.deepEqual(order.slice(0, 2), ['transfer stg→prod bbbbbbbbbbbb', 'helper.site-update erp.example.com']);
    assert.ok(!order.includes('helper.site-update shop.example.com'));
  });

  test('1.1.7 Deploy to Staging: profile read, saved and built on the BUILD SERVER, image copied to the staging server, then the update', async () => {
    const calls: string[] = [];
    const prompter = {
      confirm: async () => true, input: async (o: { prompt: string }) => /Type "([^"]+)"/.exec(o.prompt)?.[1] ?? 'x', pick: async <T>(i: Array<{ value: T }>) => i.find((x) => x.value === ('baron_crm' as never))?.value ?? i[0].value,
      pickMany: async <T>(i: Array<{ value: T }>) => i.map((x) => x.value), info: () => undefined, warn: () => undefined,
      progress: async <T>(_t: string, f: (tok: never) => Promise<T>) => f({} as never),
    };
    const gate = new SafetyGate(() => prompter as never, { append: async () => undefined } as never, { info: () => undefined } as never);
    const rev3 = { name: 'erp', profileId: 'p-erp', revision: 3, hash: 'a'.repeat(64), framework: { repoUrl: 'https://github.com/o/frappe', branch: 'version-16', commit: 'f'.repeat(40) },
      apps: [{ name: 'baron_crm', appId: 'crm', repoUrl: 'https://github.com/o/crm', branch: 'main', commit: '1'.repeat(40) }], builder: {}, runtime: {} };
    const rev4 = { ...rev3, revision: 4, hash: 'b'.repeat(64), apps: [{ ...rev3.apps[0], commit: '2'.repeat(40) }] };
    const built = new Set<string>();
    const site = { site: 'staging.erp.example.com', hash12: 'aaaaaaaaaaaa', state: 'ready', apps: [], mode: 'economy', tier: 'small' };
    const d = {
      servers: { require: (id: string) => server(id), list: () => [server('bs'), server('stg')] },
      buildServer: { id: 'bs', require: async () => 'bs' },
      sites: {
        list: async (id: string) => (id === 'stg' ? [site] : []),
        runApproved: async (sid: string, op: { id: string }, args: string[], a: Approval) => (assert.ok(a instanceof Approval), calls.push(`${op.id}@${sid} ${args.join(' ')}`), { ok: true }),
        waitIdle: async () => ({ ...site, hash12: 'bbbbbbbbbbbb' }),
        images: async () => [],
      },
      build: {
        status: async (sid: string, h: string) => (sid === 'stg' && h === 'aaaaaaaaaaaa' ? { state: 'done', manifest: { profile: { id: 'p-erp', revision: 3 } } } : built.has(`${sid}|${h}`) ? { state: 'done' } : undefined),
        start: async (sid: string, r: { revision: number }) => (calls.push(`build@${sid} rev ${r.revision}`), built.add(`${sid}|bbbbbbbbbbbb`)),
        effectiveSources: () => ({ imageRegistry: 'r', nodeDistUrl: 'n', pypiIndexUrl: 'p', npmRegistry: 'm', debianMirror: 'd', buildkitImage: 'b' }),
      },
      profiles: {
        read: async (sid: string, id: string, n: number) => (calls.push(`read@${sid} ${id} ${n}`), sid === 'bs' ? rev3 : Promise.reject(new Error('missing'))),
        list: async (sid: string) => (sid === 'bs' ? [{ id: 'p-erp', revisions: [1, 2, 3] }] : []),
        assemble: async (sid: string, spec2: { revision: number }) => (calls.push(`assemble@${sid} rev ${spec2.revision}`), { draft: rev4, checkErrors: [] }),
        saveArgs: (r: { profileId: string; revision: number }) => [r.profileId, String(r.revision), 'x'],
        save: async (sid: string, r: { revision: number }) => void calls.push(`save@${sid} rev ${r.revision}`),
      },
      images: { transfer: async (s: string, t: string, h: string) => (calls.push(`transfer ${s}→${t} ${h}`), built.add(`${t}|${h}`), { size: 1, sha256: 'x' }) },
      github: async () => undefined,
      docs: { show: async () => undefined },
      gate, prompter: () => prompter, output: { append: () => undefined, show: () => undefined }, pollMs: 1,
    };
    const r = await deployToStaging(d as never, { serverId: 'stg', site: 'staging.erp.example.com', app: 'baron_crm' });
    assert.equal(r.hash12, 'bbbbbbbbbbbb');
    assert.equal(r.revision, 4);
    assert.deepEqual(calls, [
      'read@bs p-erp 3',
      'assemble@bs rev 4',
      'save@bs rev 4',
      'build@bs rev 4',
      'transfer bs→stg bbbbbbbbbbbb',
      'helper.site-update@stg staging.erp.example.com bbbbbbbbbbbb 0',
    ]);
  });
});
