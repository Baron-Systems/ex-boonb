import * as assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { khHost, parseKeyOutput, parseKeysStatus } from '../../src/apps/AppAccessService';
import { evaluateCheck, parseHooks, parsePyproject } from '../../src/apps/appMeta';
import { AppStore, EXPORT_FORMAT } from '../../src/apps/AppStore';
import {
  GIT_CHECK_SCRIPT,
  HOSTKEY_PIN_SCRIPT,
  KEY_CREATE_SCRIPT,
  KEY_DELETE_SCRIPT,
  KEY_ROTATE_SCRIPT,
  KEYS_STATUS_SCRIPT,
  OFFICIAL_HOST_FINGERPRINTS,
} from '../../src/apps/gitScripts';
import { AppInput, APP_TEMPLATES, checkBranch, checkCommit, parseGitUrl, validateAppInput } from '../../src/apps/model';
import { checkArgs, OP_GIT_CHECK, OP_HOSTKEY_PIN, OP_KEY_CREATE, OP_KEY_DELETE } from '../../src/ops/catalog';
import { BaronError } from '../../src/core/errors';
import { ED25519, ED25519_FP } from './hostKeys.test';

const pub: AppInput = { name: 'my_app', variant: 'Default', title: 'My App', repoUrl: 'https://github.com/example/my_app', defaultBranch: 'main', visibility: 'public', auth: 'none' };
const priv: AppInput = { name: 'secret_app', variant: 'Default', title: 'Secret', repoUrl: 'git@git.example.com:team/secret_app.git', defaultBranch: 'develop', visibility: 'private', auth: 'deployKey' };
const SHA = 'a'.repeat(40);

suite('4b: application model', () => {
  test('git URLs: https, ssh://, scp-like accepted', () => {
    const a = parseGitUrl('https://github.com/Baron-Systems/erp');
    assert.ok(!('error' in a) && a.transport === 'https' && a.host === 'github.com');
    const b = parseGitUrl('git@github.com:Org/app.git');
    assert.ok(!('error' in b) && b.transport === 'ssh' && b.user === 'git' && b.port === 22);
    const c = parseGitUrl('ssh://git@192.168.122.147:2222/srv/git/app.git');
    assert.ok(!('error' in c) && c.port === 2222);
  });

  test('git URLs: credentials, insecure transports, local paths and injection rejected', () => {
    for (const bad of [
      'https://user:token@github.com/x/y', 'https://token@github.com/x/y', 'http://github.com/x/y', 'git://github.com/x/y',
      'file:///srv/repo', '/srv/repo.git', '../repo', '-uhelp', 'ext::sh -c id', 'https://github.com/x/../../etc', 'git@host:--upload-pack=x',
      'https://github.com/x y',
    ]) {
      assert.ok('error' in parseGitUrl(bad), bad);
    }
  });

  test('branch / commit validation', () => {
    for (const ok of ['main', 'version-16', 'version-16+', 'feature/x.y']) {
      assert.equal(checkBranch(ok), undefined, ok);
    }
    for (const bad of ['', '-x', 'a..b', 'x/', 'x.lock', 'a b', '$(id)']) {
      assert.ok(checkBranch(bad), bad);
    }
    assert.equal(checkCommit(''), undefined);
    assert.equal(checkCommit(SHA), undefined);
    assert.ok(checkCommit('abc123'));
  });

  test('access rules: private needs SSH + deploy key; frappe is not an application', () => {
    assert.doesNotThrow(() => validateAppInput(pub));
    assert.doesNotThrow(() => validateAppInput(priv));
    assert.throws(() => validateAppInput({ ...priv, auth: 'none' }), /deploy key/);
    assert.throws(() => validateAppInput({ ...priv, repoUrl: 'https://github.com/team/secret_app' }), /SSH URL/);
    assert.throws(() => validateAppInput({ ...pub, repoUrl: 'git@github.com:example/my_app.git' }), /SSH URLs need a deploy key/);
    assert.throws(() => validateAppInput({ ...pub, name: 'frappe' }), /Framework Profile/);
    assert.throws(() => validateAppInput({ ...pub, name: 'My-App' }), /Python package name/);
  });

  test('the only template is Baron ERP (Baron-Systems/erp @ trade); no external application is offered by default', () => {
    assert.deepEqual(APP_TEMPLATES.map((t) => [t.name, t.variant, t.title, t.repoUrl, t.defaultBranch, t.auth]), [['erpnext', 'Trade', 'Baron ERP', 'https://github.com/Baron-Systems/erp', 'trade', 'none']]);
    assert.ok(APP_TEMPLATES.every((t) => t.repoUrl.startsWith('https://github.com/Baron-Systems/')), 'templates come only from Baron Systems');
    assert.ok(!APP_TEMPLATES.some((t) => /github\.com\/frappe\//.test(t.repoUrl)), 'no upstream/external apps');
    APP_TEMPLATES.forEach((t) => assert.doesNotThrow(() => validateAppInput(t)));
  });
});

suite('4b: application store', () => {
  let dir: string;
  setup(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-apps-'));
  });
  teardown(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  test('CRUD, 0600, uniqueness, no secrets', async () => {
    const s = new AppStore(dir);
    await s.load();
    const a = await s.add(pub);
    assert.match(a.id, /^app-[0-9a-f]{16}$/);
    await assert.rejects(s.add(pub), (e: unknown) => e instanceof BaronError && /already registered/.test(e.message));
    await assert.rejects(s.add({ ...pub, variant: 'default' }), /already registered/, 'variant comparison is case-insensitive');
    const b = await s.add(priv);
    await s.update(b.id, { ...priv, defaultBranch: 'main', pinnedCommit: SHA });
    assert.equal(s.get(b.id)!.pinnedCommit, SHA);
    assert.equal((await fs.stat(s.filePath)).mode & 0o777, 0o600);
    const text = await fs.readFile(s.filePath, 'utf8');
    assert.doesNotMatch(text, /PRIVATE KEY|password|token/i);
    await s.remove(a.id);
    const s2 = new AppStore(dir);
    await s2.load();
    assert.deepEqual(s2.list().map((x) => x.name), ['secret_app']);
  });

  test('corrupt file is moved aside; unknown fields stripped', async () => {
    await fs.writeFile(path.join(dir, 'apps.json'), '{oops');
    const s = new AppStore(dir);
    assert.ok((await s.load()).recoveredFrom);
    await fs.writeFile(path.join(dir, 'apps.json'), JSON.stringify({ schemaVersion: 1, apps: [{ id: 'app-0123456789abcdef', ...pub, privateKey: '-----BEGIN', createdAt: 'x', updatedAt: 'x' }] }));
    const s2 = new AppStore(dir);
    await s2.load();
    assert.equal('privateKey' in s2.list()[0], false);
  });

  test('export/import: round trip, no overwrite, invalid entries reported', async () => {
    const s = new AppStore(dir);
    await s.load();
    await s.add(pub);
    await s.add(priv);
    const exported = s.exportJson();
    assert.equal(JSON.parse(exported).format, EXPORT_FORMAT);
    const dir2 = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-apps2-'));
    const t = new AppStore(dir2);
    await t.load();
    await t.add({ ...pub, title: 'local copy' });
    const doc = JSON.parse(exported);
    doc.apps.push({ ...pub, name: 'evil', repoUrl: 'https://u:p@github.com/x/y' });
    const rep = await t.importJson(JSON.stringify(doc));
    assert.deepEqual(rep.added, ['secret_app — Default']);
    assert.deepEqual(rep.skipped.map((x) => x.name).sort(), ['evil — Default', 'my_app — Default']);
    assert.equal(t.list().find((x) => x.name === 'my_app')!.title, 'local copy', 'existing entry not overwritten');
    await assert.rejects(t.importJson('{"format":"other"}'), /Not a Baron/);
    await fs.rm(dir2, { recursive: true, force: true });
  });
});

suite('4c-pre: application variants (schema v2)', () => {
  let dir: string;
  setup(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-variants-'));
  });
  teardown(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  const official: AppInput = { name: 'erpnext', variant: 'Upstream', title: 'ERP (local test copy)', repoUrl: 'git@git.example.invalid:test/erp_upstream.git', defaultBranch: 'main', visibility: 'private', auth: 'deployKey' };
  const baron: AppInput = { name: 'erpnext', variant: 'Trade', title: 'Baron ERP', repoUrl: 'https://github.com/Baron-Systems/erp', defaultBranch: 'trade', visibility: 'public', auth: 'none' };

  test('several variants of one package coexist, each with its own id; (name, variant) stays unique', async () => {
    const s = new AppStore(dir);
    await s.load();
    const a = await s.add(official);
    const b = await s.add(baron);
    assert.notEqual(a.id, b.id);
    assert.deepEqual(s.list().map((x) => `${x.name}/${x.variant}`), ['erpnext/Trade', 'erpnext/Upstream']);
    await assert.rejects(s.add({ ...baron, repoUrl: 'https://github.com/x/y' }), /already registered/);
    await s.update(b.id, { ...baron, defaultBranch: 'develop' });
    assert.equal(s.get(a.id)!.defaultBranch, 'main', 'editing one variant never touches another');
    await assert.rejects(s.update(b.id, { ...baron, variant: 'upstream' }), /already registered/, 'cannot rename into an existing variant');
  });

  test('backward compatible: a v1 apps.json migrates to v2 keeping ids (deploy keys still match)', async () => {
    await fs.writeFile(path.join(dir, 'apps.json'), JSON.stringify({ schemaVersion: 1, apps: [
      { id: 'app-0123456789abcdef', name: 'erpnext', title: 'Baron ERP', repoUrl: 'https://github.com/Baron-Systems/erp', defaultBranch: 'trade', visibility: 'public', auth: 'none', createdAt: 'x', updatedAt: 'x' },
    ] }));
    const s = new AppStore(dir);
    const rep = await s.load();
    assert.equal(rep.migratedFrom, 1);
    assert.deepEqual(s.list().map((x) => [x.id, x.variant]), [['app-0123456789abcdef', 'Default']]);
    assert.equal(JSON.parse(await fs.readFile(path.join(dir, 'apps.json'), 'utf8')).schemaVersion, 2);
    await s.add(baron);
    assert.equal(s.list().length, 2);
  });

  test('imports: v1 export files still import (variant Default); v2 round-trips variants', async () => {
    const s = new AppStore(dir);
    await s.load();
    const v1 = JSON.stringify({ format: EXPORT_FORMAT, version: 1, apps: [{ name: 'my_app', title: 'x', repoUrl: 'https://github.com/x/my_app', defaultBranch: 'main', visibility: 'public', auth: 'none' }] });
    assert.deepEqual((await s.importJson(v1)).added, ['my_app — Default']);
    await s.add(official);
    await s.add(baron);
    const dir2 = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-variants2-'));
    const t = new AppStore(dir2);
    await t.load();
    const rep = await t.importJson(s.exportJson());
    assert.deepEqual(rep.added.sort(), ['erpnext — Trade', 'erpnext — Upstream', 'my_app — Default']);
    await fs.rm(dir2, { recursive: true, force: true });
  });

  test('variant labels are validated', () => {
    assert.throws(() => validateAppInput({ ...official, variant: '' }), /Variant/);
    assert.throws(() => validateAppInput({ ...official, variant: 'x'.repeat(41) }), /Variant/);
    assert.doesNotThrow(() => validateAppInput({ ...official, variant: 'Trade (v2)' }));
  });
});

suite('4b: metadata + check evaluation', () => {
  const pyproject = `[project]\nname = "my_app"\nrequires-python = ">=3.14"\n\n[tool.bench.frappe-dependencies]\nfrappe = ">=16.0.0,<17.0.0"\nerpnext = ">=16.0.0"\n`;
  const hooks = `app_name = "my_app"\napp_title = "My App"\nrequired_apps = [\n  "frappe",\n  "frappe/erpnext",\n]\n`;

  test('pyproject + hooks parsing', () => {
    assert.deepEqual(parsePyproject(pyproject), { projectName: 'my_app', requiresPython: '>=3.14', frappeDependencies: { frappe: '>=16.0.0,<17.0.0', erpnext: '>=16.0.0' } });
    assert.deepEqual(parseHooks(hooks), { requiredApps: ['frappe', 'erpnext'], hooksAppName: 'my_app', hooksAppTitle: 'My App' });
  });

  const out = (o: { top?: string; pkg?: string; files?: Record<string, string>; extra?: string } = {}) =>
    [
      `@@BARON@@ head ${SHA}`,
      `@@BARON@@ target ${SHA}`,
      `@@BARON@@ top ${o.top ?? 'my_app pyproject.toml README.md'}`,
      `@@BARON@@ pkg ${o.pkg ?? '__init__.py hooks.py modules.txt'}`,
      ...Object.entries(o.files ?? { 'pyproject.toml': pyproject, 'my_app/hooks.py': hooks }).flatMap(([f, b]) => [`@@BARON@@ file ${f}`, b, '@@BARON@@ endfile']),
      o.extra ?? '',
      '@@BARON@@ done',
    ].join('\n');

  test('valid app → ok with metadata', () => {
    const r = evaluateCheck(out(), 'my_app');
    assert.equal(r.ok, true, JSON.stringify(r.errors));
    assert.deepEqual(r.metadata!.requiredApps, ['frappe', 'erpnext']);
  });

  test('identity comes from structure, not app_name alone', () => {
    const wrongDir = evaluateCheck(out({ top: 'other_app pyproject.toml', pkg: '' }), 'my_app');
    assert.equal(wrongDir.ok, false);
    assert.ok(wrongDir.errors.some((e) => e.code === 'structure'));
    const onlyAppName = evaluateCheck(out({ pkg: '__init__.py', files: { 'pyproject.toml': pyproject } }), 'my_app');
    assert.ok(onlyAppName.errors.some((e) => /hooks\.py/.test(e.message)), 'hooks.py file must exist in the package');
    const mismatch = evaluateCheck(out({ files: { 'pyproject.toml': pyproject, 'my_app/hooks.py': hooks.replace('app_name = "my_app"', 'app_name = "other"') } }), 'my_app');
    assert.equal(mismatch.ok, true);
    assert.ok(mismatch.warnings.some((w) => /app_name is "other"/.test(w)));
  });

  test('missing compatibility metadata is a warning, not success-by-default', () => {
    const r = evaluateCheck(out({ files: { 'pyproject.toml': '[project]\nname = "my_app"\n', 'my_app/hooks.py': hooks } }), 'my_app');
    assert.ok(r.warnings.some((w) => /requires-python/.test(w)));
    assert.ok(r.warnings.some((w) => /frappe-dependencies/.test(w)));
  });

  test('regression (found on a real VM): ssh messages with a bare CR are still parsed', () => {
    const r = evaluateCheck('@@BARON@@ error access git@10.0.0.5: Permission denied (publickey).\r fatal: Could not read from remote repository.\n', 'x');
    assert.equal(r.errors[0].code, 'access');
    assert.match(r.errors[0].message, /deploy key/);
  });

  test('error mapping: access, host key, branch list, commits', () => {
    assert.equal(evaluateCheck('@@BARON@@ error access git@h: Permission denied (publickey).', 'x').errors[0].message.includes('deploy key'), true);
    assert.equal(evaluateCheck('@@BARON@@ error access Host key verification failed.', 'x').errors[0].code, 'hostkey');
    const b = evaluateCheck('@@BARON@@ error branch\n@@BARON@@ branchlist main\n@@BARON@@ branchlist dev', 'x');
    assert.deepEqual(b.availableBranches, ['main', 'dev']);
    assert.equal(evaluateCheck(`@@BARON@@ head ${SHA}\n@@BARON@@ error commit-not-on-branch`, 'x').errors[0].code, 'commit-not-on-branch');
    assert.equal(evaluateCheck('@@BARON@@ error no-key', 'x').errors[0].code, 'no-key');
  });
});

suite('4b: server scripts and operations', () => {
  test('no script ever prints or reads a private key (only *.pub and fingerprints)', () => {
    for (const [n, s] of Object.entries({ KEYS_STATUS_SCRIPT, KEY_CREATE_SCRIPT, KEY_ROTATE_SCRIPT, KEY_DELETE_SCRIPT, GIT_CHECK_SCRIPT })) {
      assert.doesNotMatch(s, /cat "\$K"(?!\.pub)|cat "\$p"(?!\.pub)|head -c \d+ "\$K"(?!\.pub)/, n);
      assert.doesNotMatch(s, /\bsudo\b/, n);
    }
    assert.match(KEYS_STATUS_SCRIPT, /for p in "\$D"\/\*\.pub/);
  });

  test('key creation: umask 077, 0600, refuses to overwrite; delete shreds', () => {
    assert.match(KEY_CREATE_SCRIPT, /umask 077/);
    assert.match(KEY_CREATE_SCRIPT, /chmod 0600 "\$K"/);
    assert.match(KEY_CREATE_SCRIPT, /error exists"; exit 3/);
    assert.match(KEY_ROTATE_SCRIPT, /\.retired-\$1-\$ts/);
    assert.match(KEY_DELETE_SCRIPT, /shred -u/);
  });

  test('git.check isolation: own HOME, no credential helpers, https/ssh only, strict host keys, own temp dir', () => {
    assert.match(GIT_CHECK_SCRIPT, /export HOME="\$tmp"/);
    assert.match(GIT_CHECK_SCRIPT, /protocol\.allow=never -c protocol\.https\.allow=always -c protocol\.ssh\.allow=always -c credential\.helper=/);
    assert.match(GIT_CHECK_SCRIPT, /StrictHostKeyChecking=yes -o UserKnownHostsFile=\/opt\/baron\/secrets\/git_known_hosts/);
    assert.match(GIT_CHECK_SCRIPT, /IdentitiesOnly=yes -o IdentityAgent=none/);
    assert.match(GIT_CHECK_SCRIPT, /tmp="\$\(mktemp -d \/tmp\/baron-gitcheck\.XXXXXX\)"\ntrap 'cd \/; rm -rf -- "\$tmp"' EXIT/);
    assert.match(GIT_CHECK_SCRIPT, /ls-remote --heads -- "\$URL"/);
    // Regression (found on a real VM): branch membership must be proven by ancestry, not by object presence.
    assert.match(GIT_CHECK_SCRIPT, /merge-base --is-ancestor "\$WANT" "refs\/heads\/\$BR"/);
    assert.match(HOSTKEY_PIN_SCRIPT, /flock -w 30 9/);
  });

  test('operation arguments are strictly validated', () => {
    assert.equal(checkArgs(OP_GIT_CHECK, ['https://github.com/Baron-Systems/erp', 'trade', '', '', 'erpnext']), undefined);
    assert.equal(checkArgs(OP_GIT_CHECK, ['git@192.168.122.147:/srv/git/demo.git', 'main', SHA, 'app-0123456789abcdef', 'demo_app']), undefined);
    assert.ok(checkArgs(OP_GIT_CHECK, ['--upload-pack=id', 'main', '', '', 'x_y']));
    assert.ok(checkArgs(OP_GIT_CHECK, ['https://github.com/a/b', '-x', '', '', 'x_y']));
    assert.ok(checkArgs(OP_GIT_CHECK, ['https://github.com/a/b', 'main', 'abc', '', 'x_y']));
    assert.ok(checkArgs(OP_KEY_CREATE, ['../../etc', 'baron:s:x']));
    assert.ok(checkArgs(OP_KEY_CREATE, ['app-0123456789abcdef', 'evil comment']));
    assert.ok(checkArgs(OP_KEY_DELETE, ['*']));
    assert.equal(checkArgs(OP_HOSTKEY_PIN, ['[192.168.1.5]:2222', 'c3NoLWVkMjU1MTk=']), undefined);
    assert.ok(checkArgs(OP_HOSTKEY_PIN, ['host with space', 'AAAA']));
  });

  test('status / key output parsers', () => {
    const st = parseKeysStatus(`@@BARON@@ key app-0123456789abcdef ${ED25519_FP} 1 ssh-ed25519 ${ED25519} baron:s:my_app\n@@BARON@@ host github.com ssh-ed25519 ${ED25519}\n`);
    assert.equal(st.keys.get('app-0123456789abcdef')!.retired, 1);
    assert.match(st.keys.get('app-0123456789abcdef')!.publicKey!, /^ssh-ed25519 /);
    assert.equal(st.hosts.get('github.com')![0].sha256, ED25519_FP);
    assert.deepEqual(parseKeyOutput(`@@BARON@@ pub ssh-ed25519 ${ED25519} c\n@@BARON@@ fp ${ED25519_FP}\n`), { publicKey: `ssh-ed25519 ${ED25519} c`, fingerprint: ED25519_FP, retired: undefined, error: undefined });
    assert.equal(khHost('github.com', 22), 'github.com');
    assert.equal(khHost('10.0.0.5', 2222), '[10.0.0.5]:2222');
  });

  test('GitHub published fingerprints are embedded', () => {
    assert.equal(OFFICIAL_HOST_FINGERPRINTS['github.com'].length, 3);
  });
});
