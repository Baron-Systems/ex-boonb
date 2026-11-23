import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { parseBuilderResolve } from '../../src/profiles/builder';
import { evaluateCompat, installOrder } from '../../src/profiles/compat';
import {
  BUILDER_VERSION,
  canonicalJson,
  hashInput,
  profileHash,
  profileIdFor,
  ProfileRevision,
  validateRevision,
} from '../../src/profiles/model';
import { BUILDER_RESOLVE_SCRIPT, PROFILE_SAVE_SCRIPT, PROFILES_LIST_SCRIPT, VERIFY_PY } from '../../src/profiles/profileScripts';
import { diffRevisions, parseProfilesList, ProfileService } from '../../src/profiles/ProfileService';
import { satisfiesPep440, satisfiesSemver, seriesSatisfiesPep440 } from '../../src/profiles/versions';
import { checkArgs, OP_BUILDER_RESOLVE, OP_PROFILE_SAVE } from '../../src/ops/catalog';

const C1 = 'c0d0425d871958beac117dde17f16e5fa6730f83';
const C2 = '886ab6ae187244e7f1b852393384ab6019d56264';
const DIG = 'sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f';
const NODE = '4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb';

function rev(over: Partial<ProfileRevision> = {}): ProfileRevision {
  const body = {
    framework: { repoUrl: 'https://github.com/Baron-Systems/frappe', branch: 'version-16+', commit: C1, version: '16.60.0', requiresPython: '>=3.14,<3.15', nodeEngine: '>=24' },
    apps: [{ appId: 'app-0123456789abcdef', name: 'erpnext', repoUrl: 'https://github.com/Baron-Systems/erp', branch: 'trade', commit: C2, auth: 'none' as const, version: '16.0.0', requiresPython: '>=3.14', frappeDependencies: { frappe: '>=16.60.0,<17.0.0' }, requiredApps: [] }],
    runtime: { python: '3.14', node: '24.22.3' },
    builder: { version: BUILDER_VERSION, arch: 'amd64', baseImage: 'python:3.14-slim-trixie', baseImageDigest: DIG, nodeTarball: { file: 'node-v24.22.3-linux-x64.tar.xz', sha256: NODE } },
    ...over,
  };
  const b = { framework: body.framework, apps: body.apps, runtime: body.runtime, builder: body.builder };
  return {
    schema: 1, profileId: 'p-v16-standard', name: 'v16 standard', revision: 1, createdAt: '2026-11-23T00:00:00Z', createdBy: 'test',
    ...b, validation: { checkedAt: 'x', warnings: [] }, hashInput: hashInput(b), hash: profileHash(b),
  } as ProfileRevision;
}

suite('4c: version ranges', () => {
  test('PEP 440 subset', () => {
    assert.equal(satisfiesPep440('16.60.0', '>=16.60.0,<17.0.0'), true);
    assert.equal(satisfiesPep440('16.59.9', '>=16.60.0,<17.0.0'), false);
    assert.equal(satisfiesPep440('17.0.0', '>=16.60.0,<17.0.0'), false);
    assert.equal(satisfiesPep440('16.60.0', '~=16.60'), true);
    assert.equal(satisfiesPep440('17.0', '~=16.60'), false);
    assert.equal(satisfiesPep440('16.60.2', '==16.60.*'), true);
    assert.equal(satisfiesPep440('16.61.0', '==16.60.*'), false);
    assert.equal(satisfiesPep440('16.0', '>= 16 , != 16.0'), false);
    assert.equal(satisfiesPep440('16.0', 'latest'), undefined, 'unparseable → unverifiable, never "ok"');
  });

  test('Python series (3.14 from python:3.14-slim)', () => {
    assert.equal(seriesSatisfiesPep440('3.14', '>=3.14,<3.15'), true);
    assert.equal(seriesSatisfiesPep440('3.14', '>=3.14'), true);
    assert.equal(seriesSatisfiesPep440('3.14', '<3.12'), false);
    assert.equal(seriesSatisfiesPep440('3.14', '>=3.14.2'), undefined, 'depends on the patch release');
  });

  test('npm semver subset (engines.node)', () => {
    for (const [r, want] of [['>=24', true], ['^24.0.0', true], ['~24.22.0', true], ['24.x', true], ['>=18 <25', true], ['<=24', true], ['>=25', false], ['^22 || ^24', true], ['^22', false], ['20 - 24', undefined]] as const) {
      assert.equal(satisfiesSemver('24.22.3', r), want, r);
    }
  });
});

suite('4c: compatibility evaluation', () => {
  const fw = { version: '16.60.0', requiresPython: '>=3.14,<3.15', nodeEngine: '>=24' };
  const rt = { python: '3.14', node: '24.22.3' };
  const erp = { name: 'erpnext', version: '16.0.0', requiresPython: '>=3.14', frappeDependencies: { frappe: '>=16.60.0,<17.0.0' }, requiredApps: [] };

  test('framework 16.60.0 + an ERP app requiring frappe >=16.60.0 is compatible', () => {
    const r = evaluateCompat(fw, [erp], rt);
    assert.equal(r.ok, true, JSON.stringify(r.errors));
    assert.deepEqual(r.order, ['erpnext']);
  });

  test('every error names the application that causes it', () => {
    const r = evaluateCompat(fw, [
      { name: 'future_app', requiresPython: '>=3.14', frappeDependencies: { frappe: '>=17.0.0' }, requiredApps: [] },
      { name: 'py_old', requiresPython: '<3.12', frappeDependencies: { frappe: '>=16' }, requiredApps: [] },
      { name: 'needs_erp', requiresPython: '>=3.14', frappeDependencies: { frappe: '>=16' }, requiredApps: ['frappe', 'erpnext'] },
      { name: 'hrms_like', requiresPython: '>=3.14', frappeDependencies: { frappe: '>=16', erpnext: '>=17' }, requiredApps: [] },
    ], rt);
    assert.equal(r.ok, false);
    const by = (app: string) => r.errors.filter((e) => e.app === app).map((e) => e.message).join(' | ');
    assert.match(by('future_app'), /requires frappe >=17\.0\.0; the framework is 16\.60\.0/);
    assert.match(by('py_old'), /requires Python <3\.12/);
    assert.match(by('needs_erp'), /erpnext .* not in this profile/);
    assert.match(by('hrms_like'), /requires erpnext >=17, which is not in this profile/);
  });

  test('dependency version mismatch between apps', () => {
    const r = evaluateCompat(fw, [erp, { name: 'hrms_like', requiresPython: '>=3.14', frappeDependencies: { frappe: '>=16', erpnext: '>=17' }, requiredApps: ['erpnext'] }], rt);
    assert.match(r.errors[0].message, /requires erpnext >=17; erpnext in this profile is 16\.0\.0/);
  });

  test('install order follows required_apps; cycles and duplicates are errors', () => {
    const order = installOrder([
      { name: 'a', frappeDependencies: {}, requiredApps: ['b'] },
      { name: 'b', frappeDependencies: {}, requiredApps: ['frappe'] },
    ]);
    assert.deepEqual(order, ['b', 'a']);
    const cyc = evaluateCompat(fw, [
      { name: 'cyc_a', requiresPython: '>=3.14', frappeDependencies: { frappe: '>=16' }, requiredApps: ['cyc_b'] },
      { name: 'cyc_b', requiresPython: '>=3.14', frappeDependencies: { frappe: '>=16' }, requiredApps: ['cyc_a'] },
    ], rt);
    assert.ok(cyc.errors.some((e) => /Circular dependency between: cyc_a, cyc_b/.test(e.message)));
    assert.ok(evaluateCompat(fw, [erp, erp], rt).errors.some((e) => /more than once/.test(e.message)));
    assert.ok(evaluateCompat(fw, [{ ...erp, name: 'frappe' }], rt).errors.some((e) => /framework cannot be added/.test(e.message)));
  });

  test('two variants of the same application in one profile are a named conflict', () => {
    const r = evaluateCompat(fw, [{ ...erp, variant: 'Upstream' }, { ...erp, variant: 'Trade', version: '16.20.1', frappeDependencies: { frappe: '>=16.0.0,<17.0.0' } }], rt);
    assert.equal(r.ok, false);
    assert.match(r.errors.find((e) => e.app === 'erpnext')!.message, /Conflicting variants of the same application "erpnext" are selected: "Upstream" and "Trade"/);
  });

  test('missing metadata gives warnings (never silent success); framework/node mismatches are errors', () => {
    const r = evaluateCompat({}, [{ name: 'bare', frappeDependencies: {}, requiredApps: [] }], rt);
    assert.equal(r.ok, true);
    assert.ok(r.warnings.length >= 3);
    assert.ok(evaluateCompat({ ...fw, nodeEngine: '>=26' }, [], rt).errors.some((e) => e.app === 'frappe' && /Node/.test(e.message)));
    assert.ok(evaluateCompat({ ...fw, requiresPython: '>=3.15' }, [], rt).errors.some((e) => e.app === 'frappe'));
  });
});

suite('4c: profile model, hash and integrity', () => {
  test('ids and canonical JSON', () => {
    assert.equal(profileIdFor('v16 standard'), 'p-v16-standard');
    assert.equal(profileIdFor('My Shop  (prod)'), 'p-my-shop-prod');
    assert.equal(canonicalJson({ b: 1, a: [{ d: 'x', c: null }] }), '{"a":[{"c":null,"d":"x"}],"b":1}');
  });

  test('a valid revision validates; tampering, missing pins and credentials are detected', () => {
    assert.deepEqual(validateRevision(rev()), []);
    const tampered = rev();
    tampered.apps[0].commit = 'f'.repeat(40);
    assert.ok(validateRevision(tampered).some((p) => /hash/.test(p)));
    const noDigest = rev();
    (noDigest.builder as { baseImageDigest: string }).baseImageDigest = 'latest';
    assert.ok(validateRevision(noDigest).some((p) => /base image digest/.test(p)));
    const leaked = rev();
    leaked.validation.warnings.push('-----BEGIN OPENSSH PRIVATE KEY-----');
    assert.ok(validateRevision(leaked).some((p) => /credential/.test(p)));
  });

  test('hash = image identity: excludes names/timestamps/revision, includes every commit and pin', () => {
    const a = rev();
    const b = { ...rev(), name: 'other name', profileId: 'p-other-name', revision: 7, createdAt: 'later' };
    assert.equal(a.hash, b.hash);
    assert.ok(ProfileService.sameContent(a, b as ProfileRevision));
    const variants = [
      rev({ framework: { ...a.framework, commit: 'a'.repeat(40) } }),
      rev({ apps: [{ ...a.apps[0], commit: 'b'.repeat(40) }] }),
      rev({ runtime: { python: '3.14', node: '24.22.4' } }),
      rev({ builder: { ...a.builder, baseImageDigest: `sha256:${'1'.repeat(64)}` } }),
      rev({ builder: { ...a.builder, nodeTarball: { ...a.builder.nodeTarball, sha256: '2'.repeat(64) } } }),
      rev({ builder: { ...a.builder, version: 'baron-builder/2' } }),
      rev({ builder: { ...a.builder, arch: 'arm64' } }),
    ];
    for (const v of variants) {
      assert.notEqual(v.hash, a.hash);
    }
    assert.equal(new Set(variants.map((v) => v.hash)).size, variants.length);
  });

  test('cross-check: the server-side Python verifier agrees with the TypeScript hash (real python3)', () => {
    const run = (obj: unknown) =>
      execFileSync('python3', ['-c', `${VERIFY_PY}\nimport json,sys\nprint(json.dumps(problems(json.load(sys.stdin))))`], { input: JSON.stringify(obj) }).toString().trim();
    assert.equal(run(rev()), '[]');
    const bad = rev();
    bad.apps[0].commit = 'e'.repeat(40);
    assert.match(run(bad), /hashInput\.apps/);
    const forged = rev();
    forged.hash = 'f'.repeat(64);
    assert.match(run(forged), /"hash"/);
    const cred = rev();
    cred.validation.warnings.push('url https://user:pw@example.com/x');
    assert.match(run(cred), /credential/);
  });

  test('revision diff', () => {
    const a = rev();
    const b = rev({ apps: [{ ...a.apps[0], branch: 'develop', commit: 'd'.repeat(40) }] });
    assert.deepEqual(diffRevisions(a, b), [`erpnext: trade@${C2.slice(0, 12)} → develop@dddddddddddd`]);
    assert.deepEqual(diffRevisions(a, a), []);
  });
});

suite('4c: server scripts, parsing, operations', () => {
  test('builder resolution parsing (real output shapes)', () => {
    const ok = parseBuilderResolve(`@@BARON@@ arch amd64\n@@BARON@@ image ${DIG}\n@@BARON@@ node ${NODE}  node-v24.22.3-linux-x64.tar.xz\n`, 'python:3.14-slim-trixie');
    assert.deepEqual(ok.errors, []);
    assert.equal(ok.nodeVersion, '24.22.3');
    const noDocker = parseBuilderResolve('@@BARON@@ arch amd64\n@@BARON@@ image no-docker\n@@BARON@@ node \n', 'python:3.14-slim-trixie');
    assert.equal(noDocker.errors.length, 2);
    assert.match(noDocker.errors[0], /Docker is not installed/);
    // Regression (seen on a real VM): Docker Hub anonymous rate limit
    const limited = parseBuilderResolve('@@BARON@@ arch amd64\n@@BARON@@ image ERROR: unexpected status from HEAD request to https://registry-1.docker.io/v2/library/python/manifests/3.14-slim-trixie: 429 Too Many Requests\n', 'python:3.14-slim-trixie');
    assert.match(limited.errors[0], /Docker Hub rate limit reached .*baron\.sources\.imageRegistry/);
    assert.deepEqual(ok.resolvedFrom, { imageRegistry: 'docker.io/library', nodeDistUrl: 'https://nodejs.org/dist' });
  });

  test('profiles list parsing re-verifies integrity in the extension', () => {
    const tampered = rev();
    tampered.apps[0].commit = 'f'.repeat(40);
    const out = `@@BARON@@ profile ${JSON.stringify({ id: 'p-v16-standard', revisions: [1], integrity: { '1': [] }, latest: tampered })}\njunk\n`;
    const [p] = parseProfilesList(out);
    assert.ok(p.integrity['1'].some((x) => /hash/.test(x)), 'extension catches what the server list might miss');
  });

  test('save is create-only, verified before write, read-only afterwards; list/resolve never write', () => {
    assert.match(PROFILE_SAVE_SCRIPT, /flock -w 30 9/);
    assert.match(PROFILE_SAVE_SCRIPT, /chmod 0440 "\$tmp"\nif ! ln "\$tmp" "\$D\/rev-\$2\.json"/);
    assert.ok(PROFILE_SAVE_SCRIPT.indexOf('problems(obj)') < PROFILE_SAVE_SCRIPT.indexOf('ln "$tmp"'), 'verification before link');
    assert.match(PROFILE_SAVE_SCRIPT, /revision-conflict expected/);
    assert.doesNotMatch(PROFILE_SAVE_SCRIPT, /mv -f|cp |\bsudo\b/);
    assert.doesNotMatch(PROFILES_LIST_SCRIPT, /open\([^)]*["']w|os\.(remove|unlink|rename|link)|\bsudo\b/);
    assert.doesNotMatch(BUILDER_RESOLVE_SCRIPT, /curl[^\n]*\s-[A-Za-z]*[oO]\b|docker (pull|run|build)\b|\bsudo\b/);
    assert.match(BUILDER_RESOLVE_SCRIPT, /imagetools inspect/);
  });

  test('operation arguments', () => {
    const b64 = Buffer.from(JSON.stringify(rev())).toString('base64');
    assert.equal(checkArgs(OP_PROFILE_SAVE, ['p-v16-standard', '1', b64]), undefined);
    assert.ok(checkArgs(OP_PROFILE_SAVE, ['../x', '1', b64]));
    assert.ok(checkArgs(OP_PROFILE_SAVE, ['p-v16-standard', '1;id', b64]));
    const src = ['docker.io/library', 'https://nodejs.org/dist'];
    assert.equal(checkArgs(OP_BUILDER_RESOLVE, ['python:3.14-slim-trixie', '24', ...src]), undefined);
    assert.equal(checkArgs(OP_BUILDER_RESOLVE, ['python:3.14-slim-trixie', '24', 'registry.example.com:5000/mirror', 'https://mirror.example.com/node']), undefined);
    assert.ok(checkArgs(OP_BUILDER_RESOLVE, ['python:latest', '24', ...src]));
    assert.ok(checkArgs(OP_BUILDER_RESOLVE, ['python:3.14-slim-trixie', '24.x', ...src]));
    assert.ok(checkArgs(OP_BUILDER_RESOLVE, ['python:3.14-slim-trixie', '24', 'docker.io/library;id', src[1]]));
    assert.ok(checkArgs(OP_BUILDER_RESOLVE, ['python:3.14-slim-trixie', '24', src[0], 'http://nodejs.org/dist']));
    assert.ok(checkArgs(OP_BUILDER_RESOLVE, ['python:3.14-slim-trixie', '24', src[0], 'https://u:p@mirror.example.com/node']));
  });
});
