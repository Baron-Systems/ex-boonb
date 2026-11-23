import * as assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { DEFAULT_SOURCES, imageRef, isDockerHub, readSources } from '../../src/core/config/sources';
import { parseBuilderResolve } from '../../src/profiles/builder';
import { BUILDER_VERSION, hashInput, ProfileRevision, profileHash, validateRevision } from '../../src/profiles/model';
import { BUILDER_RESOLVE_SCRIPT } from '../../src/profiles/profileScripts';

const DIG = 'sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f';
const NODE = '4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb';

const getter = (m: Record<string, unknown>) => <T>(k: string) => m[k] as T | undefined;

suite('0.4.1: configurable build sources', () => {
  test('defaults are the public anonymous sources', () => {
    const r = readSources(getter({}));
    assert.deepEqual(r.errors, []);
    assert.deepEqual(r.sources, DEFAULT_SOURCES);
    assert.equal(imageRef(r.sources.imageRegistry, 'python:3.14-slim-trixie'), 'docker.io/library/python:3.14-slim-trixie');
    assert.ok(isDockerHub(r.sources.imageRegistry));
  });

  test('a private registry and mirrors are accepted (trailing slash trimmed)', () => {
    const r = readSources(getter({
      'sources.imageRegistry': 'registry.baron.example:5000/mirror/library',
      'sources.nodeDistUrl': 'https://mirror.baron.example/node/',
      'sources.pypiIndexUrl': 'https://pypi.baron.example/simple',
      'sources.npmRegistry': 'https://npm.baron.example',
    }));
    assert.deepEqual(r.errors, []);
    assert.equal(r.sources.imageRegistry, 'registry.baron.example:5000/mirror/library');
    assert.equal(r.sources.nodeDistUrl, 'https://mirror.baron.example/node');
    assert.ok(!isDockerHub(r.sources.imageRegistry));
  });

  test('invalid values are errors, never a silent fallback to a public default', () => {
    for (const [k, v] of [
      ['sources.imageRegistry', 'https://registry.example.com'],
      ['sources.imageRegistry', 'Registry.Example.com/x'],
      ['sources.imageRegistry', 'registry.example.com/x;id'],
      ['sources.imageRegistry', 'user:pass@registry.example.com'],
      ['sources.nodeDistUrl', 'http://nodejs.org/dist'],
      ['sources.nodeDistUrl', 'https://user:tok@mirror.example.com/node'],
      ['sources.pypiIndexUrl', 'https://pypi.example.com/simple?token=x'],
      ['sources.npmRegistry', 'file:///srv/npm'],
      ['sources.npmRegistry', 'https://npm.example.com/$(id)'],
    ]) {
      const r = readSources(getter({ [k]: v }));
      assert.equal(r.errors.length, 1, `${k}=${v}`);
    }
  });

  test('provenance is recorded but NOT hashed: a faithful mirror keeps the profile hash; 0.4.0 revisions stay valid', () => {
    const body = {
      framework: { repoUrl: 'https://github.com/Baron-Systems/frappe', branch: 'version-16+', commit: 'a'.repeat(40) },
      apps: [],
      runtime: { python: '3.14', node: '24.22.3' },
      builder: { version: BUILDER_VERSION, arch: 'amd64', baseImage: 'python:3.14-slim-trixie', baseImageDigest: DIG, nodeTarball: { file: 'node-v24.22.3-linux-x64.tar.xz', sha256: NODE } },
    };
    const mirrored = { ...body, builder: { ...body.builder, resolvedFrom: { imageRegistry: 'registry.baron.example/mirror', nodeDistUrl: 'https://mirror.baron.example/node' } } };
    assert.equal(profileHash(mirrored), profileHash(body));
    const full = (b: typeof body): ProfileRevision => ({
      schema: 1, profileId: 'p-v16-standard', name: 'v16 standard', revision: 1, createdAt: 'x', createdBy: 'y', ...b,
      validation: { checkedAt: 'x', warnings: [] }, hashInput: hashInput(b), hash: profileHash(b),
    });
    assert.deepEqual(validateRevision(full(body)), [], 'a 0.4.0 revision (no resolvedFrom) is still valid');
    assert.deepEqual(validateRevision(full(mirrored)), []);
  });

  test('resolution uses the configured sources; registry-specific errors', () => {
    const src = { imageRegistry: 'registry.baron.example/mirror', nodeDistUrl: 'https://mirror.baron.example/node' };
    const ok = parseBuilderResolve(`@@BARON@@ arch amd64\n@@BARON@@ image ${DIG}\n@@BARON@@ node ${NODE}  node-v24.22.3-linux-x64.tar.xz\n`, 'python:3.14-slim-trixie', '24', src);
    assert.deepEqual(ok.errors, []);
    assert.deepEqual(ok.resolvedFrom, src);
    const auth = parseBuilderResolve('@@BARON@@ image ERROR: unauthorized: authentication required\n', 'python:3.14-slim-trixie', '24', src);
    assert.match(auth.errors[0], /refused anonymous access .*does not store registry credentials/);
    const missing = parseBuilderResolve('@@BARON@@ image ERROR: registry.baron.example/mirror/python:3.14-slim-trixie: not found\n', 'python:3.14-slim-trixie', '24', src);
    assert.match(missing.errors[0], /was not found in the registry registry\.baron\.example\/mirror/);
    const limited = parseBuilderResolve('@@BARON@@ image ERROR: 429 Too Many Requests\n', 'python:3.14-slim-trixie', '24', src);
    assert.doesNotMatch(limited.errors[0], /Docker Hub/);
    assert.match(missing.errors[1], /mirror\.baron\.example\/node\/latest-v24\.x/);
    assert.match(BUILDER_RESOLVE_SCRIPT, /imagetools inspect "\$3\/\$1"/);
    assert.match(BUILDER_RESOLVE_SCRIPT, /"\$4\/latest-v\$2\.x\/SHASUMS256\.txt"/);
    assert.doesNotMatch(BUILDER_RESOLVE_SCRIPT, /docker\.io|nodejs\.org/, 'no hard-coded provider in the server script');
  });

  test('source settings are application-scoped (a workspace cannot redirect builds)', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '../../../package.json'), 'utf8'));
    const props = pkg.contributes.configuration.properties;
    for (const k of ['imageRegistry', 'nodeDistUrl', 'pypiIndexUrl', 'npmRegistry']) {
      assert.equal(props[`baron.sources.${k}`]?.scope, 'application', k);
      assert.equal(props[`baron.sources.${k}`]?.default, (DEFAULT_SOURCES as unknown as Record<string, string>)[k]);
    }
  });
});
