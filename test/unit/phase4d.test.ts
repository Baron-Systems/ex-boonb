import * as assert from 'node:assert/strict';
import { BuildService, BuildStatus, buildArgs, FINAL_BUILD_STATES, hash12Of, renderManifest } from '../../src/build/BuildService';
import { DEFAULT_SOURCES, readSources } from '../../src/core/config/sources';
import { BaronError } from '../../src/core/errors';
import { HELPER_SOURCE } from '../../src/helper/helperSource.generated';
import { CATALOG, checkArgs, helperArgv, OP_H_BUILD_CANCEL, OP_H_BUILD_LOG, OP_H_BUILD_START, OP_H_BUILD_STATUS, OP_H_BUILDER_PRUNE } from '../../src/ops/catalog';
import { BUILDER_VERSION, ProfileRevision } from '../../src/profiles/model';
import { remoteCommand } from '../../src/transport/ConnectionManager';

const HASH = 'ab12cd34ef56'.padEnd(64, '0');
const C = (c: string) => c.repeat(40);

const REV = {
  schema: 1,
  profileId: 'p-baron-erp',
  name: 'Baron ERP',
  revision: 3,
  createdAt: '2026-11-20T10:00:00Z',
  createdBy: 'dev',
  framework: { repoUrl: 'https://github.com/Baron-Systems/frappe', branch: 'version-16+', commit: C('a') },
  apps: [{ appId: 'baron-erp', name: 'erpnext', repoUrl: 'https://github.com/Baron-Systems/erp', branch: 'trade', commit: C('b'), auth: 'none' }],
  runtime: { python: '3.14', node: '24.22.3' },
  builder: {
    version: 'baron-builder/2',
    arch: 'amd64',
    baseImage: 'python:3.14-slim-trixie',
    baseImageDigest: `sha256:${'1'.repeat(64)}`,
    nodeTarball: { file: 'node-v24.22.3-linux-x64.tar.xz', sha256: '2'.repeat(64) },
  },
  validation: { checkedAt: '2026-11-20T10:00:00Z', warnings: [] },
  hashInput: {},
  hash: HASH,
} as unknown as ProfileRevision;

/** The Dockerfile template embedded in the helper (rendered on the server only). */
const grab = (name: string) => new RegExp(`^${name} = r'''([\\s\\S]*?)'''$`, 'm').exec(HELPER_SOURCE)![1];
const TEMPLATE_V2 = grab('TEMPLATE_V2');
const APP_LAYER = grab('APP_LAYER');
/** baron-builder/3 (1.11.0): per-application layers (APP_LAYER, rendered once per app). */
const TEMPLATE_V3 = grab('TEMPLATE_V3').replace('{app_layers}', APP_LAYER);

suite('4d: build operations, arguments and template', () => {
  test('five build operations are catalogued with the helper verbs and the right risk', () => {
    const ops = [OP_H_BUILD_START, OP_H_BUILD_STATUS, OP_H_BUILD_LOG, OP_H_BUILD_CANCEL, OP_H_BUILDER_PRUNE];
    assert.deepEqual(ops.map((o) => [o.helper!.verb, o.risk]), [
      ['build-start', 'change'], ['build-status', 'read'], ['build-log', 'read'], ['build-cancel', 'change'], ['builder-prune', 'destructive'],
    ]);
    for (const o of ops) {
      assert.equal(CATALOG.get(o.id), o);
    }
    assert.ok(![...CATALOG.values()].some((o) => o.helper?.verb === 'build-run'), 'build-run is internal: never callable from the extension');
  });

  test('build arguments: positional order matches the helper; defaults validate; hash12 is the profile hash prefix', () => {
    const a = buildArgs(REV, DEFAULT_SOURCES);
    assert.deepEqual(a, ['p-baron-erp', '3', 'docker.io/library', 'https://nodejs.org/dist', 'https://pypi.org/simple', 'https://registry.npmjs.org',
      'https://deb.debian.org/debian', 'docker.io/moby/buildkit:buildx-stable-1']);
    assert.equal(checkArgs(OP_H_BUILD_START, a), undefined);
    assert.equal(hash12Of(REV), 'ab12cd34ef56');
    assert.equal(remoteCommand(OP_H_BUILD_START, a), `sudo -n /opt/baron/bin/baron-helper 'build-start' ${a.map((x) => `'${x}'`).join(' ')}`);
    assert.equal(remoteCommand(OP_H_BUILD_LOG, ['ab12cd34ef56', '1']), "sudo -n /opt/baron/bin/baron-helper 'build-log' 'ab12cd34ef56' '--follow'");
    assert.deepEqual(helperArgv(OP_H_BUILD_LOG.helper!, ['ab12cd34ef56', '0']), ['ab12cd34ef56']);
  });

  test('injection and malformed values are rejected before anything reaches the server', () => {
    const good = buildArgs(REV, DEFAULT_SOURCES);
    const bad: Array<[number, string]> = [
      [0, 'p-x;id'], [0, '--privileged'], [1, '0'], [1, '1;id'], [1, '-1'],
      [2, 'https://docker.io'], [2, 'docker.io/$(id)'], [3, 'http://nodejs.org/dist'], [4, 'https://u:p@pypi.org/simple'],
      [5, 'https://registry.npmjs.org?x=1'], [6, 'file:///etc'], [7, 'moby/buildkit'], [7, 'docker.io/moby/buildkit@sha256:x'], [7, 'docker.io/moby/buildkit:t;id'],
    ];
    for (const [i, v] of bad) {
      const a = [...good];
      a[i] = v;
      assert.ok(checkArgs(OP_H_BUILD_START, a), `${i}=${v} must be rejected`);
    }
    for (const h of ['ab12', 'AB12CD34EF56', 'ab12cd34ef56;', '../../etc/x', 'ab12cd34ef5g']) {
      assert.ok(checkArgs(OP_H_BUILD_STATUS, [h]), h);
      assert.ok(checkArgs(OP_H_BUILD_CANCEL, [h]), h);
    }
  });

  test('settings: debianMirror and buildkitImage have public defaults; invalid values are errors (no silent fallback)', () => {
    const get = (m: Record<string, unknown>) => <T>(k: string) => m[k] as T | undefined;
    assert.equal(readSources(get({})).sources.debianMirror, 'https://deb.debian.org/debian');
    assert.equal(readSources(get({})).sources.buildkitImage, 'docker.io/moby/buildkit:buildx-stable-1');
    const ok = readSources(get({ 'sources.debianMirror': 'https://mirror.baron.example/debian/', 'sources.buildkitImage': 'registry.baron.example:5000/moby/buildkit:v0.35.1' }));
    assert.deepEqual(ok.errors, []);
    assert.equal(ok.sources.debianMirror, 'https://mirror.baron.example/debian');
    for (const [k, v] of [['sources.debianMirror', 'http://deb.debian.org/debian'], ['sources.buildkitImage', 'moby/buildkit'], ['sources.buildkitImage', 'docker.io/moby/buildkit']]) {
      assert.equal(readSources(get({ [k]: v })).errors.length, 1, `${k}=${v}`);
    }
  });

  test('the Dockerfile template: no secrets, no ssh mounts, no bench CLI, no wkhtmltopdf; tini, non-root, Chromium, Arabic fonts', () => {
  for (const TEMPLATE of [TEMPLATE_V2, TEMPLATE_V3]) {
    assert.doesNotMatch(TEMPLATE, /--mount=type=(ssh|secret)|SSH_AUTH_SOCK|GIT_SSH|id_rsa|id_ed25519|deploy|TOKEN|PASSWORD/i);
    assert.doesNotMatch(TEMPLATE, /^\s*(RUN|CMD).*\bbench (init|get-app|build|setup)\b/m, 'no bench CLI');
    assert.doesNotMatch(TEMPLATE, /wkhtmltopdf/);
    assert.match(TEMPLATE, /frappe\.utils\.bench_helper frappe build/);
    assert.match(TEMPLATE, /ENTRYPOINT \["\/usr\/bin\/tini", "--"\]/);
    assert.match(TEMPLATE, /^USER (frappe|1000)/m);
    assert.match(TEMPLATE, /chromium/);
    assert.match(TEMPLATE, /fonts-noto-core/);
    assert.match(TEMPLATE, /sha256sum -c/, 'Node tarball verified');
    assert.match(TEMPLATE, /FROM \{base\}/, 'base pinned by digest at render time');
    const runtime = TEMPLATE.slice(TEMPLATE.lastIndexOf('FROM '));
    assert.doesNotMatch(runtime, /build-essential|gcc|libmariadb-dev\b/, 'no compilers in the runtime stage');
  }
  });

  test('baron-builder/3 and /4: one cached layer per application, git metadata from its own context, every builder accepted', () => {
    assert.match(HELPER_SOURCE, /^TEMPLATE_VERSION = "baron-builder\/4"$/m);
    assert.match(HELPER_SOURCE, /^TEMPLATE_VERSIONS = \("baron-builder\/2", "baron-builder\/3", TEMPLATE_VERSION\)$/m);
    assert.equal(BUILDER_VERSION, 'baron-builder/4', 'new revisions use the layered builder with yarn at runtime');
    // 1.12.2: /4 = /3 + yarn in the runtime stage (Build Assets on dev sites); the build stage is the same, so it stays cached
    assert.match(HELPER_SOURCE, /^TEMPLATE_V4 = TEMPLATE_V3\.replace\(NODE_COPY, NODE_COPY \+ "COPY --from=build \/usr\/local\/lib\/node_modules\/yarn \/usr\/local\/lib\/node_modules\/yarn\\n"$/m);
    assert.match(HELPER_SOURCE, /"RUN ln -s \.\.\/lib\/node_modules\/yarn\/bin\/yarn\.js \/usr\/local\/bin\/yarn\\n", 1\)/);
    assert.ok(grab('TEMPLATE_V3').includes('COPY --from=build /usr/local/bin/node /usr/local/bin/node\n'), 'the line /4 extends is in /3');
    assert.match(HELPER_SOURCE, /TEMPLATES = \{"baron-builder\/2": TEMPLATE_V2, "baron-builder\/3": TEMPLATE_V3, TEMPLATE_VERSION: TEMPLATE_V4\}/);
    // a layer names only its own application: adding or changing a later one keeps it cached
    assert.doesNotMatch(APP_LAYER, /\{apps\}|\{pip_editables\}|apps\/\*/);
    assert.match(APP_LAYER, /^COPY --chown=frappe:frappe apps\/\{name\} \.\/apps\/\{name\}$/m);
    assert.match(APP_LAYER, /pip install -e apps\/\{name\};/);
    assert.match(APP_LAYER, /echo \{name\} >> sites\/apps\.txt/);
    assert.match(APP_LAYER, /if \[ -d apps\/\{name\}\/\{name\}\/public \]; then cd sites && \.\.\/env\/bin\/python -m frappe\.utils\.bench_helper frappe build --app \{name\} --production; fi/,
      'assets only for an application with a public/ folder (esbuild fails on one without)');
    const v3 = grab('TEMPLATE_V3');
    assert.ok(v3.indexOf('{app_layers}') < v3.indexOf('{git_layers}'), '.git copied after every application layer');
    assert.match(HELPER_SOURCE, /^GIT_LAYER = "COPY --from=gitdirs --chown=frappe:frappe \{name\} \.\/apps\/\{name\}\/\.git"$/m);
    assert.match(HELPER_SOURCE, /"--build-context", "gitdirs=" \+ d \+ "\/git"/);
    assert.match(HELPER_SOURCE, /if labels\.get\("com\.baronsystems\.builder"\) not in TEMPLATE_VERSIONS:/, 'images of both builders run sites');
  });

  test('helper build policy: denied networks, private-source exceptions, IPv6 off, builder without network.host', () => {
    for (const n of ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', '100.64.0.0/10', '224.0.0.0/4', '0.0.0.0/8']) {
      assert.ok(HELPER_SOURCE.includes(`"${n}"`), n);
    }
    assert.match(HELPER_SOURCE, /"--ipv6=false"/);
    assert.match(HELPER_SOURCE, /\("INPUT", "DROP"\)/, 'the server itself is closed for builds');
    assert.doesNotMatch(HELPER_SOURCE, /network\.host|security\.insecure|"--allow"|--allow[= ](?!-)/, 'no buildx entitlement flag (--allow-version-label of Phase 7 is unrelated)');
    assert.match(HELPER_SOURCE, /"--provenance=false", "--sbom=false"/);
    assert.match(HELPER_SOURCE, /reproducible": False/);
  });
});

interface Call { verb: string; args: string[] }

function service(reply: string, opts: { code?: number } = {}) {
  const calls: Call[] = [];
  const requests: Array<{ op: { id: string }; args: string[]; impact?: { requireTypedConfirmation: boolean } }> = [];
  const recorded: string[] = [];
  const server = { id: 's1', name: 'vm-build' };
  const svc = new BuildService(
    { require: () => server } as never,
    { run: async (_s: string, op: { helper?: { verb: string } }, args: string[]) => { calls.push({ verb: op.helper!.verb, args }); return { code: 0, stdout: reply, stderr: '' }; } } as never,
    {
      request: async (r: never) => { requests.push(r); return { id: 'approval' }; },
      record: async (_r: unknown, outcome: string) => { recorded.push(outcome); },
    } as never,
    {
      assertCanManage: async () => undefined,
      runChange: async (_s: string, op: { helper?: { verb: string } }, args: string[]) => { calls.push({ verb: op.helper!.verb, args }); return { code: opts.code ?? 0, stdout: reply, stderr: '' }; },
    } as never,
    { info: () => undefined } as never,
    () => ({ sources: { ...DEFAULT_SOURCES }, errors: [] }),
  );
  return { svc, calls, requests, recorded };
}

suite('4d: BuildService', () => {
  test('start asks (change, not typed), runs build-start with the validated args and records the outcome', async () => {
    const { svc, calls, requests, recorded } = service('{"ok":true,"hash12":"ab12cd34ef56","state":"started","unit":"baron-build-ab12cd34ef56"}\n');
    const r = await svc.start('s1', REV, DEFAULT_SOURCES);
    assert.deepEqual(r, { hash12: 'ab12cd34ef56', state: 'started' });
    assert.equal(requests.length, 1);
    assert.equal(requests[0].op.id, 'helper.build-start');
    assert.equal(requests[0].impact!.requireTypedConfirmation, false);
    assert.deepEqual(calls, [{ verb: 'build-start', args: buildArgs(REV, DEFAULT_SOURCES) }]);
    assert.deepEqual(recorded, ['succeeded']);
  });

  test('an existing image is reused; a refusal is a clear error and recorded as failed', async () => {
    assert.equal((await service('{"ok":true,"state":"exists"}').svc.start('s1', REV, DEFAULT_SOURCES)).state, 'exists');
    const f = service('{"ok": false, "code": "resources", "message": "not enough free disk for a build: 3.2 GiB free, 15 GiB needed"}\n', { code: 65 });
    await assert.rejects(f.svc.start('s1', REV, DEFAULT_SOURCES), (e: BaronError) => /not enough free disk/.test(e.message));
    assert.deepEqual(f.recorded, ['failed']);
  });

  test('invalid source settings stop the build before any request', () => {
    const svc = new BuildService({} as never, {} as never, {} as never, {} as never, {} as never, () => ({ sources: { ...DEFAULT_SOURCES }, errors: ['baron.sources.debianMirror: bad'] }));
    assert.throws(() => svc.effectiveSources(), /Invalid build sources: baron.sources.debianMirror/);
  });

  test('status: not-found → undefined; cancel and prune go through the gate; prune needs typed confirmation', async () => {
    assert.equal(await service('{"ok":false,"code":"not-found"}').svc.status('s1', 'ab12cd34ef56'), undefined);
    const st = await service('{"ok":true,"hash12":"ab12cd34ef56","state":"building","step":"build image"}').svc.status('s1', 'ab12cd34ef56');
    assert.equal(st!.state, 'building');
    assert.ok(!FINAL_BUILD_STATES.includes(st!.state));
    const c = service('{"ok":true,"state":"cancelled"}');
    assert.equal(await c.svc.cancel('s1', 'ab12cd34ef56'), 'cancelled');
    assert.equal(c.requests[0].op.id, 'helper.build-cancel');
    const p = service('pruned\n');
    await p.svc.prune('s1');
    assert.equal(p.requests[0].op.id, 'helper.builder-prune');
    assert.equal(p.requests[0].impact!.requireTypedConfirmation, true);
  });

  test('plan names every pinned commit, the sources and the network policy; the manifest never claims reproducibility', () => {
    const svc = service('').svc;
    const plan = svc.planText('vm-build', REV, DEFAULT_SOURCES);
    for (const s of [C('a'), C('b'), 'baron/frappe:ab12cd34ef56', 'https://deb.debian.org/debian', 'cloud metadata', 'not claimed to be reproducible']) {
      assert.ok(plan.includes(s), s);
    }
    const st = {
      state: 'done', hash12: 'ab12cd34ef56',
      manifest: {
        image: 'baron/frappe:ab12cd34ef56', imageId: 'sha256:x', sizeBytes: 3 * 1024 ** 3, builder: 'baron-builder/1', helper: '1.3.0',
        profile: { id: 'p-baron-erp', revision: 3, hash: HASH }, sources: { pypi: 'https://pypi.org/simple' }, base: { image: 'python:3.14-slim-trixie', digest: 'sha256:1' },
        node: { file: 'node.tar.xz', sha256: '2' }, yarn: '1.22.22', commits: { frappe: C('a') },
        verify: { python: '3.14.10', apps: { frappe: '16.23.0' }, uid: 1000, chromium: 'Chromium 156', wkhtmltopdf: null, compilers: [], arabicFonts: ['Noto Naskh Arabic'], pip: ['frappe==16.23.0'], dpkg: ['chromium=156'] },
        buildkit: { 'BuildKit version': 'v0.35.1' }, network: { subnet: '10.210.255.0/24', policy: 'public internet only' }, lockfiles: {},
        reproducible: false, note: 'dependencies resolved at build time', timings: { build: 500 }, builtAt: '2026-11-24T10:00:00Z',
      },
    } as unknown as BuildStatus;
    const md = renderManifest(st);
    assert.match(md, /Reproducible: \*\*no\*\*/);
    assert.match(md, /3\.00 GiB/);
    assert.match(md, /Noto Naskh Arabic/);
    assert.match(md, /wkhtmltopdf: none/);
  });
});
