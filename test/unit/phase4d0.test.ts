import * as assert from 'node:assert/strict';
import { createHash, createPublicKey, verify as edVerify } from 'node:crypto';
import { promises as fs, readFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Secrets } from '../../src/core/config/secrets';
import { ServerStore } from '../../src/core/config/serverStore';
import { BaronError } from '../../src/core/errors';
import { Logger } from '../../src/core/logger';
import { Redactor } from '../../src/core/redactor';
import { DockerAccessPort, DockerService } from '../../src/docker/DockerService';
import { HELPER_SHA256, HELPER_SOURCE, HELPER_VERSION } from '../../src/helper/helperSource.generated';
import { compromiseAcknowledgement, describeAccess, HelperService, MemoryIncidentStore } from '../../src/helper/HelperService';
import { ApprovalKey, authLine, newApprovalKey, publicKeyFor, signToken } from '../../src/helper/protocol';
import { evaluateHelperProbe, HELPER_INSTALL_SCRIPT, HELPER_PROBE_SCRIPT, HELPER_REMOVE_SCRIPT, KNOWN_HELPER_RELEASES, parseHelperProbe, sudoersFor } from '../../src/helper/scripts';
import { Approval } from '../../src/ops/approval';
import {
  CATALOG,
  checkArgs,
  helperArgv,
  OP_BUILDER_RESOLVE_H,
  OP_H_APPROVAL_ROTATE,
  OP_H_CONTAINER_STOP,
  OP_H_EXEC_AUTHORIZE,
  OP_H_IMAGETOOLS,
  OP_H_INVENTORY,
  OP_H_LOGS,
  OP_HELPER_INSTALL,
  OP_HELPER_PROBE,
} from '../../src/ops/catalog';
import { AuditLog, SafetyGate } from '../../src/ops/safety';
import { helperSectionsForProbe } from '../../src/preflight/PreflightService';
import { splitSections } from '../../src/preflight/parse';
import { ConnectionManager, remoteCommand, remoteStdin } from '../../src/transport/ConnectionManager';
import { ProcessRunner, ProcResult } from '../../src/transport/ssh/process';
import type { Prompter } from '../../src/ui/prompter';
import { validInput } from './fixtures';
import { ED25519, ED25519_FP } from './hostKeys.test';

const ROOT = path.resolve(__dirname, '../../..');
const ID = 'c'.repeat(64);
const SERVER_ID = '6f1c2c0e-3d7a-4b4e-9a51-0d6c1e2f3a4b';
const SEED_B64 = Buffer.from(Array.from({ length: 32 }, (_, i) => i)).toString('base64');
const KEY: ApprovalKey = { kid: '0a1b2c3d', seed: SEED_B64, pub: publicKeyFor(SEED_B64) };
const STORED = JSON.stringify({ ...KEY, helperServerId: SERVER_ID, alg: 'ed25519' });

function verifyToken(token: string, pubB64u: string, msg: object): boolean {
  const pub = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(pubB64u, 'base64url')]), format: 'der', type: 'spki' });
  const canonical = JSON.stringify(msg, Object.keys(msg).sort());
  return edVerify(null, Buffer.from(canonical), pub, Buffer.from(token.split('.')[4], 'base64url'));
}

suite('4d.0 / 0.5.1: Ed25519 approval protocol (shared vectors with the Python helper tests)', () => {
  test('public key and token are byte-identical to helper/baron-helper.py (OpenSSL-verified there)', () => {
    const py = readFileSync(path.join(ROOT, 'test/helper/test_baron_helper.py'), 'utf8');
    const vPub = /^VECTOR_PUB = "([A-Za-z0-9_-]{43})"/m.exec(py)![1];
    const vToken = /^VECTOR_TOKEN = "(v2\.[^"]+)"$/m.exec(py)![1];
    assert.equal(KEY.pub, vPub);
    assert.equal(Buffer.from(vPub, 'base64url').toString('hex').slice(0, 8), '03a107bf', 'RFC 8032 public key of seed 00..1f');
    const tok = signToken({
      key: KEY, serverId: SERVER_ID, verb: 'container-stop', args: [ID], flags: {},
      req: '11111111-2222-4333-8444-555555555555', nonce: 'AAAAAAAAAAAAAAAAAAAAAA', exp: 1900000000,
    });
    assert.equal(tok, vToken);
    assert.match(tok, /^v2\.[0-9a-f]{8}\.[A-Za-z0-9_-]{22}\.[0-9]{10}\.[A-Za-z0-9_-]{86}$/);
    const msg = { v: 2, kid: KEY.kid, server: SERVER_ID, verb: 'container-stop', args: [ID], flags: {}, req: '11111111-2222-4333-8444-555555555555', nonce: 'AAAAAAAAAAAAAAAAAAAAAA', exp: 1900000000 };
    assert.ok(verifyToken(tok, KEY.pub, msg), 'verifies with the PUBLIC key only');
    assert.ok(!verifyToken(tok, newApprovalKey().pub, msg), 'another key does not verify');
  });

  test('new keys: random seed, matching public key, no secret in the public part', () => {
    const a = newApprovalKey();
    const b = newApprovalKey();
    assert.notEqual(a.seed, b.seed);
    assert.equal(publicKeyFor(a.seed), a.pub);
    assert.match(a.pub, /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/);
    assert.equal(Buffer.from(a.seed, 'base64').length, 32);
  });

  test('changing any bound field changes the token', () => {
    const base = { key: KEY, serverId: SERVER_ID, verb: 'container-stop', args: [ID], flags: {}, req: '11111111-2222-4333-8444-555555555555', nonce: 'AAAAAAAAAAAAAAAAAAAAAA', exp: 1900000000 };
    const t0 = signToken(base);
    for (const over of [{ verb: 'container-rm' }, { args: ['d'.repeat(64)] }, { serverId: '00000000-0000-4000-8000-000000000000' }, { flags: { user: 'frappe' } }, { req: '11111111-2222-4333-8444-555555555556' }, { exp: 1900000001 }]) {
      assert.notEqual(signToken({ ...base, ...over }), t0, JSON.stringify(over));
    }
  });
});

suite('4d.0: helper source, catalog and invocation', () => {
  test('embedded helper = helper/baron-helper.py (generated file is fresh)', () => {
    const src = readFileSync(path.join(ROOT, 'helper/baron-helper.py'), 'utf8');
    assert.equal(HELPER_SOURCE, src);
    assert.equal(HELPER_SHA256, createHash('sha256').update(src).digest('hex'));
    assert.equal(HELPER_VERSION, /^VERSION = "([0-9.]+)"$/m.exec(src)![1]);
  });

  test('catalog helper verbs are exactly the helper verb table (exec-shell is terminal-only)', () => {
    const verbsBlock = /VERBS = \{([\s\S]*?)\n\}/.exec(HELPER_SOURCE)![1];
    const pyVerbs = [...verbsBlock.matchAll(/^\s+"([a-z-]+)":/gm)].map((m) => m[1]).sort();
    const tsVerbs = [...CATALOG.values()].filter((o) => o.helper).map((o) => o.helper!.verb);
    // exec-shell is used only by the terminal (with a one-time, session-bound ticket).
    assert.deepEqual([...new Set([...tsVerbs, 'exec-shell'])].sort(), pyVerbs);
    assert.doesNotMatch(OP_BUILDER_RESOLVE_H.script, /baron-helper|docker/);
    assert.equal(pyVerbs.length, 19, '8 read (2 of them signed) + 7 docker change + exec-authorize/exec-shell + 2 key management');
    const signedRead = [...verbsBlock.matchAll(/^\s+"([a-z-]+)": \("signed-read"/gm)].map((m) => m[1]).sort();
    assert.deepEqual(signedRead, ['imagetools-inspect', 'logs']);
    assert.ok(OP_H_LOGS.helper!.signedRead && OP_H_IMAGETOOLS.helper!.signedRead);
    for (const o of CATALOG.values()) {
      if (o.helper) {
        assert.equal(o.sudo, false);
        assert.equal(o.script, '', `${o.id} has no script — only the helper verb`);
      }
    }
  });

  test('remote command: fixed helper path, quoted validated args; the approval travels only on stdin', () => {
    const cmd = remoteCommand(OP_H_CONTAINER_STOP, [ID]);
    assert.equal(cmd, `sudo -n /opt/baron/bin/baron-helper 'container-stop' '${ID}'`);
    assert.equal(remoteCommand(OP_H_LOGS, [ID, '200', '15m', '1']), `sudo -n /opt/baron/bin/baron-helper 'logs' '${ID}' '200' '--since' '15m' '--follow'`);
    assert.deepEqual(helperArgv(OP_H_EXEC_AUTHORIZE.helper!, [ID, 'frappe']), [ID, '--user', 'frappe']);
    assert.deepEqual(helperArgv(OP_H_EXEC_AUTHORIZE.helper!, [ID, '']), [ID]);
    const auth = authLine({ key: KEY, serverId: SERVER_ID, verb: 'container-stop', args: [ID], flags: {}, req: '11111111-2222-4333-8444-555555555555', nonce: 'AAAAAAAAAAAAAAAAAAAAAA', exp: 1900000000 });
    assert.equal(remoteStdin(OP_H_CONTAINER_STOP, undefined, auth), auth);
    assert.deepEqual(Object.keys(JSON.parse(auth)).sort(), ['req', 'token'], 'no key material on the wire');
    assert.ok(!auth.includes(SEED_B64) && !cmd.includes(SEED_B64));
  });

  test('argument validation rejects injection for helper ops', () => {
    for (const bad of [';id', '$(id)', '`id`', 'c'.repeat(63), 'C'.repeat(64), `${ID};id`, `${ID}\n`, '--privileged']) {
      assert.ok(checkArgs(OP_H_CONTAINER_STOP, [bad]), bad);
      assert.ok(checkArgs(OP_H_LOGS, [bad, '200', '', '0']), bad);
    }
    assert.ok(checkArgs(OP_H_LOGS, [ID, '100001', '', '0']), 'tail limit');
    assert.ok(checkArgs(OP_H_LOGS, [ID, '200', '$(id)', '0']));
    assert.ok(checkArgs(OP_H_EXEC_AUTHORIZE, [ID, 'root']), 'only --user frappe exists');
    assert.equal(checkArgs(OP_H_LOGS, [ID, 'all', '', '1']), undefined);
  });

  test('install script: verifies checksum, validates sudoers with visudo before installing, only a PUBLIC key, docker-config recreated empty', () => {
    assert.match(HELPER_INSTALL_SCRIPT, /\[ "\$sha" = "\$2" \] \|\| fail "checksum-mismatch"/);
    assert.ok(HELPER_INSTALL_SCRIPT.indexOf('visudo -cf "$t"') < HELPER_INSTALL_SCRIPT.indexOf('mv -f "$t" /etc/sudoers.d/baron-helper'));
    assert.match(HELPER_INSTALL_SCRIPT, /\$U ALL=\(root\) NOPASSWD: \/opt\/baron\/bin\/baron-helper\n/);
    const rule = /<<BARON_SUDOERS\n([\s\S]*?)\nBARON_SUDOERS/.exec(HELPER_INSTALL_SCRIPT)![1];
    assert.equal(rule.split('\n').length, 5);
    assert.doesNotMatch(rule, /NOPASSWD: ALL|\*|sudoedit|ALL\s*$|,\s*\//m);
    assert.doesNotMatch(HELPER_INSTALL_SCRIPT, /exit "\\/, 'fail() exits with a number');
    assert.match(HELPER_INSTALL_SCRIPT, /\{"v":2,"alg":"ed25519","kid":"%s","pub":"%s"\}/);
    assert.match(HELPER_INSTALL_SCRIPT, /rm -rf \/etc\/baron\/docker-config\ninstall -d -o root -g root -m 0700 \/etc\/baron\/docker-config/);
    assert.match(HELPER_INSTALL_SCRIPT, /rm -rf \/run\/baron-helper/);
    assert.match(HELPER_INSTALL_SCRIPT, /openssl pkey -pubin -noout/, 'the public key is validated with OpenSSL before anything is written');
    assert.match(HELPER_INSTALL_SCRIPT, /"re-register","result":"after-integrity-failure"/);
    assert.doesNotMatch(HELPER_INSTALL_SCRIPT, /verifier/);
    // Regression (real VM): the self-test pattern must match what `version` really prints (compact JSON).
    assert.match(HELPER_INSTALL_SCRIPT, /case "\$v" in '\{"ok":true,'\*\)/);
    assert.match(HELPER_SOURCE, /def out\(obj\):\n\s+sys\.stdout\.write\(json\.dumps\(obj, separators=\(",", ":"\)\)/);
    assert.match(HELPER_SOURCE, /out\(\{"ok": True, "version": VERSION/);
    assert.doesNotMatch(HELPER_INSTALL_SCRIPT, /"key":/);
    assert.equal(OP_HELPER_INSTALL.params.length, 8);
    assert.ok(checkArgs(OP_HELPER_INSTALL, ['YQ==', 'a'.repeat(64), SERVER_ID, 'baron', '0a1b2c3d', 'a'.repeat(64), '1', '0']), 'a 0.5.0 verifier is not a public key');
    assert.ok(checkArgs(OP_H_APPROVAL_ROTATE, ['0a1b2c3d', 'a'.repeat(64)]));
    assert.equal(checkArgs(OP_H_APPROVAL_ROTATE, ['0a1b2c3d', KEY.pub]), undefined);
    assert.ok(HELPER_REMOVE_SCRIPT.indexOf('rm -f /etc/sudoers.d/baron-helper') < HELPER_REMOVE_SCRIPT.indexOf('rm -f /opt/baron/bin/baron-helper'), 'rule removed first');
    assert.doesNotMatch(HELPER_REMOVE_SCRIPT, /usermod|gpasswd -a/);
    assert.doesNotMatch(HELPER_PROBE_SCRIPT, /sudo -S|sudo -n (?!-l\b|\/opt\/baron\/bin\/baron-helper version\b)/, 'probe never asks for a password');
    assert.equal(sudoersFor('baron'), [
      '# Managed by Baron Frappe Manager. Grants ONLY the root-owned helper, without password.',
      'Defaults:baron !requiretty',
      'Defaults:baron listpw=never',
      'Defaults!/opt/baron/bin/baron-helper env_reset, !setenv, secure_path="/usr/sbin:/usr/bin:/sbin:/bin"',
      'baron ALL=(root) NOPASSWD: /opt/baron/bin/baron-helper',
      '',
    ].join('\n'));
  });

  test('builder resolution through the helper; preflight Docker facts from helper sections', () => {
    assert.equal(remoteCommand(OP_H_IMAGETOOLS, ['docker.io/library', 'python:3.14-slim-trixie']), "sudo -n /opt/baron/bin/baron-helper 'imagetools-inspect' 'docker.io/library' 'python:3.14-slim-trixie'");
    assert.doesNotMatch(OP_BUILDER_RESOLVE_H.script, /^\s*docker /m);
    const text = '@@BARON@@ begin version\n{"Server":{}}\n@@BARON@@ end version 0\n@@BARON@@ begin ps\n{"ID":"x"}\n@@BARON@@ end ps 0\n@@BARON@@ begin stats\n\n@@BARON@@ end stats 0';
    const s = splitSections('@@BARON@@ begin docker_ps\npermission denied\n@@BARON@@ end docker_ps 1\n' + helperSectionsForProbe(text));
    assert.equal(s.get('docker_ps')?.rc, 0, 'helper data overrides the denied direct read');
    assert.ok(s.get('docker_version'));
    assert.ok(s.get('stats'), 'unknown sections keep their names');
  });
});

const STAT_OK = [
  '@@BARON@@ stat /opt 0 0 755 directory',
  '@@BARON@@ stat /opt/baron 0 0 755 directory',
  '@@BARON@@ stat /opt/baron/bin 0 0 755 directory',
  '@@BARON@@ stat /opt/baron/bin/baron-helper 0 0 755 regular file',
  '@@BARON@@ stat /etc/baron 0 0 755 directory',
  '@@BARON@@ stat /etc/baron/helper.json 0 0 644 regular file',
  '@@BARON@@ stat /etc/baron/approval.json 0 0 600 regular file',
  '@@BARON@@ stat /etc/baron/docker-config 0 0 700 directory',
];
function probe(over: { stats?: string[]; groups?: string; sudo?: string; sha?: string; version?: object; sock?: string } = {}): string {
  return [
    ...(over.stats ?? STAT_OK),
    `@@BARON@@ sha256 ${over.sha ?? HELPER_SHA256}`,
    '@@BARON@@ uid 1000',
    `@@BARON@@ groups ${over.groups ?? 'baron sudo'}`,
    `@@BARON@@ sock ${over.sock ?? 'root docker 660'}`,
    '@@BARON@@ rules-begin',
    over.sudo ?? 'User baron may run the following commands on vm:\n    (ALL : ALL) ALL\n    (root) NOPASSWD: /opt/baron/bin/baron-helper',
    '@@BARON@@ rules-end',
    `@@BARON@@ version ${JSON.stringify(over.version ?? { ok: true, version: HELPER_VERSION, policy: 2, sha256: HELPER_SHA256, serverId: SERVER_ID, user: 'baron', approvalKid: '0a1b2c3d', approvalPub: KEY.pub })}`,
  ].join('\n');
}

suite('4d.0: Docker access state (integrity evaluation)', () => {
  test('verified only when every check passes', () => {
    const e = evaluateHelperProbe(parseHelperProbe(probe()));
    assert.deepEqual(e.problems, []);
    assert.equal(e.state, 'helper-verified');
    assert.equal(e.readVia, 'helper');
    assert.equal(e.helperServerId, SERVER_ID);
  });

  test('each deviation fails closed (read-only), with the reason', () => {
    const cases: [string, Parameters<typeof probe>[0], RegExp][] = [
      ['docker group', { groups: 'baron sudo docker' }, /still in the docker group/],
      ['checksum', { sha: 'a'.repeat(64) }, /checksum/],
      ['writable helper', { stats: STAT_OK.map((l) => l.replace('baron-helper 0 0 755', 'baron-helper 0 0 775')) }, /writable by group\/others/],
      ['owner', { stats: STAT_OK.map((l) => l.replace('/etc/baron/helper.json 0 0', '/etc/baron/helper.json 1000 1000')) }, /not owned by root/],
      ['symlink', { stats: STAT_OK.map((l) => (l.includes('/etc/baron/helper.json') ? '@@BARON@@ stat /etc/baron/helper.json symlink' : l)) }, /symlink/],
      ['sudoers rule', { sudo: '    (ALL : ALL) ALL' }, /sudoers rule/],
      ['wider rule', { sudo: '    (root) NOPASSWD: /opt/baron/bin/baron-helper *' }, /sudoers rule/],
      ['self-check', { version: { ok: false, message: 'writable by group/others: /etc/baron' } }, /self-check failed/],
      ['socket', { sock: 'root docker 666' }, /Docker socket is accessible to everyone/],
    ];
    for (const [name, over, re] of cases) {
      const e = evaluateHelperProbe(parseHelperProbe(probe(over)));
      assert.notEqual(e.state, 'helper-verified', name);
      assert.ok(e.problems.some((p) => re.test(p)), `${name}: ${e.problems.join(' | ')}`);
    }
  });

  test('not installed: docker group → legacy read-only; nothing → none', () => {
    const notInstalled = STAT_OK.map((l) => (l.includes('baron-helper') || l.includes('/etc/baron') ? l.replace(/ 0 0 \d+ .*$/, ' missing') : l));
    assert.equal(evaluateHelperProbe(parseHelperProbe(probe({ stats: notInstalled, groups: 'baron docker' }))).state, 'legacy-group');
    assert.equal(evaluateHelperProbe(parseHelperProbe(probe({ stats: notInstalled, groups: 'baron' }))).state, 'none');
    assert.equal(evaluateHelperProbe(parseHelperProbe(probe({ stats: notInstalled, groups: 'baron docker' }))).readVia, 'group');
  });

  test('a genuine previous release is OUTDATED (upgrade), anything else differing is an integrity failure', () => {
    const oldSha = KNOWN_HELPER_RELEASES['1.0.0'];
    const old = evaluateHelperProbe(parseHelperProbe(probe({ sha: oldSha, version: { ok: true, version: '1.0.0', policy: 1, sha256: oldSha, serverId: SERVER_ID, user: 'baron', approvalKid: '0a1b2c3d' } })));
    assert.equal(old.state, 'helper-outdated');
    assert.equal(old.readVia, 'none');
    // same old checksum but claims another version, or a wrong mode as well → tampered
    assert.equal(evaluateHelperProbe(parseHelperProbe(probe({ sha: oldSha, version: { ok: true, version: '1.0.1', sha256: oldSha } }))).state, 'helper-integrity-failed');
    assert.equal(evaluateHelperProbe(parseHelperProbe(probe({ sha: oldSha, stats: STAT_OK.map((l) => l.replace('baron-helper 0 0 755', 'baron-helper 0 0 775')), version: { ok: true, version: '1.0.0', sha256: oldSha } }))).state, 'helper-integrity-failed');
    assert.equal(evaluateHelperProbe(parseHelperProbe(probe({ sha: 'b'.repeat(64), version: { ok: true, version: '1.0.0', sha256: 'b'.repeat(64) } }))).state, 'helper-integrity-failed');
  });

  test('sudoers review: other passwordless rules and direct docker rules are reported', () => {
    const e = evaluateHelperProbe(parseHelperProbe(probe({ sudo: '    (root) NOPASSWD: /usr/bin/systemctl restart nginx\n    (root) /usr/bin/docker\n    (root) NOPASSWD: /opt/baron/bin/baron-helper' })));
    assert.equal(e.state, 'helper-verified');
    assert.match(e.warnings.join('|'), /other passwordless sudo rules.*systemctl/);
    assert.match(e.warnings.join('|'), /mentions docker directly/);
    assert.deepEqual(evaluateHelperProbe(parseHelperProbe(probe())).warnings, []);
  });

  test('unrestricted passwordless sudo is reported as a warning', () => {
    const e = evaluateHelperProbe(parseHelperProbe(probe({ sudo: '    (ALL) NOPASSWD: ALL\n    (root) NOPASSWD: /opt/baron/bin/baron-helper' })));
    assert.equal(e.state, 'helper-verified');
    assert.match(e.warnings.join(), /NOPASSWD: ALL/);
  });
});

suite('4d.0: signing flow and read-only gating', () => {
  let dir: string;
  setup(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-4d0-'));
  });
  teardown(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  let n = 0;
  async function harness(probeOut: string | (() => string), keyStored = true, inputs: string[] = []) {
    const hdir = path.join(dir, `h${++n}`);
    await fs.mkdir(hdir);
    const calls: { cmd: string; stdin?: string }[] = [];
    const runner: ProcessRunner = async (_f, args, o) => {
      const cmd = args[args.length - 1];
      calls.push({ cmd, stdin: o?.stdin });
      const now = Math.floor(Date.now() / 1000);
      const stdout = cmd.includes(" 'challenge'")
        ? JSON.stringify({ ok: true, nonce: 'BBBBBBBBBBBBBBBBBBBBBB', issued: now, exp: now + 120 }) + '\n'
        : cmd.startsWith('bash') && o?.stdin === OP_HELPER_PROBE.script
          ? typeof probeOut === 'function' ? probeOut() : probeOut
          : cmd.startsWith('sudo -S') || cmd.includes('bash -s')
            ? '@@BARON@@ helper-installed {"ok":true}\n'
            : '';
      return { code: 0, signal: null, stdout, stderr: '', durationMs: 1, truncated: false } as ProcResult;
    };
    const store = new ServerStore(hdir, undefined, () => 'srv1');
    await store.load();
    const s = await store.add(validInput());
    await store.pinHostKey(s.id, { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ED25519_FP, method: 'manual' });
    const logger = new Logger({ appendLine: () => undefined }, new Redactor());
    const cm = new ConnectionManager({ store, logger, runner, storageDir: hdir, sshPath: () => 'ssh', tuning: () => ({ connectTimeoutSec: 5, controlPersistSec: 0 }), controlDir: path.join(hdir, 'cm') });
    await cm.init();
    const mem = new Map<string, string>();
    const secrets = new Secrets({ get: async (k) => mem.get(k), store: async (k, v) => void mem.set(k, v), delete: async (k) => void mem.delete(k) }, logger.redactor);
    if (keyStored) {
      await secrets.set('srv1', 'approvalKey', STORED);
    }
    const prompts: string[] = [];
    const asked: string[] = [];
    const prompter = {
      confirm: async (m: string) => (prompts.push(m), true),
      input: async (o: { title: string }) => (asked.push(o.title), inputs.length ? inputs.shift() : 'baron'),
      info: () => undefined,
      warn: () => undefined,
      progress: (_t: string, f: (t: unknown) => Promise<unknown>) => f({}),
    } as unknown as Prompter;
    const gate = new SafetyGate(() => prompter, new AuditLog(path.join(hdir, 'audit.jsonl'), logger), logger);
    const incidents = new MemoryIncidentStore();
    const helper = new HelperService(store, cm, gate, secrets, logger, false, incidents);
    return { calls, cm, helper, logger, gate, prompts, asked, store, mem, incidents, inputs };
  }

  test('a signed verb sends challenge then the operation; only a signature travels (no key material)', async () => {
    const { calls, helper, logger } = await harness(probe());
    const approval = Approval.mint(OP_H_CONTAINER_STOP, 'srv1', [ID]);
    await helper.runSigned('srv1', OP_H_CONTAINER_STOP, [ID], approval);
    const op = calls[calls.length - 1];
    assert.match(calls[calls.length - 2].cmd, / 'challenge'$/);
    assert.equal(op.cmd, `sudo -n /opt/baron/bin/baron-helper 'container-stop' '${ID}'`);
    assert.ok(calls.every((c) => !c.cmd.includes(SEED_B64) && !(c.stdin ?? '').includes(SEED_B64)), 'the private key never leaves');
    const auth = JSON.parse(op.stdin!) as { req: string; token: string };
    assert.deepEqual(Object.keys(auth).sort(), ['req', 'token']);
    const [, , nonce, exp] = auth.token.split('.');
    assert.ok(verifyToken(auth.token, KEY.pub, { v: 2, kid: KEY.kid, server: SERVER_ID, verb: 'container-stop', args: [ID], flags: {}, req: auth.req, nonce, exp: Number(exp) }));
    assert.equal(logger.redactor.redact(`x ${SEED_B64} y`), 'x *** y', 'private key registered for masking');
  });

  test('signed reads (logs, imagetools): signature without a UI prompt; refused without a verified helper/key', async () => {
    const { calls, helper, prompts } = await harness(probe());
    await helper.runSignedRead('srv1', OP_H_IMAGETOOLS, ['docker.io/library', 'python:3.14-slim-trixie']);
    const auth = await helper.signedReadAuth('srv1', OP_H_LOGS, [ID, '200', '', '1']);
    assert.match(JSON.parse(auth).token, /^v2\./);
    assert.equal(prompts.length, 0, 'no confirmation for reads');
    const it = calls.find((c) => c.cmd.includes("'imagetools-inspect'"))!;
    assert.match(JSON.parse(it.stdin!).token, /^v2\./, 'registry lookup carried a signature');
    await assert.rejects(helper.signedReadAuth('srv1', OP_H_CONTAINER_STOP, [ID]), /not a signed read/);
    const ro = await harness(probe(), false);
    await assert.rejects(ro.helper.signedReadAuth('srv1', OP_H_LOGS, [ID, '200', '', '0']), /no approval key/);
    await assert.rejects(ro.cm.run('srv1', OP_H_LOGS, [ID, '200', '', '0']), /signed approval/);
  });

  test('0.5.0 HMAC keys in SecretStorage are not usable (re-registration needed)', async () => {
    const h2 = await harness(probe(), false);
    await h2.helper['secrets'].set('srv1', 'approvalKey', JSON.stringify({ kid: '0a1b2c3d', key: SEED_B64, helperServerId: SERVER_ID }));
    await assert.rejects(h2.helper.runSigned('srv1', OP_H_CONTAINER_STOP, [ID], Approval.mint(OP_H_CONTAINER_STOP, 'srv1', [ID])), /no approval key/);
  });

  test('integrity failure: incident recorded; re-registration needs a SEPARATE typed acknowledgement, a new registration, and never restores trust', async () => {
    let tampered = true;
    const newPub: string[] = [];
    const h = await harness(() => (tampered ? probe({ sha: 'a'.repeat(64) }) : probe({ version: { ok: true, version: HELPER_VERSION, policy: 2, sha256: HELPER_SHA256, serverId: newPub[0], user: 'baron', approvalKid: newPub[1], approvalPub: newPub[2] } })), true);
    const st = await h.helper.probe('srv1');
    assert.equal(st.state, 'helper-integrity-failed');
    assert.ok(h.incidents.get('srv1'), 'incident recorded on detection');
    // wrong acknowledgement → nothing sent, nothing installed
    await assert.rejects(h.helper.install({ progress: (_t: string, f: (t: unknown) => Promise<unknown>) => f({}), confirm: async () => true, input: async (o: { validate?: (v: string) => string | undefined }) => (o.validate?.('wrong phrase') ? undefined : 'x') } as unknown as Prompter, 'srv1', async () => undefined));
    assert.ok(!h.calls.some((c) => c.cmd.startsWith('sudo -S')), 'no root script without the acknowledgement');
    // correct acknowledgement: separate modal + typed phrase, old key deleted, new serverId, flag "1" sent
    const name = h.store.require('srv1').name;
    h.inputs.push(name, name); // typed confirmations of the SafetyGate (operation), separate from the security acknowledgement
    const titles: string[] = [];
    const confirms: string[] = [];
    const prompter = {
      confirm: async (m: string) => (confirms.push(m), true),
      input: async (o: { title: string; password?: boolean }) => (titles.push(o.title), o.password ? 'sudo-pw' : o.title.startsWith('Security acknowledgement') ? compromiseAcknowledgement(name) : name),
      info: () => undefined,
      warn: () => undefined,
      progress: (_t: string, f: (t: unknown) => Promise<unknown>) => f({}),
    } as unknown as Prompter;
    const runner = h.cm['o'].runner as ProcessRunner;
    h.cm['o'].runner = async (f, args, o) => {
      const r = await runner(f, args, o);
      if (args[args.length - 1].startsWith('sudo -S')) {
        const a = /'([0-9a-f-]{36})' 'baron' '([0-9a-f]{8})' '([A-Za-z0-9_-]{43})' '[01]' '([01])'/.exec(args[args.length - 1])!;
        newPub.push(a[1], a[2], a[3]);
        assert.equal(a[4], '1', 'integrity-failure flag sent to the server');
        assert.notEqual(a[1], SERVER_ID, 'new registration id');
        assert.equal(h.mem.size === 0 || ![...h.mem.values()].some((v) => v === STORED), true, 'old key deleted before the root script runs');
        tampered = false;
      }
      return r;
    };
    const after = await h.helper.install(prompter, 'srv1', async () => undefined);
    assert.ok(confirms.some((m) => /SECURITY: .*failed its integrity check/.test(m)), 'separate security warning');
    assert.ok(titles.some((t) => t.startsWith('Security acknowledgement')));
    assert.equal(after.state, 'helper-verified');
    assert.ok(after.keyOk);
    assert.ok(after.incident?.reregisteredAt, 'incident kept after re-registration');
    assert.match(describeAccess(after), /TRUST NOT RESTORED/);
  });

  test('no signed operation without a verified helper and a matching key (D2 read-only)', async () => {
    for (const [name, out, stored, re] of [
      ['legacy group', probe({ stats: STAT_OK.map((l) => (l.includes('baron-helper') ? '@@BARON@@ stat /opt/baron/bin/baron-helper missing' : l)), groups: 'baron docker' }), true, /read-only.*docker group/],
      ['integrity failed', probe({ sha: 'a'.repeat(64) }), true, /INTEGRITY FAILED/],
      ['key missing', probe(), false, /no approval key/],
      ['key revoked on server', probe({ version: { ok: true, version: HELPER_VERSION, policy: 2, sha256: HELPER_SHA256, serverId: SERVER_ID, user: 'baron', approvalKid: null, approvalPub: null } }), true, /revoked/],
      ['other installation', probe({ version: { ok: true, version: HELPER_VERSION, policy: 2, sha256: HELPER_SHA256, serverId: '00000000-0000-4000-8000-000000000000', user: 'baron', approvalKid: '0a1b2c3d', approvalPub: KEY.pub } }), true, /another helper installation/],
      ['other public key', probe({ version: { ok: true, version: HELPER_VERSION, policy: 2, sha256: HELPER_SHA256, serverId: SERVER_ID, user: 'baron', approvalKid: '0a1b2c3d', approvalPub: newApprovalKey().pub } }), true, /public key registered on the server does not match/],
    ] as const) {
      const { calls, helper } = await harness(out, stored);
      await assert.rejects(helper.runSigned('srv1', OP_H_CONTAINER_STOP, [ID], Approval.mint(OP_H_CONTAINER_STOP, 'srv1', [ID])), re, name);
      assert.ok(!calls.some((c) => c.cmd.includes('container-stop') || c.cmd.includes('challenge')), `${name}: nothing sent`);
    }
  });

  test('DockerService refuses changes before any prompt when the server is read-only', async () => {
    const { cm, gate, logger, store, prompts } = await harness(probe());
    let signed = 0;
    const readOnly: DockerAccessPort = {
      readVia: async () => 'group',
      assertCanManage: async () => {
        throw new BaronError('Validation', 'Docker on "x" is read-only');
      },
      runSigned: async () => {
        signed++;
        return { code: 0 } as ProcResult;
      },
    };
    const docker = new DockerService(store, cm, gate, logger, () => 60, readOnly);
    for (const f of [() => docker.containerAction('srv1', ID, 'stop'), () => docker.removeImage('srv1', 'sha256:' + 'a'.repeat(64)), () => docker.removeNetwork('srv1', ID), () => docker.removeVolume('srv1', 'v')]) {
      await assert.rejects(f(), /read-only/);
    }
    assert.equal(prompts.length, 0, 'no confirmation shown');
    assert.equal(signed, 0);
  });

  test('ConnectionManager refuses a signed helper verb without the signed approval line', async () => {
    const { cm } = await harness(probe());
    await assert.rejects(cm.run('srv1', OP_H_CONTAINER_STOP, [ID], { approval: Approval.mint(OP_H_CONTAINER_STOP, 'srv1', [ID]) }), /signed approval/);
    await assert.rejects(cm.run('srv1', OP_HELPER_PROBE, [], { helperAuth: 'x' }), /helper approval passed to a non-helper operation/);
    assert.equal(remoteCommand(OP_H_INVENTORY, []), "sudo -n /opt/baron/bin/baron-helper 'inventory'");
  });
});
