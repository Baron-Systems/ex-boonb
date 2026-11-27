import * as assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { promises as fs, readFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { ServerStore } from '../../src/core/config/serverStore';
import { BaronError } from '../../src/core/errors';
import { Logger } from '../../src/core/logger';
import { Redactor } from '../../src/core/redactor';
import { DockerAccessPort, DockerService } from '../../src/docker/DockerService';
import { HELPER_SHA256, HELPER_SOURCE, HELPER_VERSION } from '../../src/helper/helperSource.generated';
import { describeAccess, HelperService } from '../../src/helper/HelperService';
import { evaluateHelperProbe, HELPER_INSTALL_SCRIPT, HELPER_PROBE_SCRIPT, HELPER_REMOVE_SCRIPT, KNOWN_HELPER_RELEASES, parseHelperProbe, sudoersFor } from '../../src/helper/scripts';
import { Approval } from '../../src/ops/approval';
import {
  CATALOG,
  checkArgs,
  helperArgv,
  OP_BUILDER_RESOLVE_H,
  OP_H_CONTAINER_STOP,
  OP_H_EXEC_SHELL,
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

suite('4d.0: helper source, catalog and invocation', () => {
  test('embedded helper = helper/baron-helper.py (generated file is fresh)', () => {
    const src = readFileSync(path.join(ROOT, 'helper/baron-helper.py'), 'utf8');
    assert.equal(HELPER_SOURCE, src);
    assert.equal(HELPER_SHA256, createHash('sha256').update(src).digest('hex'));
    assert.equal(HELPER_VERSION, /^VERSION = "([0-9.]+)"$/m.exec(src)![1]);
  });

  test('catalog helper verbs are exactly the helper verb table (15 + 5 build + 8 site + 3 domain + 4 update + 9 backup + 3 monitoring + 3 tunnel + 22 Phase 9 + 8 Phase 10 operations; build-run, site-run, backup-run, vault-receive and offsite-run are internal)', () => {
    const verbsBlock = [...HELPER_SOURCE.matchAll(/^VERBS(?: = |\.update\()\{([\s\S]*?)\n\}/gm)].map((m) => m[1]).join('\n');
    const all = [...verbsBlock.matchAll(/^\s+"([a-z-]+)": \("([a-z]+)"/gm)];
    assert.deepEqual(all.filter((m) => m[2] === 'internal').map((m) => m[1]), ['build-run', 'site-run', 'backup-run', 'vault-receive', 'offsite-run'], 'only the unit runners and the receive-only vault verb are internal (refused through sudo for the Baron account)');
    const pyVerbs = all.filter((m) => m[2] !== 'internal').map((m) => m[1]).sort();
    const tsVerbs = [...CATALOG.values()].filter((o) => o.helper).map((o) => o.helper!.verb);
    assert.deepEqual([...new Set(tsVerbs)].sort(), pyVerbs);
    assert.doesNotMatch(OP_BUILDER_RESOLVE_H.script, /baron-helper|docker/);
    assert.equal(pyVerbs.length, 80, '7 read + 7 docker change + exec-shell + 5 build + 8 site + 3 domain + 4 update + 9 backup + 3 monitoring + 3 tunnel + 22 Phase 9 (vault, offsite, maintenance, apps) + 8 Phase 10 (image transfer, dev, staging)');
    assert.doesNotMatch(verbsBlock, /challenge|approval|ticket|signed|exec-authorize/);
    assert.doesNotMatch(HELPER_SOURCE, /verify_approval|pkeyutl|nonce/i, 'no signing machinery left in the helper');
    const ed = HELPER_SOURCE.split('\n').filter((l) => /ed25519/i.test(l));
    assert.ok(ed.every((l) => /ssh-ed25519|id_ed25519|ssh-keygen|"ed25519"|AAAAC3NzaC1lZDI1NTE5/.test(l)), `ed25519 only for the offsite SSH key (Phase 9): ${ed.join(' | ')}`);
    assert.deepEqual([...new Set([...HELPER_SOURCE.matchAll(/"\/usr\/bin\/openssl", "([a-z_0-9]+)"/g)].map((m) => m[1]))].sort(), ['s_client', 'x509'], 'openssl only reads the served certificate (Phase 5)');
    for (const o of CATALOG.values()) {
      if (o.helper) {
        assert.equal(o.sudo, false);
        assert.equal(o.script, '', `${o.id} has no script — only the helper verb`);
      }
    }
  });

  test('remote command: fixed helper path, quoted validated args; nothing on stdin', () => {
    assert.equal(remoteCommand(OP_H_CONTAINER_STOP, [ID]), `sudo -n /opt/baron/bin/baron-helper 'container-stop' '${ID}'`);
    assert.equal(remoteCommand(OP_H_LOGS, [ID, '200', '15m', '1']), `sudo -n /opt/baron/bin/baron-helper 'logs' '${ID}' '200' '--since' '15m' '--follow'`);
    assert.deepEqual(helperArgv(OP_H_EXEC_SHELL.helper!, [ID, 'frappe']), [ID, '--user', 'frappe']);
    assert.deepEqual(helperArgv(OP_H_EXEC_SHELL.helper!, [ID, '']), [ID]);
    assert.equal(remoteStdin(OP_H_CONTAINER_STOP), '');
  });

  test('argument validation rejects injection for helper ops', () => {
    for (const bad of [';id', '$(id)', '`id`', 'c'.repeat(63), 'C'.repeat(64), `${ID};id`, `${ID}\n`, '--privileged']) {
      assert.ok(checkArgs(OP_H_CONTAINER_STOP, [bad]), bad);
      assert.ok(checkArgs(OP_H_LOGS, [bad, '200', '', '0']), bad);
    }
    assert.ok(checkArgs(OP_H_LOGS, [ID, '100001', '', '0']), 'tail limit');
    assert.ok(checkArgs(OP_H_LOGS, [ID, '200', '$(id)', '0']));
    assert.ok(checkArgs(OP_H_EXEC_SHELL, [ID, 'root']), 'only --user frappe exists');
    assert.equal(checkArgs(OP_H_LOGS, [ID, 'all', '', '1']), undefined);
  });

  test('install script: verifies checksum, validates sudoers with visudo before installing, no keys, docker-config recreated empty', () => {
    assert.match(HELPER_INSTALL_SCRIPT, /\[ "\$sha" = "\$2" \] \|\| fail "checksum-mismatch"/);
    assert.ok(HELPER_INSTALL_SCRIPT.indexOf('visudo -cf "$t"') < HELPER_INSTALL_SCRIPT.indexOf('mv -f "$t" /etc/sudoers.d/baron-helper'));
    assert.match(HELPER_INSTALL_SCRIPT, /\$U ALL=\(root\) NOPASSWD: \/opt\/baron\/bin\/baron-helper\n/);
    const rule = /<<BARON_SUDOERS\n([\s\S]*?)\nBARON_SUDOERS/.exec(HELPER_INSTALL_SCRIPT)![1];
    assert.equal(rule.split('\n').length, 5);
    assert.doesNotMatch(rule, /NOPASSWD: ALL|\*|sudoedit|ALL\s*$|,\s*\//m);
    assert.doesNotMatch(HELPER_INSTALL_SCRIPT, /exit "\\/, 'fail() exits with a number');
    assert.match(HELPER_INSTALL_SCRIPT, /rm -f \/etc\/baron\/approval\.json/, 'keys of older versions removed');
    assert.match(HELPER_INSTALL_SCRIPT, /rm -rf \/etc\/baron\/docker-config\ninstall -d -o root -g root -m 0700 \/etc\/baron\/docker-config/);
    assert.match(HELPER_INSTALL_SCRIPT, /rm -rf \/run\/baron-helper/);
    assert.doesNotMatch(HELPER_INSTALL_SCRIPT, /openssl|verifier|"kid"|"pub"/);
    // Regression (real VM): the self-test pattern must match what `version` really prints (compact JSON).
    assert.match(HELPER_INSTALL_SCRIPT, /case "\$v" in '\{"ok":true,'\*\)/);
    assert.match(HELPER_SOURCE, /def out\(obj\):\n\s+sys\.stdout\.write\(json\.dumps\(obj, separators=\(",", ":"\)\)/);
    assert.match(HELPER_SOURCE, /out\(\{"ok": True, "version": VERSION/);
    assert.doesNotMatch(HELPER_INSTALL_SCRIPT, /"key":/);
    assert.equal(OP_HELPER_INSTALL.params.length, 5);
    assert.equal(checkArgs(OP_HELPER_INSTALL, ['YWJjZA==', 'a'.repeat(64), SERVER_ID, 'baron', '1']), undefined);
    assert.ok(HELPER_REMOVE_SCRIPT.indexOf('rm -f /etc/sudoers.d/baron-helper') < HELPER_REMOVE_SCRIPT.indexOf('rm -f /opt/baron/bin/baron-helper'), 'rule removed first');
    assert.doesNotMatch(HELPER_REMOVE_SCRIPT, /usermod|gpasswd -a/);
    assert.doesNotMatch(HELPER_PROBE_SCRIPT, /sudo -S|sudo -n (?!-l\b|\/opt\/baron\/bin\/baron-helper version\b)/, 'probe never asks for a password');
    assert.equal(sudoersFor('baron'), [
      '# Managed by Baron Server Manager. Grants ONLY the root-owned helper, without password.',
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
    `@@BARON@@ version ${JSON.stringify(over.version ?? { ok: true, version: HELPER_VERSION, policy: 3, sha256: HELPER_SHA256, serverId: SERVER_ID, user: 'baron' })}`,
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
    const sha11 = KNOWN_HELPER_RELEASES['1.1.0'];
    assert.equal(evaluateHelperProbe(parseHelperProbe(probe({ sha: sha11, version: { ok: true, version: '1.1.0', policy: 2, sha256: sha11, serverId: SERVER_ID, user: 'baron' } }))).state, 'helper-outdated', '0.5.1 helper → upgrade');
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

suite('4d.0 / 0.5.2: gating (SSH access + UI approval, like Remote-SSH)', () => {
  let dir: string;
  setup(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-4d0-'));
  });
  teardown(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  let n = 0;
  async function harness(probeOut: string) {
    const hdir = path.join(dir, `h${++n}`);
    await fs.mkdir(hdir);
    const calls: { cmd: string; stdin?: string }[] = [];
    const runner: ProcessRunner = async (_f, args, o) => {
      const cmd = args[args.length - 1];
      calls.push({ cmd, stdin: o?.stdin });
      const stdout = cmd.startsWith('bash') && o?.stdin === OP_HELPER_PROBE.script ? probeOut : '{"ok":true}\n';
      return { code: 0, signal: null, stdout, stderr: '', durationMs: 1, truncated: false } as ProcResult;
    };
    const store = new ServerStore(hdir, undefined, () => 'srv1');
    await store.load();
    const s = await store.add(validInput());
    await store.pinHostKey(s.id, { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ED25519_FP, method: 'manual' });
    const logger = new Logger({ appendLine: () => undefined }, new Redactor());
    const cm = new ConnectionManager({ store, logger, runner, storageDir: hdir, sshPath: () => 'ssh', tuning: () => ({ connectTimeoutSec: 5, controlPersistSec: 0 }), controlDir: path.join(hdir, 'cm') });
    await cm.init();
    const prompts: string[] = [];
    const prompter = { confirm: async (m: string) => (prompts.push(m), true), input: async () => 'baron', info: () => undefined, warn: () => undefined } as unknown as Prompter;
    const gate = new SafetyGate(() => prompter, new AuditLog(path.join(hdir, 'audit.jsonl'), logger), logger);
    const helper = new HelperService(store, cm, gate, logger);
    return { calls, cm, helper, logger, gate, prompts, store };
  }

  test('a verified helper + the UI approval is all a change needs — any developer with SSH access, no key, nothing on stdin', async () => {
    const { calls, helper } = await harness(probe());
    assert.equal((await helper.probe('srv1')).state, 'helper-verified');
    await helper.runChange('srv1', OP_H_CONTAINER_STOP, [ID], Approval.mint(OP_H_CONTAINER_STOP, 'srv1', [ID]));
    const op = calls[calls.length - 1];
    assert.equal(op.cmd, `sudo -n /opt/baron/bin/baron-helper 'container-stop' '${ID}'`);
    assert.equal(op.stdin ?? '', '');
    assert.equal(describeAccess(helper.get('srv1')), 'Baron Helper (verified)');
  });

  test('no change without a verified helper (D2 read-only) — refused before anything is sent', async () => {
    for (const [name, out, re] of [
      ['legacy group', probe({ stats: STAT_OK.map((l) => (l.includes('baron-helper') ? '@@BARON@@ stat /opt/baron/bin/baron-helper missing' : l)), groups: 'baron docker' }), /read-only.*docker group/],
      ['integrity failed', probe({ sha: 'a'.repeat(64) }), /INTEGRITY FAILED/],
      ['outdated', probe({ sha: KNOWN_HELPER_RELEASES['1.1.0'], version: { ok: true, version: '1.1.0', sha256: KNOWN_HELPER_RELEASES['1.1.0'] } }), /OUTDATED/],
    ] as const) {
      const { calls, helper } = await harness(out);
      await assert.rejects(helper.runChange('srv1', OP_H_CONTAINER_STOP, [ID], Approval.mint(OP_H_CONTAINER_STOP, 'srv1', [ID])), re, name);
      assert.ok(!calls.some((c) => c.cmd.includes('container-stop')), `${name}: nothing sent`);
    }
  });

  test('changes still need the single-use UI approval; reads do not', async () => {
    const { cm, helper } = await harness(probe());
    await helper.probe('srv1');
    await assert.rejects(cm.run('srv1', OP_H_CONTAINER_STOP, [ID]), /explicit approval/);
    const a = Approval.mint(OP_H_CONTAINER_STOP, 'srv1', [ID]);
    await helper.runChange('srv1', OP_H_CONTAINER_STOP, [ID], a);
    await assert.rejects(helper.runChange('srv1', OP_H_CONTAINER_STOP, [ID], a), /explicit approval/, 'single use');
    await cm.run('srv1', OP_H_INVENTORY, []);
    await assert.rejects(cm.run('srv1', OP_H_EXEC_SHELL, [ID, ''], { approval: Approval.mint(OP_H_EXEC_SHELL, 'srv1', [ID, '']) }), /terminal-only/);
  });

  test('DockerService refuses changes before any prompt when the server is read-only', async () => {
    const { cm, gate, logger, store, prompts } = await harness(probe());
    let ran = 0;
    const readOnly: DockerAccessPort = {
      readVia: async () => 'group',
      assertCanManage: async () => {
        throw new BaronError('Validation', 'Docker on "x" is read-only');
      },
      runChange: async () => {
        ran++;
        return { code: 0 } as ProcResult;
      },
    };
    const docker = new DockerService(store, cm, gate, logger, () => 60, readOnly);
    for (const f of [() => docker.containerAction('srv1', ID, 'stop'), () => docker.removeImage('srv1', 'sha256:' + 'a'.repeat(64)), () => docker.removeNetwork('srv1', ID), () => docker.removeVolume('srv1', 'v')]) {
      await assert.rejects(f(), /read-only/);
    }
    assert.equal(prompts.length, 0, 'no confirmation shown');
    assert.equal(ran, 0);
  });
});
