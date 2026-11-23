import * as assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { ServerStore } from '../../src/core/config/serverStore';
import { BaronError } from '../../src/core/errors';
import { Logger } from '../../src/core/logger';
import { Redactor } from '../../src/core/redactor';
import { ConnectionManager } from '../../src/transport/ConnectionManager';
import { HostKeyService } from '../../src/transport/HostKeyService';
import { OP_PREFLIGHT, OP_TEST } from '../../src/ops/catalog';
import { ProcessRunner, ProcResult } from '../../src/transport/ssh/process';
import { validInput } from './fixtures';
import { ECDSA, ECDSA_FP, ED25519, ED25519_FP } from './hostKeys.test';

const res = (over: Partial<ProcResult> = {}): ProcResult => ({ code: 0, signal: null, stdout: '', stderr: '', durationMs: 5, truncated: false, ...over });

interface Call {
  file: string;
  args: string[];
  stdin?: string;
}

/** Fake ssh: records calls; capture invocations write the configured keys to the temp known_hosts file. */
function fakeSsh(opts: { offered?: Record<string, string>; execResult?: ProcResult; captureError?: string } = {}) {
  const calls: Call[] = [];
  const runner: ProcessRunner = async (file, args, o) => {
    calls.push({ file, args, stdin: o?.stdin });
    const kh = args.find((a) => a.startsWith('UserKnownHostsFile='))?.slice('UserKnownHostsFile='.length);
    if (args.includes('PreferredAuthentications=none')) {
      if (opts.captureError) {
        return res({ code: 255, stderr: opts.captureError });
      }
      const alg = args.find((a) => a.startsWith('HostKeyAlgorithms='))!.split('=')[1];
      const type = alg.startsWith('rsa-sha2') ? 'ssh-rsa' : alg;
      const key = opts.offered?.[type];
      if (!key) {
        return res({ code: 255, stderr: 'Unable to negotiate with 1.2.3.4 port 22: no matching host key type found.' });
      }
      await fs.writeFile(kh!, `baron-x ${type} ${key}\n`);
      return res({ code: 255, stderr: 'Permission denied (publickey).' });
    }
    return opts.execResult ?? res({ stdout: 'baron\nvps1\nx86_64\n' });
  };
  return { calls, runner };
}

suite('ConnectionManager + HostKeyService', () => {
  let dir: string;
  let store: ServerStore;
  const logger = new Logger({ appendLine: () => undefined }, new Redactor());
  const tuning = () => ({ connectTimeoutSec: 5, controlPersistSec: 60 });

  setup(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-conn-'));
    let n = 0;
    store = new ServerStore(dir, () => new Date('2026-11-23T00:00:00Z'), () => `s${++n}`);
    await store.load();
  });
  teardown(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  const manager = (runner: ProcessRunner, testMode = false) =>
    new ConnectionManager({ store, logger, runner, storageDir: dir, sshPath: () => 'ssh', tuning, testMode, controlDir: path.join(dir, 'cm') });

  test('refuses servers without a verified host key — no ssh is spawned', async () => {
    const { calls, runner } = fakeSsh();
    const cm = manager(runner);
    await cm.init();
    const s = await store.add(validInput());
    await assert.rejects(cm.connect(s.id), (e: unknown) => e instanceof BaronError && e.kind === 'HostKey');
    assert.equal(calls.length, 0);
  });

  test('capture → manual verification pins only a matching fingerprint', async () => {
    const { runner } = fakeSsh({ offered: { 'ssh-ed25519': ED25519, 'ecdsa-sha2-nistp256': ECDSA } });
    const hk = new HostKeyService(store, logger, runner, () => 'ssh', tuning);
    const s = await store.add(validInput());
    const { keys } = await hk.capture(s.id);
    assert.deepEqual(keys.map((k) => k.sha256), [ED25519_FP, ECDSA_FP]);

    await assert.rejects(hk.verifyManual(s.id, keys, 'SHA256:' + 'B'.repeat(43)), /does not match/);
    assert.equal(store.get(s.id)!.status, 'unverified');

    const pinned = await hk.verifyManual(s.id, keys, ECDSA_FP.slice(7));
    assert.equal(pinned.status, 'verified');
    assert.equal(pinned.hostKey!.algorithm, 'ecdsa-sha2-nistp256');
    assert.equal(pinned.hostKey!.method, 'manual');
  });

  test('capture surfaces connection errors', async () => {
    const { runner } = fakeSsh({ captureError: 'ssh: connect to host 203.0.113.10 port 22: Connection refused' });
    const hk = new HostKeyService(store, logger, runner, () => 'ssh', tuning);
    const s = await store.add(validInput());
    await assert.rejects(hk.capture(s.id), /refused/);
  });

  test('TOFU is refused when a different key was pinned before', async () => {
    const { runner } = fakeSsh({ offered: { 'ecdsa-sha2-nistp256': ECDSA } });
    const hk = new HostKeyService(store, logger, runner, () => 'ssh', tuning);
    const s = await store.add(validInput());
    await store.pinHostKey(s.id, { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ED25519_FP, method: 'manual' });
    const { keys, pinnedStillPresent } = await hk.capture(s.id);
    assert.equal(pinnedStillPresent, false);
    await assert.rejects(hk.trustOnFirstUse(s.id, keys[0]), /not allowed for a changed key/);
    assert.equal(store.get(s.id)!.hostKey!.sha256, ED25519_FP);
  });

  test('pinHostKey refuses a fingerprint that does not match the key', async () => {
    const s = await store.add(validInput());
    await assert.rejects(store.pinHostKey(s.id, { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ECDSA_FP, method: 'tofu' }), /invalid host key/);
  });

  test('connect/test run only allowlisted scripts over stdin; known_hosts holds the pin (0600)', async () => {
    const { calls, runner } = fakeSsh();
    const cm = manager(runner);
    await cm.init();
    const s = await store.add(validInput());
    await store.pinHostKey(s.id, { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ED25519_FP, method: 'manual' });
    await cm.syncKnownHosts();
    const kh = await fs.readFile(cm.knownHostsFile, 'utf8');
    assert.match(kh, new RegExp(`^baron-${s.id} ssh-ed25519 `, 'm'));
    assert.equal((await fs.stat(cm.knownHostsFile)).mode & 0o777, 0o600);

    const r = await cm.connect(s.id);
    assert.equal(r.remoteUser, 'baron');
    assert.equal(cm.state(s.id).state, 'connected');
    const call = calls[calls.length - 1];
    assert.equal(call.stdin, OP_TEST.script);
    assert.deepEqual(call.args.slice(-3), ['--', '203.0.113.10', 'bash --noprofile --norc -s --']);

    await assert.rejects(cm.exec(s.id, { ...OP_PREFLIGHT, script: 'rm -rf /' }), /catalog/);
  });

  test('ssh exit 255 becomes a typed error and error state', async () => {
    const { runner } = fakeSsh({ execResult: res({ code: 255, stderr: 'WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!' }) });
    const cm = manager(runner);
    await cm.init();
    const s = await store.add(validInput());
    await store.pinHostKey(s.id, { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ED25519_FP, method: 'manual' });
    await assert.rejects(cm.connect(s.id), (e: unknown) => e instanceof BaronError && e.kind === 'HostKey');
    const st = cm.state(s.id);
    assert.equal(st.state, 'error');
  });

  test('test mode refuses non-test targets before spawning anything', async () => {
    const { calls, runner } = fakeSsh({ offered: { 'ssh-ed25519': ED25519 } });
    const cm = manager(runner, true);
    await cm.init();
    const hk = new HostKeyService(store, logger, runner, () => 'ssh', tuning, true);
    const prod = await store.add(validInput());
    await store.pinHostKey(prod.id, { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ED25519_FP, method: 'manual' });
    await assert.rejects(cm.connect(prod.id), /Test mode/);
    await assert.rejects(hk.capture(prod.id), /Test mode/);
    assert.equal(calls.length, 0);
  });

  test('unsafe control socket dir disables connection sharing', async () => {
    const { calls, runner } = fakeSsh();
    const cmDir = path.join(dir, 'cm-open');
    await fs.mkdir(cmDir, { mode: 0o777 });
    await fs.chmod(cmDir, 0o777);
    const cm = new ConnectionManager({ store, logger, runner, storageDir: dir, sshPath: () => 'ssh', tuning, controlDir: cmDir });
    await cm.init();
    const s = await store.add(validInput());
    await store.pinHostKey(s.id, { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ED25519_FP, method: 'manual' });
    await cm.test(s.id);
    assert.ok(calls[0].args.includes('ControlPath=none'));
  });
});
