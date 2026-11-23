import * as assert from 'node:assert/strict';
import { CommandRegistry, SHOW_LOGS_ACTION } from '../../src/core/commands/registry';
import { SecretBackend, Secrets, SERVER_SECRET_KINDS } from '../../src/core/config/secrets';
import { DEFAULTS, isPrivateIPv4Cidr, readSettings } from '../../src/core/config/settings';
import { BaronError } from '../../src/core/errors';
import { Logger } from '../../src/core/logger';
import { Redactor } from '../../src/core/redactor';

class MemorySecrets implements SecretBackend {
  readonly map = new Map<string, string>();
  async get(k: string) {
    return this.map.get(k);
  }
  async store(k: string, v: string) {
    this.map.set(k, v);
  }
  async delete(k: string) {
    this.map.delete(k);
  }
}

suite('Secrets', () => {
  test('namespaced keys, round trip, values registered with redactor', async () => {
    const backend = new MemorySecrets();
    const redactor = new Redactor();
    const s = new Secrets(backend, redactor);
    await s.set('srv-1', 'sudoPassword', 'very-secret-pw');
    assert.equal(await s.get('srv-1', 'sudoPassword'), 'very-secret-pw');
    assert.ok(backend.map.has('baron.server.srv-1.sudoPassword'));
    assert.equal(redactor.redact('echo very-secret-pw'), 'echo ***');
  });

  test('deleteAllForServer removes every kind for that server only', async () => {
    const backend = new MemorySecrets();
    const s = new Secrets(backend, new Redactor());
    for (const k of SERVER_SECRET_KINDS) {
      await s.set('a', k, `value-${k}`);
    }
    await s.set('b', 'deployKey', 'keep-me-please');
    await s.deleteAllForServer('a');
    assert.deepEqual([...backend.map.keys()], ['baron.server.b.deployKey']);
  });

  test('rejects bad ids and empty values', async () => {
    const s = new Secrets(new MemorySecrets(), new Redactor());
    assert.throws(() => Secrets.key('../etc', 'deployKey'));
    await assert.rejects(s.set('a', 'deployKey', ''));
  });
});

suite('CommandRegistry', () => {
  function make() {
    const lines: string[] = [];
    const shown: string[] = [];
    let showLogs = 0;
    const registered = new Map<string, (...a: unknown[]) => unknown>();
    const reg = new CommandRegistry(
      (id, cb) => {
        registered.set(id, cb);
        return { dispose: () => registered.delete(id) };
      },
      new Logger({ appendLine: (l) => lines.push(l) }, new Redactor(), 'debug'),
      {
        error: async (m) => {
          shown.push(m);
          return SHOW_LOGS_ACTION;
        },
      },
      () => showLogs++,
    );
    return { reg, lines, shown, registered, showLogs: () => showLogs };
  }

  test('passes results through and logs timing', async () => {
    const { reg, registered, lines } = make();
    reg.add({ id: 'x.ok', handler: (a) => `got ${a}` });
    assert.equal(await registered.get('x.ok')!('1'), 'got 1');
    assert.ok(lines.some((l) => /x.ok finished/.test(l)));
  });

  test('turns errors into user messages, never throws, and redacts', async () => {
    const { reg, registered, shown, lines, showLogs } = make();
    reg.add({ id: 'x.val', handler: () => { throw new BaronError('Validation', 'Bad port.'); } });
    reg.add({ id: 'x.crash', handler: () => { throw new Error('boom password=abc123'); } });
    assert.equal(await registered.get('x.val')!(), undefined);
    assert.equal(await registered.get('x.crash')!(), undefined);
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(shown, ['Bad port.', 'Unexpected error. See "Baron: Show Logs" for details.']);
    assert.ok(lines.every((l) => !l.includes('abc123')));
    assert.equal(showLogs(), 2);
  });

  test('cancellation is silent', async () => {
    const { reg, registered, shown } = make();
    reg.add({ id: 'x.cancel', handler: () => { throw new BaronError('Cancelled', 'x'); } });
    await registered.get('x.cancel')!();
    assert.deepEqual(shown, []);
  });

  test('duplicate registration is rejected', () => {
    const { reg } = make();
    reg.add({ id: 'dup', handler: () => 1 });
    assert.throws(() => reg.add({ id: 'dup', handler: () => 1 }), /twice/);
  });
});

suite('Settings', () => {
  test('defaults when unset or invalid', () => {
    assert.deepEqual(readSettings(() => undefined), DEFAULTS);
    const s = readSettings(<T>(k: string) =>
      ({ 'monitor.intervalSec': 1, 'network.subnetPool': '8.8.0.0/16', 'log.level': 'loud' } as Record<string, unknown>)[k] as T);
    assert.equal(s.monitorIntervalSec, DEFAULTS.monitorIntervalSec);
    assert.equal(s.subnetPool, DEFAULTS.subnetPool);
    assert.equal(s.logLevel, 'info');
  });

  test('valid values are used', () => {
    const s = readSettings(<T>(k: string) =>
      ({ localBackupDir: '/data/bk', 'monitor.intervalSec': 60, 'network.subnetPool': '172.20.0.0/16', 'log.level': 'debug' } as Record<string, unknown>)[k] as T);
    assert.equal(s.localBackupDir, '/data/bk');
    assert.equal(s.monitorIntervalSec, 60);
    assert.equal(s.subnetPool, '172.20.0.0/16');
    assert.equal(s.logLevel, 'debug');
  });

  test('ssh executable and thresholds are validated', () => {
    const get = (m: Record<string, unknown>) => <T>(k: string) => m[k] as T;
    assert.equal(readSettings(get({ 'ssh.path': '/usr/local/bin/ssh' })).sshPath, '/usr/local/bin/ssh');
    assert.equal(readSettings(get({ 'ssh.path': 'ssh -oProxyCommand=x' })).sshPath, 'ssh');
    assert.equal(readSettings(get({ 'ssh.path': '/tmp/evil' })).sshPath, 'ssh');
    assert.equal(readSettings(get({ 'preflight.recommendedRamGB': 16 })).thresholds.recommendedRamGB, 16);
    assert.equal(readSettings(get({ 'preflight.minRamGB': -1 })).thresholds.minRamGB, DEFAULTS.thresholds.minRamGB);
    assert.equal(readSettings(get({ 'ssh.connectTimeoutSec': 1 })).connectTimeoutSec, 10);
  });

  test('private CIDR check', () => {
    assert.ok(isPrivateIPv4Cidr('10.210.0.0/16'));
    assert.ok(isPrivateIPv4Cidr('192.168.64.0/20'));
    assert.ok(!isPrivateIPv4Cidr('10.210.0.1/16'), 'unaligned');
    assert.ok(!isPrivateIPv4Cidr('172.32.0.0/16'), 'public');
    assert.ok(!isPrivateIPv4Cidr('10.0.0.0/28'), 'too small');
  });
});
