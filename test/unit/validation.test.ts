import * as assert from 'node:assert/strict';
import { BaronError } from '../../src/core/errors';
import { validInput } from './fixtures';
import {
  checkHost,
  checkIdentityFile,
  checkName,
  checkPort,
  checkUsername,
  parseTags,
  validateServerInput,
} from '../../src/core/validation';

suite('Validation', () => {
  test('hosts', () => {
    for (const ok of ['203.0.113.10', '::1', '2001:db8::1', 'vps1.example.com', 'localhost', 'host-1']) {
      assert.equal(checkHost(ok), undefined, ok);
    }
    for (const bad of ['', '1692.168.1.201', '192.168.1', 'root@1.2.3.4', 'host:22', 'ssh://h', '-bad.com', 'a b']) {
      assert.notEqual(checkHost(bad), undefined, bad);
    }
  });

  test('ports', () => {
    assert.equal(checkPort('22'), undefined);
    assert.equal(checkPort(7311), undefined);
    for (const bad of ['0', '65536', 'abc', '22.5', '-1', '']) {
      assert.notEqual(checkPort(bad), undefined, bad);
    }
  });

  test('usernames', () => {
    for (const ok of ['root', 'baron', 'frappe', '_svc', 'deploy-user']) {
      assert.equal(checkUsername(ok), undefined, ok);
    }
    for (const bad of ['', 'Root', '1abc', 'a b', 'user;rm', '$(id)']) {
      assert.notEqual(checkUsername(bad), undefined, bad);
    }
  });

  test('identity file must be a path, never key material', () => {
    assert.equal(checkIdentityFile(''), undefined);
    assert.equal(checkIdentityFile('~/.ssh/id_ed25519'), undefined);
    assert.equal(checkIdentityFile('/home/me/.ssh/key'), undefined);
    assert.match(checkIdentityFile('-----BEGIN OPENSSH PRIVATE KEY-----')!, /not the key itself/);
    assert.match(checkIdentityFile('ssh-ed25519 AAAAC3Nza me@host')!, /not the key itself/);
    assert.match(checkIdentityFile('~/.ssh/id_ed25519.pub')!, /public key/);
    assert.notEqual(checkIdentityFile('relative/key'), undefined);
  });

  test('names are unique case-insensitively', () => {
    assert.equal(checkName('Prod', ['Staging']), undefined);
    assert.notEqual(checkName('prod', ['Prod']), undefined);
    assert.notEqual(checkName('  '), undefined);
    assert.notEqual(checkName('bad\u0007name'), undefined);
  });

  test('tags', () => {
    assert.deepEqual(parseTags(' eu, hetzner ,eu,').tags, ['eu', 'hetzner']);
    assert.ok(parseTags('ok, not ok').error);
  });

  test('validateServerInput normalises a valid input', () => {
    const v = validateServerInput(validInput({ name: '  Prod  ', host: 'vps.example.com.', identityFile: '  ' }));
    assert.equal(v.name, 'Prod');
    assert.equal(v.host, 'vps.example.com');
    assert.equal('identityFile' in v, false);
  });

  test('validateServerInput rejects production test targets and missing auth', () => {
    assert.throws(() => validateServerInput(validInput({ testTarget: true })), (e: unknown) =>
      e instanceof BaronError && e.kind === 'Validation' && /production server cannot/.test(e.message));
    assert.throws(() => validateServerInput(validInput({ useAgent: false, identityFile: undefined })), /authentication source/);
    assert.doesNotThrow(() => validateServerInput(validInput({ environment: 'test', testTarget: true })));
  });
});
