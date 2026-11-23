import * as assert from 'node:assert/strict';
import {
  blobKeyType,
  fingerprintSha256,
  hostKeyAlgorithmsFor,
  normaliseFingerprint,
  parseKnownHostsLines,
  parseSshfpDebug,
  renderKnownHosts,
} from '../../src/transport/ssh/hostKeys';

// Real keys generated with ssh-keygen; fingerprints taken from `ssh-keygen -lf`.
export const ED25519 = 'AAAAC3NzaC1lZDI1NTE5AAAAIBUK2s90bVwO54fYDHiLQGvB2CO1PdV9YNIeJ3260x4h';
export const ED25519_FP = 'SHA256:xxgGs1UKfHUK2eV9+Zx6yJTJlKuvUIp5actoQM2tZAg';
export const ECDSA = 'AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBKxm4E+PZ8yetIeoEe9OAzOZ1Ra43WrtX09Y/JHoKzX2nLisN4HCP9lTnT/Vf2JAL1fQ9uXrTc+vcd6FpvyGEZ4=';
export const ECDSA_FP = 'SHA256:zYY1SNdzDMp2v31f3QbrbKRg34JhtPyS2ZW5JNh/cfk';

suite('Host keys', () => {
  test('fingerprints match ssh-keygen -lf', () => {
    assert.equal(fingerprintSha256(ED25519), ED25519_FP);
    assert.equal(fingerprintSha256(ECDSA), ECDSA_FP);
    assert.throws(() => fingerprintSha256('not base64!'));
  });

  test('blob key type is read from the key itself', () => {
    assert.equal(blobKeyType(ED25519), 'ssh-ed25519');
    assert.equal(blobKeyType(ECDSA), 'ecdsa-sha2-nistp256');
    assert.equal(blobKeyType('AAAA'), undefined);
  });

  test('parses known_hosts / keyscan lines and rejects type spoofing', () => {
    const text = [
      '# comment',
      `baron-x ssh-ed25519 ${ED25519}`,
      `[127.0.0.1]:22999 ecdsa-sha2-nistp256 ${ECDSA}`,
      `baron-x ssh-rsa ${ED25519}`, // declared rsa but blob is ed25519 → rejected
      `baron-x ssh-ed25519 ${ED25519}`, // duplicate
      'garbage',
    ].join('\n');
    const keys = parseKnownHostsLines(text);
    assert.deepEqual(keys.map((k) => [k.type, k.sha256]), [
      ['ssh-ed25519', ED25519_FP],
      ['ecdsa-sha2-nistp256', ECDSA_FP],
    ]);
  });

  test('normalises user-entered fingerprints', () => {
    assert.equal(normaliseFingerprint(` ${ED25519_FP} `), ED25519_FP);
    assert.equal(normaliseFingerprint(ED25519_FP.slice(7)), ED25519_FP);
    assert.equal(normaliseFingerprint(`sha256:${ED25519_FP.slice(7)}=`), ED25519_FP);
    assert.equal(normaliseFingerprint('MD5:aa:bb'), undefined);
    assert.equal(normaliseFingerprint('SHA256:short'), undefined);
  });

  test('renders Baron known_hosts keyed by server alias', () => {
    const out = renderKnownHosts([
      { serverId: 'abc', type: 'ssh-ed25519', publicKey: ED25519 },
      { serverId: 'bad', type: 'ssh-dss', publicKey: ED25519 },
    ]);
    assert.match(out, new RegExp(`^baron-abc ssh-ed25519 ${ED25519.replace(/[+/]/g, '\\$&')}$`, 'm'));
    assert.doesNotMatch(out, /baron-bad/);
  });

  test('RSA pins negotiate SHA-2 signatures only', () => {
    assert.equal(hostKeyAlgorithmsFor('ssh-rsa'), 'rsa-sha2-512,rsa-sha2-256');
    assert.equal(hostKeyAlgorithmsFor('ssh-ed25519'), 'ssh-ed25519');
  });

  test('SSHFP: only a secure (DNSSEC) match counts', () => {
    const secure = `debug1: Server host key: ssh-ed25519 ${ED25519_FP}\ndebug1: found 2 secure fingerprints in DNS\ndebug1: matching host key fingerprint found in DNS`;
    assert.deepEqual(parseSshfpDebug(secure), { secureMatch: true, serverKey: { type: 'ssh-ed25519', sha256: ED25519_FP } });
    const insecure = secure.replace('secure fingerprints', 'insecure fingerprints');
    assert.equal(parseSshfpDebug(insecure).secureMatch, false);
    assert.equal(parseSshfpDebug('debug1: found 1 secure fingerprints in DNS').secureMatch, false);
  });
});
