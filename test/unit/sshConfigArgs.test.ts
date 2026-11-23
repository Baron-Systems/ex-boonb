import * as assert from 'node:assert/strict';
import { ServerRecord } from '../../src/core/model/server';
import { classifySshFailure } from '../../src/transport/ssh/classify';
import { captureArgs, connectionArgs, controlArgs, resolveArgs, sshfpArgs } from '../../src/transport/ssh/sshArgs';
import { parseSshConfigText, parseSshG, SshConfigHost } from '../../src/transport/ssh/sshConfig';
import { validInput } from './fixtures';
import { ED25519, ED25519_FP } from './hostKeys.test';

const pinned = (over: Partial<ServerRecord> = {}): ServerRecord => ({
  id: 'srv1',
  ...validInput({ identityFile: '/keys/id', useAgent: false }),
  hostKey: { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ED25519_FP, method: 'manual', verifiedAt: 'x' },
  status: 'verified',
  createdAt: 'x',
  updatedAt: 'x',
  ...over,
});

function opt(args: string[], name: string): string | undefined {
  for (let i = 0; i < args.length - 1; i++) {
    if (args[i] === '-o' && args[i + 1].toLowerCase().startsWith(`${name.toLowerCase()}=`)) {
      return args[i + 1].slice(name.length + 1);
    }
  }
  return undefined;
}

suite('ssh config parser', () => {
  test('lists concrete aliases, skips wildcards/Match, flags duplicates, keeps first value', () => {
    const text = `
# global
Host *
  ServerAliveInterval 30
Host 192.168.0.110
  HostName 192.168.0.110
  Port 7311
  User baron
Host 192.168.0.110
  User other
Host prod stage "quoted name" !neg *.example.com
  User=frappe   # trailing comment
  IdentityFile ~/.ssh/prod_key
  IdentityFile ~/.ssh/second
Match host foo
  User ignored
Include extra/*.conf
`;
    const hosts: SshConfigHost[] = [];
    const includes: string[] = [];
    parseSshConfigText(text, '/cfg', hosts, includes);
    assert.deepEqual(hosts.map((h) => [h.alias, h.duplicate]), [
      ['192.168.0.110', false],
      ['192.168.0.110', true],
      ['prod', false],
      ['stage', false],
      ['quoted name', false],
    ]);
    assert.equal(hosts[0].explicit.port, '7311');
    assert.equal(hosts[2].explicit.user, 'frappe');
    assert.equal(hosts[2].explicit.identityfile, '~/.ssh/prod_key');
    assert.deepEqual(includes, ['extra/*.conf']);
  });

  test('parses ssh -G output', () => {
    const g = parseSshG('user baron\nhostname 192.168.0.110\nport 7311\nidentityfile ~/.ssh/id_rsa\nidentityfile ~/.ssh/id_ed25519\nproxyjump none\n');
    assert.equal(g.hostname, '192.168.0.110');
    assert.equal(g.port, 7311);
    assert.equal(g.user, 'baron');
    assert.equal(g.identityFiles.length, 2);
    assert.equal(g.proxyJump, undefined);
    assert.equal(parseSshG('hostname h\nproxyjump bastion\n').proxyJump, 'bastion');
  });

  test('resolveArgs rejects option injection', () => {
    assert.deepEqual(resolveArgs('prod'), ['-G', 'prod']);
    assert.throws(() => resolveArgs('-oProxyCommand=evil'));
    assert.throws(() => resolveArgs('a b'));
  });
});

suite('ssh argument builder', () => {
  const paths = { knownHostsFile: '/st/known_hosts', controlDir: '/tmp/baron-1000' };

  test('pinned connections trust only Baron known_hosts and harden the session', () => {
    const { args, destination } = connectionArgs(pinned(), paths);
    assert.equal(destination, '203.0.113.10');
    assert.equal(opt(args, 'StrictHostKeyChecking'), 'yes');
    assert.equal(opt(args, 'UserKnownHostsFile'), '/st/known_hosts');
    assert.equal(opt(args, 'GlobalKnownHostsFile'), '/dev/null');
    assert.equal(opt(args, 'HostKeyAlias'), 'baron-srv1');
    assert.equal(opt(args, 'HostKeyAlgorithms'), 'ssh-ed25519');
    assert.equal(opt(args, 'BatchMode'), 'yes');
    assert.equal(opt(args, 'PasswordAuthentication'), 'no');
    assert.equal(opt(args, 'ForwardAgent'), 'no');
    assert.equal(opt(args, 'ClearAllForwardings'), 'yes');
    assert.equal(opt(args, 'PermitLocalCommand'), 'no');
    assert.equal(opt(args, 'VerifyHostKeyDNS'), 'no');
    assert.equal(opt(args, 'IdentitiesOnly'), 'yes');
    assert.equal(opt(args, 'ControlPath'), '/tmp/baron-1000/%C');
    assert.ok(args.includes('-i') && args.includes('/keys/id'));
    assert.ok(!args.some((a) => /accept-new|StrictHostKeyChecking=no/.test(a)));
  });

  test('refuses to build a connection without a pinned key', () => {
    assert.throws(() => connectionArgs(pinned({ hostKey: undefined, status: 'unverified' }), paths));
  });

  test('alias destinations and agent auth', () => {
    const { args, destination } = connectionArgs(pinned({ sshConfigAlias: 'prod', identityFile: undefined, useAgent: true }), paths);
    assert.equal(destination, 'prod');
    assert.equal(opt(args, 'IdentitiesOnly'), undefined);
    assert.ok(!args.includes('-i'));
  });

  test('connection sharing can be disabled', () => {
    const { args } = connectionArgs(pinned(), { knownHostsFile: '/k' });
    assert.equal(opt(args, 'ControlMaster'), 'no');
    assert.equal(opt(args, 'ControlPath'), 'none');
    assert.throws(() => controlArgs(pinned(), { knownHostsFile: '/k' }, 'exit'));
  });

  test('capture never authenticates and writes only to a temp known_hosts', () => {
    const { args } = captureArgs(pinned({ hostKey: undefined }), '/tmp/x/kh', 'ssh-rsa');
    assert.equal(opt(args, 'PreferredAuthentications'), 'none');
    assert.equal(opt(args, 'StrictHostKeyChecking'), 'accept-new');
    assert.equal(opt(args, 'UserKnownHostsFile'), '/tmp/x/kh');
    assert.equal(opt(args, 'HostKeyAlgorithms'), 'rsa-sha2-512,rsa-sha2-256');
    assert.equal(opt(args, 'ForwardAgent'), 'no');
  });

  test('SSHFP check trusts DNS only', () => {
    const { args } = sshfpArgs(pinned());
    assert.equal(opt(args, 'VerifyHostKeyDNS'), 'yes');
    assert.equal(opt(args, 'UserKnownHostsFile'), '/dev/null');
    assert.equal(opt(args, 'StrictHostKeyChecking'), 'yes');
  });
});

suite('ssh failure classification', () => {
  const cases: [string, string, RegExp][] = [
    ['@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@', 'HostKey', /CHANGED/],
    ['No ED25519 host key is known for baron-x and you have requested strict checking.\nHost key verification failed.', 'HostKey', /Verify Host Key/],
    ['baron@1.2.3.4: Permission denied (publickey).', 'Auth', /ssh-agent/],
    ['ssh: Could not resolve hostname nope: Name or service not known', 'Connection', /resolve/],
    ['ssh: connect to host 1.2.3.4 port 22: Connection refused', 'Connection', /refused/],
    ['ssh: connect to host 1.2.3.4 port 22: Connection timed out', 'Connection', /timed out/],
    ['kex_exchange_identification: read: Connection reset by peer', 'Connection', /closed the connection/],
    ['something odd', 'Connection', /something odd/],
  ];
  for (const [stderr, kind, re] of cases) {
    test(`${kind}: ${stderr.slice(0, 40)}`, () => {
      const e = classifySshFailure(stderr, 'Prod');
      assert.equal(e.kind, kind);
      assert.match(e.message, re);
    });
  }
});
