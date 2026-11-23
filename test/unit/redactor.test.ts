import * as assert from 'node:assert/strict';
import { Logger } from '../../src/core/logger';
import { MASK, Redactor } from '../../src/core/redactor';

suite('Redactor', () => {
  const r = new Redactor();

  test('masks key=value and CLI flag secrets', () => {
    assert.equal(r.redact('MYSQL_ROOT_PASSWORD=hunter2 next'), `MYSQL_ROOT_PASSWORD=${MASK} next`);
    assert.equal(r.redact('bench new-site --admin-password S3cret! --db-root-password=xyz1'),
      `bench new-site --admin-password ${MASK} --db-root-password=${MASK}`);
    assert.equal(r.redact('api_key: abcdef123'), `api_key: ${MASK}`);
    assert.equal(r.redact('token="quoted value"'), `token=${MASK}`);
  });

  test('masks JSON secret fields but keeps other fields', () => {
    const out = r.redact('{"db_name": "_abc", "db_password": "p@ss\\"word", "flow_server_secret": "zz"}');
    assert.equal(out, `{"db_name": "_abc", "db_password": "${MASK}", "flow_server_secret": "${MASK}"}`);
  });

  test('masks URL credentials and bearer tokens', () => {
    assert.equal(r.redact('git clone https://user:ghp_abcdef@github.com/x/y'), `git clone https://user:${MASK}@github.com/x/y`);
    assert.equal(r.redact('Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc'), `Authorization: Bearer ${MASK}`);
  });

  test('masks private key blocks', () => {
    const pem = '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA\n-----END OPENSSH PRIVATE KEY-----';
    const out = r.redact(`key follows\n${pem}\ndone`);
    assert.ok(!out.includes('b3BlbnNzaC1rZXktdjEAAAA'));
    assert.ok(out.includes('done'));
  });

  test('masks registered literal secrets anywhere, ignores very short ones', () => {
    const lr = new Redactor();
    lr.addSecret('correct-horse-battery');
    lr.addSecret('ab');
    assert.equal(lr.redact('value correct-horse-battery inside text'), `value ${MASK} inside text`);
    assert.equal(lr.redact('ab stays'), 'ab stays');
  });

  test('does not mangle prose around the word password', () => {
    assert.equal(r.redact('sudo: no password was provided'), 'sudo: no password was provided');
    assert.equal(r.redact('sudo: 1 incorrect password attempt'), 'sudo: 1 incorrect password attempt');
  });

  test('leaves ordinary text alone', () => {
    const s = 'server added: "Prod" baron@203.0.113.10:22 env=production author: Ali';
    assert.equal(r.redact(s), s);
  });

  test('Logger output is always redacted and level-filtered', () => {
    const lines: string[] = [];
    const lr = new Redactor();
    lr.addSecret('topsecretvalue');
    const log = new Logger({ appendLine: (l) => lines.push(l) }, lr, 'info', () => new Date(0));
    log.debug('hidden');
    log.info('pass=topsecretvalue and password=other');
    log.error('failed', new Error('token=abc123 leaked'));
    assert.equal(lines.length, 2);
    assert.ok(lines.every((l) => !l.includes('topsecretvalue') && !l.includes('abc123') && !l.includes('other')));
    assert.match(lines[0], /^1970-01-01T00:00:00.000Z \[INFO\]/);
  });
});
