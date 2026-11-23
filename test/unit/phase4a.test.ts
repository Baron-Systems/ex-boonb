import * as assert from 'node:assert/strict';
import { parseInspect, parsePrepareOutput } from '../../src/baron/BaronStateService';
import { INSPECT_SCRIPT, LAYOUT, PREPARE_SCRIPT, STATE_CAS_SCRIPT, STATE_FILE } from '../../src/baron/layout';
import {
  allocatePort,
  allocateSubnet,
  BaronServerState,
  initialState,
  nextState,
  overlaps,
  parseCidr,
  validateState,
} from '../../src/baron/state';
import { checkArgs, OP_BARON_PREPARE, OP_STATE_CAS } from '../../src/ops/catalog';

const UUID = '3f2b8c1e-1d2a-4b5c-9d8e-0123456789ab';
const st = (over: Partial<BaronServerState> = {}): BaronServerState => ({
  ...initialState({ subnetPool: '10.210.0.0/16', mariadbVersion: '11.8', writer: 't', uuid: UUID, now: new Date(0) }),
  ...over,
});

const goodInspect = (user = 'baron', state: unknown = st()) =>
  [
    ...LAYOUT.map((l) => `@@BARON@@ path ${l.path} ${l.owner === 'root' ? 'root root' : `${user} ${user}`} ${l.mode} directory`),
    `@@BARON@@ path ${STATE_FILE} ${user} ${user} 640 regular file`,
    `@@BARON@@ user ${user} ${user}`,
    '@@BARON@@ state',
    JSON.stringify(state),
  ].join('\n');

suite('4a: server state model', () => {
  test('initial state is valid; validation catches corruption', () => {
    assert.deepEqual(validateState(st()), []);
    assert.ok(validateState({ ...st(), schemaVersion: 2 }).length);
    assert.ok(validateState({ ...st(), revision: -1 }).length);
    assert.ok(validateState({ ...st(), serverUuid: 'x' }).length);
    assert.ok(validateState({ ...st(), infra: { mariadb: { targetVersion: 'latest' } } }).length);
    assert.ok(validateState('nope').length);
    const dupPorts = st();
    dupPorts.allocations.ports = [{ port: 18000, owner: 'a' }, { port: 18000, owner: 'b' }];
    assert.ok(validateState(dupPorts).some((e) => /duplicate/.test(e)));
    const overl = st();
    overl.allocations.subnets = [{ cidr: '10.210.0.0/27', owner: 'a', purpose: 'x' }, { cidr: '10.210.0.16/28', owner: 'b', purpose: 'x' }];
    assert.ok(validateState(overl).some((e) => /overlapping/.test(e)));
  });

  test('CIDR helpers', () => {
    assert.ok(parseCidr('10.210.0.0/16'));
    assert.equal(parseCidr('10.210.0.1/16'), undefined, 'unaligned');
    assert.equal(parseCidr('300.1.1.1/8'), undefined);
    assert.ok(overlaps('10.0.0.0/8', '10.210.3.0/27'));
    assert.ok(!overlaps('10.210.0.0/27', '10.210.0.32/27'));
  });

  test('subnet allocation: first free /27, skips allocations and existing docker networks, detects exhaustion', () => {
    const s = st();
    assert.equal(allocateSubnet(s), '10.210.0.0/27');
    s.allocations.subnets.push({ cidr: '10.210.0.0/27', owner: 'site:a', purpose: 'internal' });
    assert.equal(allocateSubnet(s), '10.210.0.32/27');
    assert.equal(allocateSubnet(s, ['10.210.0.32/28']), '10.210.0.64/27', 'existing docker network respected');
    const tiny = st({ network: { subnetPool: '192.168.50.0/26', prefix: 27 } });
    tiny.allocations.subnets = [{ cidr: '192.168.50.0/27', owner: 'a', purpose: 'x' }, { cidr: '192.168.50.32/27', owner: 'b', purpose: 'x' }];
    assert.throws(() => allocateSubnet(tiny), /exhausted/);
  });

  test('port allocation', () => {
    const s = st();
    assert.equal(allocatePort(s), 18000);
    s.allocations.ports.push({ port: 18000, owner: 'a' });
    assert.equal(allocatePort(s, [18001]), 18002);
  });

  test('nextState advances revision, keeps identity, validates', () => {
    const cur = st();
    const n = nextState(cur, (d) => d.allocations.ports.push({ port: 18000, owner: 'a' }), 'w', new Date(1000));
    assert.equal(n.revision, 1);
    assert.equal(n.serverUuid, UUID);
    assert.equal(cur.revision, 0, 'input not mutated');
    assert.equal(nextState(cur, (d) => (d.serverUuid = 'other'), 'w').serverUuid, UUID, 'identity cannot change silently');
    const n2 = nextState(cur, (d) => (d.serverUuid = 'other'.padEnd(36, 'x')), 'w');
    assert.equal(n2.serverUuid, UUID, 'identity restored');
    assert.throws(() => nextState(cur, (d) => d.allocations.ports.push({ port: 0, owner: 'x' }), 'w'), /invalid state/);
  });
});

suite('4a: inspect parsing', () => {
  test('correct layout → prepared', () => {
    const r = parseInspect(goodInspect());
    assert.equal(r.prepared, true, r.issues.join('; '));
    assert.equal(r.state?.revision, 0);
  });

  test('pristine server', () => {
    const out = [...LAYOUT.map((l) => `@@BARON@@ path ${l.path} missing`), `@@BARON@@ path ${STATE_FILE} missing`, '@@BARON@@ user baron baron', '@@BARON@@ state'].join('\n');
    const r = parseInspect(out);
    assert.equal(r.prepared, false);
    assert.equal(r.pristine, true);
  });

  test('after Docker install only /opt/baron and /opt/baron/jobs exist → still pristine for Baron', () => {
    const out = LAYOUT.map((l, i) => (i < 2 ? `@@BARON@@ path ${l.path} root root 755 directory` : `@@BARON@@ path ${l.path} missing`))
      .concat([`@@BARON@@ path ${STATE_FILE} missing`, '@@BARON@@ user baron baron', '@@BARON@@ state']).join('\n');
    assert.equal(parseInspect(out).pristine, true);
  });

  test('detects wrong owner, wrong mode, symlinks, corrupt state', () => {
    const bad = goodInspect()
      .replace('/opt/baron/state baron baron 750', '/opt/baron/state root root 750')
      .replace('/opt/baron/secrets baron baron 700', '/opt/baron/secrets baron baron 755')
      .replace(/@@BARON@@ path \/opt\/baron\/jobs .*/, '@@BARON@@ path /opt/baron/jobs symlink');
    const r = parseInspect(bad);
    assert.equal(r.prepared, false);
    assert.ok(r.issues.some((i) => /state owner is root/.test(i)));
    assert.ok(r.issues.some((i) => /secrets mode is 755/.test(i)));
    assert.ok(r.issues.some((i) => /jobs is a symlink/.test(i)));
    const corrupt = parseInspect(goodInspect('baron', 'x').replace('"x"', '{not json'));
    assert.ok(corrupt.issues.some((i) => /not valid JSON/.test(i)));
  });

  test('prepare output parsing', () => {
    const o = parsePrepareOutput('@@BARON@@ kept /opt/baron root:root 0755\n@@BARON@@ created /opt/baron/state baron:baron 0750\n@@BARON@@ prepared\n');
    assert.deepEqual(o.changed, ['/opt/baron/state baron:baron 0750']);
    assert.equal(o.done, true);
    assert.equal(parsePrepareOutput('@@BARON@@ error refusing symlink at /opt/baron/jobs').error, 'refusing symlink at /opt/baron/jobs');
  });
});

suite('4a: server scripts (static guarantees)', () => {
  test('prepare: root keeps /opt/baron and jobs; never recursive; refuses symlinks; never overwrites state', () => {
    assert.match(PREPARE_SCRIPT, /mk \/opt\/baron root root 0755\n/);
    assert.match(PREPARE_SCRIPT, /mk \/opt\/baron\/jobs root root 0755\n/);
    assert.match(PREPARE_SCRIPT, /mk \/opt\/baron\/secrets "\$U" "\$G" 0700/);
    assert.doesNotMatch(PREPARE_SCRIPT, /chown -R|chmod -R|rm -rf|\bsudo\b/);
    assert.ok(PREPARE_SCRIPT.indexOf('refusing symlink') < PREPARE_SCRIPT.indexOf('mk /opt/baron root'), 'symlink check happens first');
    assert.match(PREPARE_SCRIPT, /if \[ -e \/opt\/baron\/state\/state\.json \]; then\s+echo "@@BARON@@ kept/);
  });

  test('CAS: flock, revision check, backup, atomic rename, temp cleanup', () => {
    assert.match(STATE_CAS_SCRIPT, /flock -w 30 9/);
    assert.match(STATE_CAS_SCRIPT, /cur\.get\("revision"\) != exp/);
    assert.match(STATE_CAS_SCRIPT, /new\.get\("serverUuid"\) != cur\.get\("serverUuid"\)/);
    assert.match(STATE_CAS_SCRIPT, /cp -p "\$F" "\$F\.bak"\nmv -f "\$tmp" "\$F"/);
    assert.match(STATE_CAS_SCRIPT, /trap 'rm -f "\$tmp"' EXIT/);
    assert.doesNotMatch(STATE_CAS_SCRIPT, /\bsudo\b/);
  });

  test('inspect is read-only', () => {
    assert.doesNotMatch(INSPECT_SCRIPT, /\b(mkdir|install|chown|chmod|rm|mv|cp|tee|sudo)\b|>\s*\//);
  });

  test('argument validation for prepare / CAS', () => {
    const b64 = Buffer.from(JSON.stringify(st())).toString('base64');
    assert.equal(checkArgs(OP_BARON_PREPARE, ['baron', b64]), undefined);
    assert.ok(checkArgs(OP_BARON_PREPARE, ['root; id', b64]));
    assert.ok(checkArgs(OP_BARON_PREPARE, ['baron', '$(id)']));
    assert.ok(checkArgs(OP_BARON_PREPARE, ['baron', 'A'.repeat(100_000)]), 'oversized payload refused');
    assert.equal(checkArgs(OP_STATE_CAS, ['0', b64]), undefined);
    assert.ok(checkArgs(OP_STATE_CAS, ['-1', b64]));
  });
});
