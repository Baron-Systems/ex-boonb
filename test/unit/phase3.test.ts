import * as assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { ServerStore } from '../../src/core/config/serverStore';
import { BaronError } from '../../src/core/errors';
import { Logger } from '../../src/core/logger';
import { Redactor } from '../../src/core/redactor';
import { ServerRecord } from '../../src/core/model/server';
import { containerActionImpact, imageRemoveImpact, networkRemoveImpact, volumeRemoveImpact } from '../../src/docker/impact';
import { parseInstallCheck } from '../../src/docker/installCheck';
import { renderPlan } from '../../src/docker/installFlow';
import { DOCKER_GPG_FINGERPRINT, INSTALL_LAUNCH_SCRIPT, INSTALLER_BODY } from '../../src/docker/installScripts';
import { ContainerInfo, DockerInventory, parseInventory } from '../../src/docker/inventory';
import { newJobId, parseJobStatus } from '../../src/jobs/JobMonitor';
import { LogBuffer, parseFilter, renderLog } from '../../src/logs/logView';
import { Approval } from '../../src/ops/approval';
import {
  CATALOG,
  checkArgs,
  OP_CONTAINER_RESTART,
  OP_CONTAINER_RM,
  OP_DOCKER_LOGS,
  OP_INSTALL_RUN,
  OP_VOLUME_RM,
  shq,
} from '../../src/ops/catalog';
import { AuditLog, SafetyGate } from '../../src/ops/safety';
import { containerTerminal, serverTerminal } from '../../src/terminal/terminals';
import { ConnectionManager, remoteCommand } from '../../src/transport/ConnectionManager';
import { ProcessRunner, ProcResult } from '../../src/transport/ssh/process';
import type { Prompter } from '../../src/ui/prompter';
import { validInput } from './fixtures';
import { ED25519, ED25519_FP } from './hostKeys.test';

const ID_A = 'a'.repeat(64);
const ID_B = 'b'.repeat(64);
const ID_C = 'c'.repeat(64);
const IMG = `sha256:${'1'.repeat(64)}`;

const ctr = (over: Partial<ContainerInfo>): ContainerInfo => ({
  id: ID_A, name: 'x', image: 'nginx:1.27', imageId: IMG, state: 'running', status: 'running', restartPolicy: 'no',
  labels: {}, networks: ['bridge'], volumes: [], binds: [], ports: [], baronManaged: false, ...over,
});
const inv = (containers: ContainerInfo[]): DockerInventory => ({
  collectedAt: 'x', accessible: true, serverVersion: '27.3.1', containers,
  images: [{ id: IMG, repoTags: ['nginx:1.27'], size: '190MB', created: '2 weeks ago' }],
  networks: [{ id: 'n'.repeat(12).replace(/n/g, 'e'), name: 'shared_db', driver: 'bridge', scope: 'local', internal: false, labels: '' }],
  volumes: [{ name: 'dbdata', driver: 'local', labels: '' }],
});

const server = (over: Partial<ServerRecord> = {}): ServerRecord => ({
  id: 'srv1', ...validInput(), status: 'verified',
  hostKey: { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ED25519_FP, method: 'manual', verifiedAt: 'x' },
  createdAt: 'x', updatedAt: 'x', ...over,
});

class FakePrompter implements Prompter {
  confirmed: string[] = [];
  constructor(private readonly answers: (boolean | string | undefined)[]) {}
  async input() { return this.answers.shift() as string | undefined; }
  async pick<T>(): Promise<T | undefined> { return this.answers.shift() as T; }
  async pickMany<T>(): Promise<T[] | undefined> { return []; }
  async confirm(message: string, detail: string) { this.confirmed.push(`${message}\n${detail}`); return this.answers.shift() as boolean; }
  info() { /* noop */ }
  warn() { /* noop */ }
  progress<T>(_t: string, task: (t: never) => Promise<T>) { return task(undefined as never); }
}

suite('Operation catalog', () => {
  test('arguments are validated against strict patterns', () => {
    assert.equal(checkArgs(OP_CONTAINER_RESTART, [ID_A]), undefined);
    for (const bad of ['x; rm -rf /', '$(id)', '-f', `${ID_A} --force`, '', 'ABC']) {
      assert.ok(checkArgs(OP_CONTAINER_RESTART, [bad]), bad);
    }
    assert.ok(checkArgs(OP_CONTAINER_RESTART, []));
    assert.equal(checkArgs(OP_DOCKER_LOGS, [ID_A, '200', '1h', '1']), undefined);
    assert.ok(checkArgs(OP_DOCKER_LOGS, [ID_A, '200; id', '', '0']));
    assert.ok(checkArgs(OP_DOCKER_LOGS, [ID_A, '200', '1h --details', '0']));
    assert.ok(checkArgs(OP_VOLUME_RM, ['-rf']));
  });

  test('shell quoting', () => {
    assert.equal(shq("it's"), `'it'\\''s'`);
    assert.equal(shq('$(id)'), `'$(id)'`);
  });

  test('remote command: arguments quoted, sudo only for sudo ops', () => {
    assert.equal(remoteCommand(OP_CONTAINER_RESTART, [ID_A]), `bash --noprofile --norc -s -- '${ID_A}'`);
    const pw = remoteCommand(OP_INSTALL_RUN, ['job-12345678', 'baron', '1'], { mode: 'password', password: 'x' });
    assert.match(pw, /^sudo -S -k -p '' -- bash --noprofile --norc -c "\$\(printf %s [A-Za-z0-9+/=]+ \| base64 -d\)" baron-op 'job-12345678' 'baron' '1'$/);
    const b64 = /printf %s (\S+) \|/.exec(pw)![1];
    const decoded = Buffer.from(b64, 'base64').toString('utf8');
    assert.ok(decoded.startsWith('exec 0</dev/null\n'), 'sudo script detaches from stdin');
    assert.ok(decoded.endsWith(OP_INSTALL_RUN.script));
    assert.equal(remoteCommand(OP_INSTALL_RUN, ['job-12345678', 'baron', '1'], { mode: 'nopasswd' }).startsWith('sudo -n -- bash --noprofile --norc -c '), true);
    assert.equal(remoteCommand(OP_INSTALL_RUN, ['job-12345678', 'root', '0'], { mode: 'root' }).startsWith('bash '), true);
    assert.equal(remoteCommand(OP_CONTAINER_RESTART, [ID_A], { mode: 'nopasswd' }).startsWith('bash '), true);
  });

  test('change/destructive scripts are single, non-forced docker commands with "--" before the target', () => {
    for (const op of CATALOG.values()) {
      if (op.risk === 'read' || op.id === 'docker.install.run' || !op.id.startsWith('docker.')) {
        continue;
      }
      assert.match(op.script, /^docker [a-z ]+ -- "\$1"\n$/, op.id);
      assert.doesNotMatch(op.script, /--force|\s-f\s|prune|-v\b/, op.id);
    }
  });
});

suite('Approvals + ConnectionManager gate', () => {
  let dir: string;
  setup(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-p3-'));
  });
  teardown(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  async function setupCm() {
    const calls: { args: string[]; stdin?: string }[] = [];
    const runner: ProcessRunner = async (_f, args, o) => {
      calls.push({ args, stdin: o?.stdin });
      return { code: 0, signal: null, stdout: '', stderr: '', durationMs: 1, truncated: false } as ProcResult;
    };
    const store = new ServerStore(dir, undefined, () => 'srv1');
    await store.load();
    const s = await store.add(validInput());
    await store.pinHostKey(s.id, { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ED25519_FP, method: 'manual' });
    const logger = new Logger({ appendLine: () => undefined }, new Redactor());
    const cm = new ConnectionManager({ store, logger, runner, storageDir: dir, sshPath: () => 'ssh', tuning: () => ({ connectTimeoutSec: 5, controlPersistSec: 0 }), controlDir: path.join(dir, 'cm') });
    await cm.init();
    return { cm, calls, store, logger, s: store.get(s.id)! };
  }

  test('change operations without approval are refused before spawning ssh', async () => {
    const { cm, calls } = await setupCm();
    await assert.rejects(cm.run('srv1', OP_CONTAINER_RESTART, [ID_A]), /explicit approval/);
    assert.equal(calls.length, 0);
  });

  test('approvals are single-use and bound to op, server and exact args', async () => {
    const { cm, calls } = await setupCm();
    const a = Approval.mint(OP_CONTAINER_RESTART, 'srv1', [ID_A]);
    await cm.run('srv1', OP_CONTAINER_RESTART, [ID_A], { approval: a });
    assert.equal(calls.length, 1);
    await assert.rejects(cm.run('srv1', OP_CONTAINER_RESTART, [ID_A], { approval: a }), /explicit approval/);
    const b = Approval.mint(OP_CONTAINER_RESTART, 'srv1', [ID_A]);
    await assert.rejects(cm.run('srv1', OP_CONTAINER_RESTART, [ID_B], { approval: b }), /does not match/);
    const c = Approval.mint(OP_CONTAINER_RESTART, 'srv1', [ID_A]);
    await assert.rejects(cm.run('srv1', OP_CONTAINER_RM, [ID_A], { approval: c }), /does not match/);
  });

  test('sudo password goes to stdin (first line) and is masked in logs', async () => {
    const { cm, calls, logger } = await setupCm();
    const args = ['docker-install-1234', 'baron', '1'];
    await assert.rejects(cm.run('srv1', OP_INSTALL_RUN, args, { approval: Approval.mint(OP_INSTALL_RUN, 'srv1', args) }), /root privileges/);
    await cm.run('srv1', OP_INSTALL_RUN, args, { approval: Approval.mint(OP_INSTALL_RUN, 'srv1', args), sudo: { mode: 'password', password: 's3cret-pass' } });
    const call = calls[calls.length - 1];
    assert.equal(call.stdin, 's3cret-pass\n', 'stdin carries only the password — never the script');
    assert.ok(!call.args.join(' ').includes('s3cret-pass'));
    assert.equal(logger.redactor.redact('echo s3cret-pass'), 'echo ***');
  });

  test('SafetyGate: shows command/target/impact, requires typed name for production, audits every decision', async () => {
    const { s } = await setupCm();
    const logger = new Logger({ appendLine: () => undefined }, new Redactor());
    const audit = new AuditLog(path.join(dir, 'audit.jsonl'), logger);
    const impact = containerActionImpact(inv([ctr({ name: 'web' })]), ctr({ name: 'web' }), 'restart', true);

    const p1 = new FakePrompter([true, 'web']);
    const gate = new SafetyGate(() => p1, audit, logger);
    const appr = await gate.request({ server: s, op: OP_CONTAINER_RESTART, args: [ID_A], target: 'container web', confirmName: 'web', impact });
    assert.ok(appr instanceof Approval);
    assert.match(p1.confirmed[0], /Command: docker restart aaaaaaaaaaaa/);
    assert.match(p1.confirmed[0], /PRODUCTION/);

    const p2 = new FakePrompter([true, 'wrong']);
    await assert.rejects(new SafetyGate(() => p2, audit, logger).request({ server: s, op: OP_CONTAINER_RESTART, args: [ID_A], target: 'container web', confirmName: 'web', impact }), (e: unknown) => (e as BaronError).kind === 'Cancelled');

    const p3 = new FakePrompter([false]);
    await assert.rejects(new SafetyGate(() => p3, audit, logger).request({ server: s, op: OP_CONTAINER_RESTART, args: [ID_A], target: 'container web', confirmName: 'web', impact }));

    const blocked = volumeRemoveImpact(inv([ctr({ volumes: ['dbdata'], name: 'db' })]), { name: 'dbdata', driver: 'local', labels: '' });
    const p4 = new FakePrompter([]);
    await assert.rejects(new SafetyGate(() => p4, audit, logger).request({ server: s, op: OP_VOLUME_RM, args: ['dbdata'], target: 'volume dbdata', confirmName: 'dbdata', impact: blocked }), /Used by container/);
    assert.equal(p4.confirmed.length, 0, 'blocked operations never reach a confirmation');

    const outcomes = (await audit.read()).map((e) => e.outcome);
    assert.deepEqual(outcomes, ['approved', 'declined', 'declined', 'blocked']);
    assert.equal((await fs.stat(audit.path)).mode & 0o777, 0o600);
  });
});

suite('Impact analysis', () => {
  test('a database shared by two projects is flagged SHARED and needs typed confirmation', () => {
    const db = ctr({ id: ID_A, name: 'mariadb', image: 'mariadb:10.11', networks: ['shared_db'], restartPolicy: 'unless-stopped' });
    const a = ctr({ id: ID_B, name: 'site-a-backend', image: 'baron/frappe', networks: ['shared_db'], composeProject: 'site-a' });
    const b = ctr({ id: ID_C, name: 'site-b-backend', image: 'baron/frappe', networks: ['shared_db'], composeProject: 'site-b' });
    const i = containerActionImpact(inv([db, a, b]), db, 'stop', false);
    assert.equal(i.level, 'shared');
    assert.deepEqual(i.affectedGroups.sort(), ['project: site-a', 'project: site-b']);
    assert.ok(i.requireTypedConfirmation);
    assert.ok(i.effects.some((e) => /unless-stopped/.test(e)));
  });

  test('isolated container on a non-production server needs only a confirmation', () => {
    const c = ctr({ name: 'solo' });
    const i = containerActionImpact(inv([c]), c, 'restart', false);
    assert.equal(i.level, 'isolated');
    assert.equal(i.requireTypedConfirmation, false);
  });

  test('blockers: running container removal, Baron-managed removal, already running start', () => {
    assert.ok(containerActionImpact(inv([ctr({})]), ctr({}), 'rm', false).blockers.some((b) => /Running containers/.test(b)));
    const managed = ctr({ state: 'exited', baronManaged: true, baronSite: 'shop' });
    assert.ok(containerActionImpact(inv([managed]), managed, 'rm', false).blockers.some((b) => /managed by Baron/.test(b)));
    assert.ok(containerActionImpact(inv([ctr({})]), ctr({}), 'start', false).blockers.length);
  });

  test('images, networks and volumes in use cannot be removed', () => {
    const user = ctr({ networks: ['shared_db'], volumes: ['dbdata'] });
    const i = inv([user]);
    assert.ok(imageRemoveImpact(i, i.images[0]).blockers.length);
    assert.ok(networkRemoveImpact(i, i.networks[0]).blockers.length);
    assert.ok(volumeRemoveImpact(i, i.volumes[0]).blockers.length);
    assert.ok(networkRemoveImpact(inv([]), { id: 'x', name: 'bridge', driver: 'bridge', scope: 'local', internal: false, labels: '' }).blockers.length);
    const free = inv([]);
    assert.deepEqual(volumeRemoveImpact(free, free.volumes[0]).blockers, []);
    assert.ok(volumeRemoveImpact(free, free.volumes[0]).effects[0].includes('permanently deleted'));
  });
});

suite('Docker inventory parsing', () => {
  test('parses inspect, images, networks, volumes and stats', () => {
    const inspect = JSON.stringify([{
      Id: ID_A, Name: '/site-a-backend-1', Image: IMG,
      State: { Status: 'running', StartedAt: '2026-11-20T10:00:00Z', Health: { Status: 'healthy' } },
      Config: { Image: 'baron/frappe:v16', Labels: { 'com.docker.compose.project': 'site-a', 'com.docker.compose.service': 'backend', 'com.baronsystems.managed': 'true', 'com.baronsystems.site': 'site-a' } },
      HostConfig: { RestartPolicy: { Name: 'unless-stopped' } },
      NetworkSettings: { Networks: { site_a_internal: {}, site_a_db: {} }, Ports: { '8000/tcp': null } },
      Mounts: [{ Type: 'volume', Name: 'site_a_sites' }, { Type: 'bind', Source: '/opt/baron/x' }],
    }]);
    const out = [
      '@@BARON@@ begin version', '{"Client":{"Version":"27.3.1"},"Server":{"Version":"27.3.1"}}', '@@BARON@@ end version 0',
      '@@BARON@@ begin ids', ID_A, '@@BARON@@ end ids 0',
      '@@BARON@@ begin inspect', inspect, '@@BARON@@ end inspect 0',
      '@@BARON@@ begin images', `{"ID":"${IMG}","Repository":"baron/frappe","Tag":"v16","Size":"1.2GB","CreatedSince":"2 days ago"}`, `{"ID":"${IMG}","Repository":"baron/frappe","Tag":"latest","Size":"1.2GB","CreatedSince":"2 days ago"}`, '@@BARON@@ end images 0',
      '@@BARON@@ begin networks', '{"ID":"abc123abc123","Name":"site_a_db","Driver":"bridge","Scope":"local","Internal":"true","Labels":"com.baronsystems.managed=true"}', '@@BARON@@ end networks 0',
      '@@BARON@@ begin volumes', '{"Name":"site_a_sites","Driver":"local","Labels":""}', '@@BARON@@ end volumes 0',
      '@@BARON@@ begin stats', `{"ID":"${ID_A.slice(0, 12)}","CPUPerc":"1.5%","MemUsage":"300MiB / 8GiB","MemPerc":"3.6%","NetIO":"1kB / 2kB","BlockIO":"0B / 0B"}`, '@@BARON@@ end stats 0',
    ].join('\n');
    const i = parseInventory(out);
    assert.equal(i.accessible, true);
    const c = i.containers[0];
    assert.equal(c.name, 'site-a-backend-1');
    assert.equal(c.health, 'healthy');
    assert.equal(c.baronManaged, true);
    assert.equal(c.baronSite, 'site-a');
    assert.deepEqual(c.networks, ['site_a_internal', 'site_a_db']);
    assert.deepEqual(c.volumes, ['site_a_sites']);
    assert.equal(c.stats?.cpu, '1.5%');
    assert.deepEqual(i.images[0].repoTags, ['baron/frappe:v16', 'baron/frappe:latest']);
    assert.equal(i.networks[0].internal, true);
  });

  test('inaccessible daemon', () => {
    const i = parseInventory('@@BARON@@ begin version\n{"Client":{"Version":"27"},"Server":null}\npermission denied while trying to connect to the Docker daemon socket\n@@BARON@@ end version 1\n@@BARON@@ begin ids\npermission denied\n@@BARON@@ end ids 1');
    assert.equal(i.accessible, false);
    assert.match(i.error!, /permission denied/);
  });
});

suite('Docker installation', () => {
  const check = (over: Record<string, string> = {}) =>
    parseInstallCheck(Object.entries({
      os: 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\nVERSION_CODENAME=noble',
      arch: 'amd64',
      id: 'uid=1001(baron) gid=1001(baron) groups=1001(baron),27(sudo)',
      docker: '',
      pkgs: '',
      systemd_run: '/usr/bin/systemd-run',
      tools: '/usr/bin/curl\n/usr/bin/gpg',
      reach: '',
      disk: 'Filesystem 1-blocks Used Available Capacity Mounted on\n/dev/sda1 100000000000 1 90000000000 1% /',
      locks: '',
      ...over,
    }).map(([k, v]) => `@@BARON@@ begin ${k}\n${v}\n@@BARON@@ end ${k} ${k === 'docker' && !v ? 1 : 0}`).join('\n'));

  test('clean Ubuntu 24.04 with sudo → no blockers', () => {
    const c = check();
    assert.deepEqual(c.blockers, []);
    assert.equal(c.alreadyInstalled, false);
  });

  test('blockers: existing docker, conflicts, unsupported OS, no sudo', () => {
    const present = parseInstallCheck('@@BARON@@ begin docker\n/usr/bin/docker\n@@BARON@@ end docker 0');
    assert.ok(present.alreadyInstalled);
    assert.ok(check({ pkgs: 'docker.io installed\nrunc installed\ncontainerd not-installed' }).blockers.some((b) => /docker\.io, runc/.test(b)));
    assert.ok(check({ os: 'ID=debian\nVERSION_ID="12"' }).blockers.some((b) => /Unsupported OS/.test(b)));
    assert.ok(check({ id: 'uid=1001(baron) gid=1001(baron) groups=1001(baron)' }).blockers.some((b) => /not in the sudo group/.test(b)));
  });

  test('installer never reinstalls, never removes packages, and verifies the signing key', () => {
    assert.match(INSTALLER_BODY, /command -v docker[\s\S]*exit 11/);
    assert.match(INSTALLER_BODY, /Conflicting packages installed[\s\S]*exit 12/);
    assert.ok(INSTALLER_BODY.includes(DOCKER_GPG_FINGERPRINT));
    assert.match(INSTALLER_BODY, /signed-by=\/etc\/apt\/keyrings\/docker\.asc/);
    assert.doesNotMatch(INSTALLER_BODY, /apt-get (remove|purge|autoremove)|rm -rf|--allow-unauthenticated|trusted=yes|curl[^\n]*\|\s*(ba)?sh/);
    // fingerprint check happens before the key is installed and before the repo is added
    assert.ok(INSTALLER_BODY.indexOf(DOCKER_GPG_FINGERPRINT) < INSTALLER_BODY.indexOf('install -m 0644'));
    assert.ok(INSTALLER_BODY.indexOf('install -m 0644') < INSTALLER_BODY.indexOf('sources.list.d/docker.list'));
  });

  test('job launcher keeps the job directory root-owned (no script swap by the SSH user)', () => {
    assert.doesNotMatch(INSTALL_LAUNCH_SCRIPT, /chown/);
    assert.match(INSTALL_LAUNCH_SCRIPT, /must run as root/);
    assert.match(INSTALL_LAUNCH_SCRIPT, /already exists/);
    assert.match(INSTALL_LAUNCH_SCRIPT, /systemd-run[\s\S]*setsid nohup/);
  });

  test('plan lists every change and the exact script', () => {
    const plan = renderPlan(server(), check(), true);
    assert.match(plan, /usermod -aG docker baron/);
    assert.match(plan, /docker-compose-plugin/);
    assert.ok(plan.includes(INSTALLER_BODY.trimEnd()));
  });
});

suite('Logs, jobs, terminals', () => {
  test('filter syntax', () => {
    const sub = parseFilter('Error') as { test(l: string): boolean };
    assert.ok(sub.test('an ERROR here'));
    const neg = parseFilter('!health') as { test(l: string): boolean };
    assert.ok(!neg.test('GET /healthz'));
    const re = parseFilter('/status=5\\d\\d/') as { test(l: string): boolean };
    assert.ok(re.test('status=502'));
    assert.ok('error' in (parseFilter('/(/') as object));
    assert.equal(parseFilter('  '), undefined);
  });

  test('buffer handles partial lines and caps memory', () => {
    const b = new LogBuffer(3);
    b.push('one\ntw');
    b.push('o\nthree\nfour\n');
    assert.deepEqual(b.view(), ['two', 'three', 'four']);
    assert.equal(b.dropped, 1);
    b.push('tail-without-newline');
    b.end();
    assert.equal(b.view().pop(), 'tail-without-newline');
  });

  test('rendered logs are redacted', () => {
    const r = new Redactor();
    const out = renderLog({ title: 't', state: 's', command: 'c', shown: 1, total: 1, dropped: 0 }, ['db_password=hunter2'], (l) => r.redact(l));
    assert.ok(!out.includes('hunter2'));
  });

  test('job status parsing + ids', () => {
    const st = parseJobStatus('@@BARON@@ status done\n@@BARON@@ exit 0\n@@BARON@@ size 12\n@@BARON@@ log\nhello world\n');
    assert.deepEqual(st, { state: 'done', exitCode: 0, size: 12, log: 'hello world\n' });
    assert.equal(parseJobStatus('@@BARON@@ missing').state, 'missing');
    assert.match(newJobId('docker-install'), /^docker-install-\d{14}-[a-z0-9]+$/);
  });

  test('terminals use pinned host keys with a TTY; container ids validated', () => {
    const paths = { knownHostsFile: '/k', controlDir: '/tmp/baron-1' };
    const t = serverTerminal(server({ environment: 'production' }), paths, { connectTimeoutSec: 5, controlPersistSec: 0 });
    assert.ok(t.shellArgs.includes('-t') && !t.shellArgs.includes('-T'));
    assert.ok(t.shellArgs.includes('StrictHostKeyChecking=yes'));
    assert.match(t.name, /\[PROD\]/);
    const h = { command: 'sudo -n /opt/baron/bin/baron-helper', ticket: 'a'.repeat(32) };
    const ct = containerTerminal(server(), paths, { connectTimeoutSec: 5, controlPersistSec: 0 }, ID_A, 'web', h);
    assert.equal(ct.shellArgs[ct.shellArgs.length - 1], `sudo -n /opt/baron/bin/baron-helper exec-shell ${ID_A} ${'a'.repeat(32)}`, 'Phase 4d.0: only through the helper');
    assert.ok(!ct.auditCommand!.includes('a'.repeat(32)), 'ticket never audited');
    assert.throws(() => containerTerminal(server(), paths, { connectTimeoutSec: 5, controlPersistSec: 0 }, 'x; id', 'web', h));
    assert.throws(() => containerTerminal(server(), paths, { connectTimeoutSec: 5, controlPersistSec: 0 }, ID_A, 'web', { ...h, ticket: 'x;id' }));
  });
});
