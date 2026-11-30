import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import { HELPER_VERSION } from '../../src/helper/helperSource.generated';
import { sudoersFor } from '../../src/helper/scripts';
import { ScriptedPrompter } from './scripted';

/**
 * Phase 4d.0 / 0.5.2 on REAL VMs (opt-in: npm run test:vm4d0; reset VMs first). Only the disposable test VMs are contacted.
 * Access model like VS Code Remote-SSH: whoever logs in as `baron` over SSH (own SSH key) may use the helper's fixed
 * operations, confirmed in the extension; no per-computer keys or registration.
 *  - baron-test-docker (Ubuntu 24.04, account initially in the docker group = legacy): read-only, install, upgrade from
 *    0.5.1, every Phase 3 operation through the helper, terminal, injection/abuse, TWO developers with different SSH keys,
 *    exec policy, tampering, no secrets, removal, leftovers.
 *  - baron-test-2204 (Ubuntu 22.04, host Python 3.10), when present: OS/Docker compatibility of the same helper.
 * The admin channel (`vmsh`/`root`) is independent of Baron and is used for fixtures and out-of-band verification.
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-server-manager';
const SCRIPT = path.resolve(__dirname, '../../../test/vm/baron-vms.sh');
const REPO = path.resolve(__dirname, '../../..');
const HELPER = '/opt/baron/bin/baron-helper';
const ENV_SECRET = 'EnvSecret-Must-Not-Leave-7c1';
type Vm = 'baron-test-docker' | 'baron-test-2204';

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
function vmsh(vm: Vm, cmd: string, input?: string, timeout = 600_000): string {
  return execFileSync(SCRIPT, ['ssh', vm, cmd], { input, encoding: 'utf8', timeout, maxBuffer: 256 * 1024 * 1024 });
}
/** Run as the Baron account; returns stdout and the exit code (never throws on a non-zero exit). */
function asBaron(vm: Vm, cmd: string, input = '', timeout?: number): { out: string; rc: number } {
  const o = vmsh(vm, `${cmd}; echo "@@RC=$?"`, input, timeout);
  const m = /@@RC=(\d+)\s*$/.exec(o);
  return { out: o.replace(/@@RC=\d+\s*$/, ''), rc: m ? Number(m[1]) : -1 };
}
async function until(cond: () => boolean | Promise<boolean>, ms: number, what: string): Promise<number> {
  const start = Date.now();
  for (;;) {
    try {
      if (await cond()) {
        return Date.now() - start;
      }
    } catch {
      /* retry */
    }
    if (Date.now() - start > ms) {
      throw new Error(`timed out after ${ms}ms waiting for ${what}`);
    }
    await new Promise((r) => setTimeout(r, 250));
  }
}

(VM ? suite : suite.skip)('Phase 4d.0 (0.5.2) on REAL VMs: baron-helper', function () {
  this.timeout(4_800_000);
  let api: BaronApi;
  let sid = '';
  let id2204 = '';
  let webIdAtStart = '';
  const notes: string[] = [];
  const keyDir = mkdtempSync(path.join(os.tmpdir(), 'baron-vm-dev2-'));
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const root = (vm: Vm, cmd: string) => vmsh(vm, `echo '${pw()}' | sudo -S -p '' bash -c ${shq(cmd)}`);
  const cid = (name: string, id = sid) => api.docker.get(id)!.containers.find((c) => c.name === name)!.id;
  const hcall = (vm: Vm, args: string[], input = '') => asBaron(vm, `sudo -n ${HELPER} ${args.map(shq).join(' ')}`, input);
  const serverAudit = (vm: Vm) => root(vm, 'cat /var/log/baron/helper.jsonl 2>/dev/null || true').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l) as Record<string, unknown>);
  /** The rules of `sudo -l -U <user>` (command-specific Defaults are listed for every user and are not grants). */
  const sudoRules = (vm: Vm, user: string) => root(vm, `sudo -n -l -U ${user} 2>&1`).split(/may run the following commands[^\n]*\n/)[1] ?? '';
  const leftovers = (vm: Vm) => {
    const out = root(vm, [
      'pgrep -fc "[b]aron-helper" || true',
      'pgrep -fc "[d]ocker (logs|events|exec)" || true',
      // bracket globs: the probe's own command line must not contain the literal name it counts
      'ls /etc/baron/.[t]mp.* /opt/baron/bin/.[b]aron-helper.* /etc/sudoers.d/.[b]aron-helper.* 2>/dev/null | wc -l',
      'ls /opt/baron/jobs 2>/dev/null | wc -l',
    ].join('; '));
    const [helpers, dockerStreams, tmp, jobs] = out.trim().split('\n').map(Number);
    return { helpers, dockerStreams, tmp, jobs };
  };
  const addServer = async (name: string, host: string, fp: string, identityFile = process.env.BARON_VM_KEY!) => {
    const s = await api.store.add({ name, host, port: 22, username: 'baron', identityFile, useAgent: false, environment: 'test', testTarget: true, tags: ['vm'] });
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, fp]));
    await vscode.commands.executeCommand('baron.verifyHostKey', s.id);
    return s.id;
  };

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    notes.push(root('baron-test-docker', [
      'docker rm -f h-web h-old h-priv h-sock h-pid h-etc >/dev/null 2>&1 || true',
      `docker run -d --name h-web -e DB_PASSWORD=${ENV_SECRET} busybox:1.36 sh -c 'i=0; while true; do i=$((i+1)); echo "tick $i"; sleep 0.3; done' >/dev/null`,
      'docker run --name h-old busybox:1.36 true',
      'docker volume create h_vol >/dev/null; docker network create h_net >/dev/null',
      'docker ps -a --format "{{.Names}} {{.State}}"',
    ].join(' && ')));
    sid = await addServer('VM Helper', process.env.BARON_VM_DOCKER_IP!, process.env.BARON_VM_DOCKER_FP!);
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    api?.docker.stopAll();
    await api?.connections.disconnectAll();
    for (const t of vscode.window.terminals) {
      t.dispose();
    }
    try {
      root('baron-test-docker', 'docker rm -f h-web h-old h-priv h-sock h-pid h-etc >/dev/null 2>&1; docker volume rm h_vol >/dev/null 2>&1; docker network rm h_net >/dev/null 2>&1; true');
    } catch {
      /* VM gets reset anyway */
    }
    rmSync(keyDir, { recursive: true, force: true });
    await fs.writeFile(path.resolve(__dirname, '../../../test/vm/last-run-notes-4d0.txt'), notes.join('\n\n') + '\n');
  });

  test('1 legacy server (docker group, no helper): visible with a warning, Docker READ-ONLY, no fallback, no prompt', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.connect', sid);
    const st = await api.helper.probe(sid);
    assert.equal(st.state, 'legacy-group');
    assert.equal(st.readVia, 'group');
    const inv = await api.docker.refresh(sid);
    assert.ok(inv.containers.some((c) => c.name === 'h-web'), 'reads work');
    webIdAtStart = cid('h-web');
    const before = (await api.audit.read()).length;
    const p = new ScriptedPrompter([]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.container.stop', { serverId: sid, containerId: cid('h-web') });
    await vscode.commands.executeCommand('baron.volume.remove', { serverId: sid, volumeName: 'h_vol' });
    await vscode.commands.executeCommand('baron.container.shell', { serverId: sid, containerId: cid('h-web') });
    assert.equal(p.asked.length, 0);
    assert.equal((await api.audit.read()).length, before);
    assert.match(root('baron-test-docker', "docker inspect -f '{{.State.Status}}' h-web; docker volume ls -q"), /running[\s\S]*h_vol/);
    notes.push(`1 legacy: state ${st.state}; 3 change attempts → 0 prompts, 0 audit entries, nothing changed`);
  });

  test('2 install (once per server): plan, sudo password once, exact files/modes, visudo-validated rule, docker group removed, no keys anywhere', async () => {
    const plans: string[] = [];
    const show = api.docs.show.bind(api.docs);
    api.docs.show = async (t, text, lang) => (plans.push(text), show(t, text, lang));
    const p = new ScriptedPrompter([pw(), true, 'VM Helper']);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.helper.install', sid);
    api.docs.show = show;
    assert.equal(p.remaining, 0);
    assert.ok(plans.some((t) => t.includes('baron ALL=(root) NOPASSWD: /opt/baron/bin/baron-helper') && t.includes('like VS Code Remote-SSH')));
    const st = api.helper.get(sid)!;
    assert.equal(st.state, 'helper-verified', st.problems.join('; '));
    const files = root('baron-test-docker', `stat -c '%n %U:%G %a' ${HELPER} /etc/baron /etc/baron/helper.json /etc/baron/docker-config /etc/sudoers.d/baron-helper /var/log/baron; cat /etc/sudoers.d/baron-helper; visudo -c >/dev/null && echo VISUDO_OK; ls -A /etc/baron /etc/baron/docker-config`);
    notes.push(`2 files on the server:\n${files}`);
    for (const l of [`${HELPER} root:root 755`, '/etc/baron/helper.json root:root 644', '/etc/baron/docker-config root:root 700', '/etc/sudoers.d/baron-helper root:root 440', '/var/log/baron root:root 700']) {
      assert.ok(files.includes(l), l);
    }
    assert.ok(files.includes(sudoersFor('baron').trim()), 'exact sudoers content');
    assert.match(files, /VISUDO_OK/);
    assert.doesNotMatch(files, /approval\.json/, 'no key files');
    assert.doesNotMatch(vmsh('baron-test-docker', 'id -nG'), /\bdocker\b/, 'removed from the docker group (new login)');
    const direct = asBaron('baron-test-docker', 'docker ps 2>&1');
    assert.notEqual(direct.rc, 0);
    assert.match(direct.out, /permission denied/i, 'no direct Docker access');
    assert.equal(sudoRules('baron-test-docker', 'baron').trim().split('\n').filter((l) => /NOPASSWD/.test(l)).join('|').trim(), '(root) NOPASSWD: /opt/baron/bin/baron-helper', 'exactly one passwordless rule: the helper');
    notes.push(`2 baron groups: ${vmsh('baron-test-docker', 'id -nG').trim()}; direct "docker ps": ${direct.out.trim().split('\n').pop()}`);
  });

  test('2b upgrade from 0.5.1 (helper 1.1.0 + approval key file): OUTDATED read-only → install → verified, key file removed', async () => {
    const old = execFileSync('git', ['show', 'v0.5.1-4d0:helper/baron-helper.py'], { cwd: REPO, encoding: 'utf8' });
    vmsh('baron-test-docker', 'cat > /tmp/h110', old);
    root('baron-test-docker', `install -o root -g root -m 0755 /tmp/h110 ${HELPER} && rm -f /tmp/h110 && printf '%s' ${shq(JSON.stringify({ v: 2, alg: 'ed25519', kid: '0a1b2c3d', pub: 'A'.repeat(43) }))} > /etc/baron/approval.json && chmod 600 /etc/baron/approval.json`);
    await api.connections.disconnect(sid);
    await api.connections.connect(sid);
    const st = await api.helper.probe(sid);
    assert.equal(st.state, 'helper-outdated', st.problems.join('; '));
    const p0 = new ScriptedPrompter([]);
    api.setPrompter(p0);
    await vscode.commands.executeCommand('baron.container.stop', { serverId: sid, containerId: webIdAtStart });
    assert.equal(p0.asked.length, 0, 'read-only while outdated');
    api.setPrompter(new ScriptedPrompter([pw(), true, 'VM Helper']));
    await vscode.commands.executeCommand('baron.helper.install', sid);
    const after = api.helper.get(sid)!;
    assert.equal(after.state, 'helper-verified');
    assert.equal(after.version, HELPER_VERSION);
    assert.match(root('baron-test-docker', 'ls /etc/baron/approval.json 2>&1 || true'), /No such file/);
    notes.push(`2b 0.5.1 → ${st.state} ("${st.problems[0]}"); install → ${after.version} verified; approval.json removed`);
  });

  test('2c (1.1.6) Upgrade Baron Helper on All Servers: the outdated 1.12.1 helper is listed, one approval, one password → verified', async () => {
    const old = execFileSync('git', ['show', 'v1.1.4:helper/baron-helper.py'], { cwd: REPO, encoding: 'utf8' });
    vmsh('baron-test-docker', 'cat > /tmp/h1121', old);
    root('baron-test-docker', `install -o root -g root -m 0755 /tmp/h1121 ${HELPER} && rm -f /tmp/h1121`);
    const st = await api.helper.probe(sid);
    assert.equal(st.state, 'helper-outdated', st.problems.join('; '));
    assert.equal(st.version, '1.12.1');
    const plans: string[] = [];
    const show = api.docs.show.bind(api.docs);
    api.docs.show = async (t, text, lang) => (plans.push(text), show(t, text, lang));
    const p = new ScriptedPrompter([{ pickMany: 'all' }, true, 'upgrade', pw()]);
    api.setPrompter(p);
    const r = (await vscode.commands.executeCommand('baron.helper.upgradeAll')) as { upgraded: string[]; failed: unknown[] };
    api.docs.show = show;
    assert.equal(p.remaining, 0);
    assert.deepEqual(p.offered[0], ['VM Helper']);
    assert.deepEqual(r.upgraded, ['VM Helper']);
    assert.deepEqual(r.failed, []);
    assert.ok(plans.some((t) => t.includes(`**VM Helper**`) && t.includes(`1.12.1 → ${HELPER_VERSION}`)));
    const after = api.helper.get(sid)!;
    assert.equal(after.state, 'helper-verified', after.problems.join('; '));
    assert.equal(after.version, HELPER_VERSION);
    const again = new ScriptedPrompter([]);
    api.setPrompter(again);
    await vscode.commands.executeCommand('baron.helper.upgradeAll');
    assert.equal(again.asked.length, 0, 'nothing outdated → no prompts');
    assert.match(again.infos.join('\n'), /nothing to upgrade/);
    notes.push(`2c upgrade all: 1.12.1 (${st.state}) → ${after.version} verified; second run: "${again.infos[0]}"`);
  });

  test('3 every Phase 3 operation through the helper on real Docker (inventory, events, logs, actions, removal rules)', async () => {
    api.docker.forget(sid);
    await api.docker.refresh(sid);
    api.docker.startLive(sid);
    await until(() => api.docker.isLive(sid) && !!api.docker.get(sid)?.containers.some((c) => c.name === 'h-web'), 30_000, 'inventory via helper');
    root('baron-test-docker', 'docker stop -t 1 h-web >/dev/null');
    const ms = await until(() => api.docker.get(sid)!.containers.find((c) => c.name === 'h-web')!.state === 'exited', 20_000, 'live event via helper');
    root('baron-test-docker', 'docker start h-web >/dev/null');
    await until(() => api.docker.get(sid)!.containers.find((c) => c.name === 'h-web')!.state === 'running', 20_000, 'live start');

    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.container.restart', { serverId: sid, containerId: cid('h-web') });
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.container.stop', { serverId: sid, containerId: cid('h-web') });
    assert.equal(root('baron-test-docker', "docker inspect -f '{{.State.Status}}' h-web").trim(), 'exited');
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.container.start', { serverId: sid, containerId: cid('h-web') });
    assert.equal(root('baron-test-docker', "docker inspect -f '{{.State.Status}}' h-web").trim(), 'running');

    api.setPrompter(new ScriptedPrompter([]));
    const uri = (await vscode.commands.executeCommand('baron.container.logs', { serverId: sid, containerId: cid('h-web'), tail: '20', since: '', follow: true })) as vscode.Uri;
    await api.logs.waitForLines(uri, 25, 20_000);
    assert.match(api.logs.text(uri), /tick \d+/);
    await vscode.commands.executeCommand('baron.logs.stop', uri);
    await until(() => Number(root('baron-test-docker', 'pgrep -fc "[d]ocker logs" || true').trim()) === 0, 10_000, 'docker logs to exit');
    await until(() => Number(root('baron-test-docker', 'pgrep -fc "[b]aron-helper logs" || true').trim()) === 0, 10_000, 'helper logs to exit');
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    api.docker.stopLive(sid); // ends the live events stream → its audit record is written
    await until(() => Number(root('baron-test-docker', 'pgrep -fc "[b]aron-helper events" || true').trim()) === 0, 15_000, 'helper events to exit');
    api.docker.startLive(sid);

    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.container.remove', { serverId: sid, containerId: cid('h-web') });
    assert.equal((await api.audit.read()).pop()!.outcome, 'blocked', 'running container never removed');
    api.setPrompter(new ScriptedPrompter([true, 'h-old']));
    await vscode.commands.executeCommand('baron.container.remove', { serverId: sid, containerId: cid('h-old') });
    api.setPrompter(new ScriptedPrompter([true, 'h_vol']));
    await vscode.commands.executeCommand('baron.volume.remove', { serverId: sid, volumeName: 'h_vol' });
    api.setPrompter(new ScriptedPrompter([true, 'h_net']));
    await vscode.commands.executeCommand('baron.network.remove', { serverId: sid, networkId: api.docker.get(sid)!.networks.find((n) => n.name === 'h_net')!.id });
    const state = root('baron-test-docker', 'docker ps -a --format "{{.Names}}"; echo ---; docker volume ls -q; echo ---; docker network ls --format "{{.Name}}"');
    assert.doesNotMatch(state, /h-old|h_vol|h_net/);
    const verbs = serverAudit('baron-test-docker').filter((r) => r.result === 'ok').map((r) => r.verb);
    for (const v of ['inventory', 'events', 'logs', 'container-restart', 'container-stop', 'container-start', 'container-rm', 'volume-rm', 'network-rm']) {
      assert.ok(verbs.includes(v), `server audit has ${v}`);
    }
    const tail = (await api.audit.read()).slice(-8).map((e) => `${e.op}:${e.outcome}`);
    notes.push(`3 live event latency ${ms}ms; local audit tail: ${tail.join(', ')}; server audit verbs ok: ${[...new Set(verbs)].join(', ')}`);
  });

  test('4 container terminal through the helper: the shell really runs in the container', async () => {
    root('baron-test-docker', 'docker exec h-web rm -f /tmp/baron-ctr-ok');
    api.setPrompter(new ScriptedPrompter([true]));
    const t = (await vscode.commands.executeCommand('baron.container.shell', { serverId: sid, containerId: cid('h-web') })) as vscode.Terminal;
    const args = (t.creationOptions as vscode.TerminalOptions).shellArgs as string[];
    assert.equal(args[args.length - 1], `sudo -n ${HELPER} exec-shell ${cid('h-web')}`);
    await new Promise((r) => setTimeout(r, 3000));
    t.sendText('echo BARON_CTR_OK > /tmp/baron-ctr-ok; exit');
    await until(() => root('baron-test-docker', 'docker exec h-web cat /tmp/baron-ctr-ok 2>/dev/null || true').includes('BARON_CTR_OK'), 20_000, 'container shell command');
    assert.ok(serverAudit('baron-test-docker').some((r) => r.verb === 'exec-shell' && r.result === 'started'));
    notes.push('4 container shell via helper wrote /tmp/baron-ctr-ok inside h-web');
  });

  test('5 preflight and builder resolution read Docker only through the helper; registry lookups refuse metadata targets', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.runPreflight', sid);
    const r = api.preflight.get(sid)!;
    assert.equal(r.checks.find((c) => c.id === 'docker')!.status, 'pass');
    const b = await api.profiles.resolveBuilder(sid, undefined, undefined, true);
    assert.deepEqual(b.errors, []);
    const indep = root('baron-test-docker', 'docker buildx imagetools inspect docker.io/library/python:3.14-slim-trixie --format "{{.Manifest.Digest}}"').trim();
    assert.equal(b.baseImageDigest, indep);
    assert.equal(root('baron-test-docker', 'ls -A /etc/baron/docker-config | wc -l; ls -A /run/baron-helper/dockercfg 2>/dev/null | wc -l').trim(), '0\n0', 'no Docker config left anywhere');
    const blocked = ['169.254.169.254', 'metadata.google.internal', '0251.0376.0251.0376', '2852039166'].map((reg) => `${reg}→${hcall('baron-test-docker', ['imagetools-inspect', reg, 'python:3.14-slim-trixie']).rc}`);
    assert.ok(blocked.every((x) => /→6[45]$/.test(x)), blocked.join(', '));
    notes.push(`5 preflight docker=${r.checks.find((c) => c.id === 'docker')!.detail}; builder via helper ${b.baseImageDigest}; registry metadata targets refused (${blocked.join(', ')})`);
  });

  test('6 injection and abuse from the account\'s own shell: only the fixed operations exist; nothing else executed', async () => {
    const before = root('baron-test-docker', 'docker ps -a --format "{{.Names}} {{.State}}" | sort; docker volume ls -q | sort');
    const id = cid('h-web');
    const attempts: string[][] = [
      ['run', '--privileged', '-v', '/:/host', 'busybox'], ['exec', id, 'sh'], ['cp', `${id}:/etc/passwd`, '/tmp/x'], ['load'], ['tag', 'busybox', 'mariadb:11.8'],
      ['logs', `${id};id`, '10'], ['logs', id, '$(id)'], ['logs', id, '10', '--since', '`id`'], ['logs', id, '10', '--privileged'],
      ['container-stop', `${id}\nid`], ['container-stop', '--', id], ['container-stop', id.slice(0, 12)], ['volume-rm', '../../etc'],
      ['imagetools-inspect', 'docker.io/library;id', 'python:3.14-slim-trixie'], ['imagetools-inspect', 'docker.io/library', 'busybox:latest'],
      ['exec-shell', id, '--user', 'root'], ['exec-shell', id, 'sh', '-c', 'id'], ['audit-tail', '99999'], ['inventory', '--format', '{{.}}'], ['x'.repeat(5000)],
    ];
    const rcs = attempts.map((a) => hcall('baron-test-docker', a).rc);
    assert.ok(rcs.every((rc) => rc === 64), `exit codes: ${rcs.join(',')}`);
    const sudoDocker = asBaron('baron-test-docker', 'sudo -n /usr/bin/docker ps 2>&1');
    assert.notEqual(sudoDocker.rc, 0);
    const sudoEnv = asBaron('baron-test-docker', `sudo -n PYTHONPATH=/tmp ${HELPER} version 2>&1`);
    assert.notEqual(sudoEnv.rc, 0, 'cannot inject environment through sudo');
    const sudoShell = asBaron('baron-test-docker', 'sudo -n /bin/sh -c id 2>&1');
    assert.notEqual(sudoShell.rc, 0);
    const after = root('baron-test-docker', 'docker ps -a --format "{{.Names}} {{.State}}" | sort; docker volume ls -q | sort');
    assert.equal(after, before, 'nothing changed');
    const refused = serverAudit('baron-test-docker').slice(-attempts.length).filter((r) => r.result === 'refused').length;
    assert.ok(refused >= attempts.length - 1);
    notes.push(`6 ${attempts.length} abuse attempts → exit codes ${[...new Set(rcs)].join('/')}; sudo docker: "${sudoDocker.out.trim().split('\n').pop()}"; sudo env: "${sudoEnv.out.trim().split('\n').pop()}"; sudo sh: "${sudoShell.out.trim().split('\n').pop()}"`);
  });

  test('7 two developers (two SSH keys on baron, two separate connections): both manage directly — no registration, no sudo password, nobody displaced', async () => {
    // developer 2: own SSH key, added to baron's authorized_keys by an admin (as with Remote-SSH)
    const key2 = path.join(keyDir, 'dev2_ed25519');
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'developer-2', '-f', key2]);
    const pub2 = readFileSync(`${key2}.pub`, 'utf8').trim();
    root('baron-test-docker', `printf '%s\\n' ${shq(pub2)} >> /home/baron/.ssh/authorized_keys`);
    const dev2 = await addServer('VM Helper (developer 2)', process.env.BARON_VM_DOCKER_IP!, process.env.BARON_VM_DOCKER_FP!, key2);
    const p2 = new ScriptedPrompter([]);
    api.setPrompter(p2);
    await vscode.commands.executeCommand('baron.connect', dev2);
    const st2 = await api.helper.probe(dev2);
    assert.equal(st2.state, 'helper-verified', 'developer 2 sees a verified helper immediately');
    assert.equal(p2.asked.length, 0, 'no password, no registration step');
    await api.docker.refresh(dev2);
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.container.restart', { serverId: dev2, containerId: cid('h-web', dev2) });
    assert.equal((await api.audit.read()).pop()!.outcome, 'succeeded', 'developer 2 manages');
    // developer 1 is unaffected and keeps working, also concurrently with developer 2
    assert.equal((await api.helper.probe(sid)).state, 'helper-verified');
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.container.restart', { serverId: sid, containerId: cid('h-web') });
    assert.equal((await api.audit.read()).pop()!.outcome, 'succeeded', 'developer 1 still manages');
    const [a, b] = await Promise.all([api.docker.refresh(sid), api.docker.refresh(dev2)]);
    assert.ok(a.containers.length > 0 && b.containers.length > 0);
    notes.push('7 developer 2 (own key "developer-2"): verified at once, restart OK, no password/registration; developer 1 unaffected and still manages; concurrent reads from both OK');
    await api.connections.disconnect(dev2);
    await api.store.remove(dev2);
    root('baron-test-docker', `sed -i '/developer-2$/d' /home/baron/.ssh/authorized_keys`);
  });

  test('8 exec policy: privileged / docker.sock / host pid / rw host /etc → refused with the reason', async () => {
    root('baron-test-docker', [
      'docker run -d --name h-priv --privileged busybox:1.36 sleep 3600 >/dev/null',
      'docker run -d --name h-sock -v /var/run/docker.sock:/var/run/docker.sock busybox:1.36 sleep 3600 >/dev/null',
      'docker run -d --name h-pid --pid host busybox:1.36 sleep 3600 >/dev/null',
      'docker run -d --name h-etc -v /etc:/host-etc busybox:1.36 sleep 3600 >/dev/null',
    ].join(' && '));
    await until(async () => (await api.docker.refresh(sid)).containers.some((c) => c.name === 'h-etc'), 30_000, 'policy containers in the inventory');
    const reasons: string[] = [];
    for (const n of ['h-priv', 'h-sock', 'h-pid', 'h-etc']) {
      const r = hcall('baron-test-docker', ['exec-shell', cid(n)]);
      assert.equal(r.rc, 65, `${n}: ${r.out}`);
      assert.match(r.out, /exec policy/);
      reasons.push(`${n}: ${r.out.trim()}`);
    }
    notes.push(`8 exec policy:\n${reasons.join('\n')}`);
    root('baron-test-docker', 'docker rm -f h-priv h-sock h-pid h-etc >/dev/null');
  });

  test('9 tampering is detected (fail closed, never repaired automatically); the helper refuses to run; Install repairs it', async () => {
    const cases: [string, string, string][] = [
      ['helper writable by group', `chmod 0775 ${HELPER}`, `chmod 0755 ${HELPER}`],
      ['config replaced by a symlink', 'mv /etc/baron/helper.json /etc/baron/helper.json.real && ln -s /etc/baron/helper.json.real /etc/baron/helper.json', 'rm /etc/baron/helper.json && mv /etc/baron/helper.json.real /etc/baron/helper.json'],
      ['helper modified', `cp ${HELPER} /root/h.bak && echo '# x' >> ${HELPER}`, `cp /root/h.bak ${HELPER} && rm /root/h.bak && chmod 0755 ${HELPER}`],
      ['user re-added to docker group', 'usermod -aG docker baron', 'gpasswd -d baron docker >/dev/null'],
    ];
    const webId = cid('h-web');
    for (const [name, tamper, restore] of cases) {
      root('baron-test-docker', tamper);
      try {
        await api.connections.disconnect(sid);
        await api.connections.connect(sid);
        const st = await api.helper.probe(sid);
        assert.equal(st.state, 'helper-integrity-failed', name);
        const p = new ScriptedPrompter([]);
        api.setPrompter(p);
        await vscode.commands.executeCommand('baron.container.restart', { serverId: sid, containerId: webId });
        assert.equal(p.asked.length, 0, `${name}: refused before any prompt`);
        notes.push(`9 ${name}: ${st.problems.join('; ')}`);
      } finally {
        root('baron-test-docker', restore);
      }
    }
    root('baron-test-docker', `chmod 0775 ${HELPER}`);
    try {
      const r = hcall('baron-test-docker', ['version']);
      assert.equal(r.rc, 70, 'the helper itself refuses');
      notes.push(`9 helper run with mode 0775 → exit 70: ${r.out.trim()}`);
    } finally {
      root('baron-test-docker', `chmod 0755 ${HELPER}`);
    }
    root('baron-test-docker', 'printf x > /etc/baron/docker-config/config.json');
    const planted = hcall('baron-test-docker', ['inventory']);
    assert.equal(planted.rc, 70);
    assert.match(planted.out, /must stay empty/);
    notes.push(`9 planted /etc/baron/docker-config/config.json → exit 70: ${planted.out.trim()}`);
    // repair: Install (sudo password) rewrites Baron's files and recreates docker-config empty
    await api.connections.disconnect(sid);
    await api.connections.connect(sid);
    assert.equal((await api.helper.probe(sid)).state, 'helper-integrity-failed');
    api.setPrompter(new ScriptedPrompter([pw(), true, 'VM Helper']));
    await vscode.commands.executeCommand('baron.helper.install', sid);
    assert.equal(api.helper.get(sid)!.state, 'helper-verified');
    assert.equal(root('baron-test-docker', 'ls -A /etc/baron/docker-config | wc -l').trim(), '0');
  });

  test('10 no secrets: Env values and the sudo password stay out of every output and log', async () => {
    const inv = (await api.connections.run(sid, api.testing!.catalog.get('helper.inventory')!, [])).stdout;
    assert.ok(inv.includes('DB_PASSWORD') && !inv.includes(ENV_SECRET), 'Env values redacted by the helper');
    const local = await fs.readFile(api.audit.path, 'utf8');
    const server = root('baron-test-docker', 'cat /var/log/baron/helper.jsonl; grep -h COMMAND= /var/log/auth.log | tail -50');
    for (const s of [pw(), ENV_SECRET]) {
      assert.ok(!local.includes(s) && !server.includes(s));
    }
    notes.push(`10 local audit ${local.split('\n').length - 1} entries, server audit ${serverAudit('baron-test-docker').length} records: no sudo password or Env value`);
  });

  test('11 removal: rule first, files gone, audit kept, groups unchanged → no Docker access (none)', async () => {
    api.docker.stopLive(sid);
    api.setPrompter(new ScriptedPrompter([pw(), true, 'VM Helper']));
    await vscode.commands.executeCommand('baron.helper.remove', sid);
    const out = root('baron-test-docker', `ls ${HELPER} /etc/sudoers.d/baron-helper /etc/baron/helper.json 2>&1; ls /var/log/baron; ls -d /run/baron-helper 2>&1; id -nG baron`);
    notes.push(`11 after removal:\n${out}`);
    assert.match(out, /No such file[\s\S]*No such file[\s\S]*No such file/);
    assert.match(out, /helper\.jsonl/);
    assert.doesNotMatch(out.split('\n').pop()!, /docker/);
    assert.doesNotMatch(sudoRules('baron-test-docker', 'baron'), /baron-helper/);
    assert.equal(api.helper.get(sid)!.state, 'none');
  });

  test('12 nothing left behind (self-excluding probes)', async () => {
    await api.connections.disconnectAll();
    await new Promise((r) => setTimeout(r, 1500));
    const l = leftovers('baron-test-docker');
    const established = execFileSync('ss', ['-Htn', 'state', 'established', 'dst', `${process.env.BARON_VM_DOCKER_IP}:22`]).toString().split('\n').filter((x) => x.trim()).length;
    notes.push(`12 leftovers (all 0): ${JSON.stringify({ ...l, localConnections: established })}`);
    assert.deepEqual({ ...l, localConnections: established }, { helpers: 0, dockerStreams: 0, tmp: 0, jobs: 0, localConnections: 0 });
  });

  // ---------------------------------------------------------------- Ubuntu 22.04 compatibility

  const has2204 = !!process.env.BARON_VM_2204_IP;
  (has2204 ? test : test.skip)('13 Ubuntu 22.04: legacy read-only, helper install, Python 3.10 helper tests, real Docker via helper, removal, leftovers', async () => {
    const vm: Vm = 'baron-test-2204';
    const facts = vmsh(vm, 'lsb_release -ds; python3 --version; docker version --format "{{.Server.Version}}"; sudo --version | head -1');
    notes.push(`13 22.04 facts:\n${facts}`);
    root(vm, 'docker rm -f c-web >/dev/null 2>&1; docker run -d --name c-web busybox:1.36 sh -c "while true; do echo compat; sleep 0.5; done" >/dev/null');
    id2204 = await addServer('VM 2204', process.env.BARON_VM_2204_IP!, process.env.BARON_VM_2204_FP!);
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.connect', id2204);
    assert.equal((await api.helper.probe(id2204)).state, 'legacy-group');

    // the helper's own unit tests, unprivileged, on the host Python of 22.04
    const tmp = vmsh(vm, 'mktemp -d /tmp/baron-helper-tests.XXXXXX').trim();
    for (const f of ['helper/baron-helper.py', 'test/helper/test_baron_helper.py', 'test/helper/fake_docker.py', 'test/helper/fake_ssh.py']) {
      vmsh(vm, `mkdir -p ${tmp}/${path.dirname(f)} && cat > ${tmp}/${f}`, readFileSync(path.resolve(REPO, f), 'utf8'));
    }
    // the whole helper suite (106 tests since 0.12.0, ~20 min on a small VM)
    const ut = asBaron(vm, `cd ${tmp} && python3 -m unittest discover -s test/helper 2>&1 | tail -4`, '', 2_700_000);
    vmsh(vm, `rm -rf ${tmp}`);
    notes.push(`13 helper unit tests on 22.04 host Python:\n${ut.out.trim()}`);
    assert.match(ut.out, /\nOK\s*$/);

    api.setPrompter(new ScriptedPrompter([pw(), true, 'VM 2204']));
    await vscode.commands.executeCommand('baron.helper.install', id2204);
    assert.equal(api.helper.get(id2204)!.state, 'helper-verified');
    const inv = await api.docker.refresh(id2204);
    const c = inv.containers.find((x) => x.name === 'c-web')!;
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.container.stop', { serverId: id2204, containerId: c.id });
    assert.equal(root(vm, "docker inspect -f '{{.State.Status}}' c-web").trim(), 'exited');
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.container.start', { serverId: id2204, containerId: c.id });
    let logText = '';
    await api.connections.run(id2204, api.testing!.catalog.get('helper.logs')!, [c.id, '5', '', '0'], { onStdout: (chunk) => (logText += chunk) });
    assert.match(logText, /compat/);
    assert.match(asBaron(vm, 'docker ps 2>&1').out, /permission denied/i);
    assert.equal(hcall(vm, ['run', '--privileged', 'busybox']).rc, 64);
    api.setPrompter(new ScriptedPrompter([pw(), true, 'VM 2204']));
    await vscode.commands.executeCommand('baron.helper.remove', id2204);
    root(vm, 'docker rm -f c-web >/dev/null');
    await api.connections.disconnect(id2204);
    await new Promise((r) => setTimeout(r, 1500));
    const l = leftovers(vm);
    notes.push(`13 22.04: install/verify/stop/start/logs via helper OK; direct docker denied; removal OK; leftovers ${JSON.stringify(l)}`);
    assert.deepEqual(l, { helpers: 0, dockerStreams: 0, tmp: 0, jobs: 0 });
  });
});
