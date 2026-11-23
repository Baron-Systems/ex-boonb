import * as assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import { authLine, keyVerifier, newApprovalKey, newRequestId, parseChallenge } from '../../src/helper/protocol';
import { sudoersFor } from '../../src/helper/scripts';
import { ScriptedPrompter } from './scripted';

/**
 * Phase 4d.0 on REAL VMs (opt-in: npm run test:vm4d0; reset VMs first). Only the disposable test VMs are contacted.
 *  - baron-test-docker (Ubuntu 24.04, account initially in the docker group = legacy): read-only, helper install,
 *    every Phase 3 operation through the helper on real Docker, injection, approvals (incl. concurrency and expiry),
 *    exec policy, tampering, key rotation/revocation/reset, removal, leftovers.
 *  - baron-test-2204 (Ubuntu 22.04, host Python 3.10), when present: OS/Docker compatibility of the same helper.
 * The admin channel (`vmsh`/`root`) is independent of Baron and is used for fixtures and out-of-band verification.
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-frappe-manager';
const SCRIPT = path.resolve(__dirname, '../../../test/vm/baron-vms.sh');
const HELPER = '/opt/baron/bin/baron-helper';
const ENV_SECRET = 'EnvSecret-Must-Not-Leave-7c1';
type Vm = 'baron-test-docker' | 'baron-test-2204';

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
function vmsh(vm: Vm, cmd: string, input?: string): string {
  return execFileSync(SCRIPT, ['ssh', vm, cmd], { input, encoding: 'utf8', timeout: 600_000 });
}
/** Run as the Baron account; returns stdout and the exit code (never throws on a non-zero exit). */
function asBaron(vm: Vm, cmd: string, input = ''): { out: string; rc: number } {
  const o = vmsh(vm, `${cmd}; echo "@@RC=$?"`, input);
  const m = /@@RC=(\d+)\s*$/.exec(o);
  return { out: o.replace(/@@RC=\d+\s*$/, ''), rc: m ? Number(m[1]) : -1 };
}
function asBaronAsync(vm: Vm, cmd: string, input: string): Promise<number> {
  return new Promise((resolve) => {
    const p = execFile(SCRIPT, ['ssh', vm, `${cmd}; echo "@@RC=$?"`], { encoding: 'utf8', timeout: 120_000 }, (_e, out) => resolve(Number(/@@RC=(\d+)/.exec(out ?? '')?.[1] ?? -1)));
    p.stdin?.end(input);
  });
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

(VM ? suite : suite.skip)('Phase 4d.0 on REAL VMs: baron-helper', function () {
  this.timeout(2_400_000);
  let api: BaronApi;
  let sid = '';
  const notes: string[] = [];
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const root = (vm: Vm, cmd: string) => vmsh(vm, `echo '${pw()}' | sudo -S -p '' bash -c ${shq(cmd)}`);
  const cid = (name: string) => api.docker.get(sid)!.containers.find((c) => c.name === name)!.id;
  const hcall = (vm: Vm, args: string[], input = '') => asBaron(vm, `sudo -n ${HELPER} ${args.map(shq).join(' ')}`, input);
  const serverAudit = (vm: Vm) => root(vm, 'cat /var/log/baron/helper.jsonl 2>/dev/null || true').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l) as Record<string, unknown>);
  const storedKey = async (id: string) => JSON.parse((await api.secrets.get(id, 'approvalKey'))!) as { kid: string; key: string; helperServerId: string };
  /** Signed stdin line for a direct helper call (as an attacker WITH the key would craft it). */
  const signed = async (vm: Vm, verb: string, args: string[], flags: Record<string, string> = {}, over: { key?: string; kid?: string; serverId?: string; expDelta?: number } = {}) => {
    const k = await storedKey(sid);
    const ch = parseChallenge(hcall(vm, ['challenge']).out);
    return authLine({ key: { kid: over.kid ?? k.kid, key: over.key ?? k.key }, serverId: over.serverId ?? k.helperServerId, verb, args, flags, req: newRequestId(), nonce: ch.nonce, exp: ch.exp + (over.expDelta ?? 0) });
  };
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
    const s = await api.store.add({
      name: 'VM Helper', host: process.env.BARON_VM_DOCKER_IP!, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!,
      useAgent: false, environment: 'test', testTarget: true, tags: ['vm'],
    });
    sid = s.id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, process.env.BARON_VM_DOCKER_FP!]));
    await vscode.commands.executeCommand('baron.verifyHostKey', sid);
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
    const before = (await api.audit.read()).length;
    const p = new ScriptedPrompter([]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.container.stop', { serverId: sid, containerId: cid('h-web') });
    await vscode.commands.executeCommand('baron.volume.remove', { serverId: sid, volumeName: 'h_vol' });
    await vscode.commands.executeCommand('baron.container.shell', { serverId: sid, containerId: cid('h-web') });
    assert.equal(p.asked.length, 0);
    assert.equal((await api.audit.read()).length, before);
    assert.match(root('baron-test-docker', "docker inspect -f '{{.State.Status}}' h-web; docker volume ls -q"), /running[\s\S]*h_vol/);
    const [server] = api.tree.getChildren();
    const overview = api.tree.getChildren(api.tree.getChildren(server)[0]);
    const access = overview.map((n) => n.toTreeItem()).find((i) => i.label === 'Docker access')!;
    notes.push(`1 legacy: state ${st.state}; tree shows "${access.description}"; 3 change attempts → 0 prompts, 0 audit entries, nothing changed`);
    assert.match(String(access.description), /READ-ONLY/);
  });

  test('2 install: plan, sudo password once, exact files/modes, visudo-validated rule, docker group removed, key only in SecretStorage', async () => {
    const plans: string[] = [];
    const show = api.docs.show.bind(api.docs);
    api.docs.show = async (t, text, lang) => (plans.push(text), show(t, text, lang));
    const p = new ScriptedPrompter([pw(), true, 'VM Helper']);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.helper.install', sid);
    api.docs.show = show;
    assert.equal(p.remaining, 0);
    assert.ok(plans.some((t) => t.includes('baron ALL=(root) NOPASSWD: /opt/baron/bin/baron-helper') && t.includes('visudo -cf')));
    const st = api.helper.get(sid)!;
    assert.equal(st.state, 'helper-verified', st.problems.join('; '));
    assert.equal(st.keyOk, true);
    const files = root('baron-test-docker', `stat -c '%n %U:%G %a' ${HELPER} /etc/baron /etc/baron/helper.json /etc/baron/approval.json /etc/baron/docker-config /etc/sudoers.d/baron-helper /var/log/baron; cat /etc/sudoers.d/baron-helper; visudo -c >/dev/null && echo VISUDO_OK`);
    notes.push(`2 files on the server:\n${files}`);
    for (const l of [`${HELPER} root:root 755`, '/etc/baron/helper.json root:root 644', '/etc/baron/approval.json root:root 600', '/etc/baron/docker-config root:root 700', '/etc/sudoers.d/baron-helper root:root 440', '/var/log/baron root:root 700']) {
      assert.ok(files.includes(l), l);
    }
    assert.ok(files.includes(sudoersFor('baron').trim()), 'exact sudoers content');
    assert.match(files, /VISUDO_OK/);
    const groups = vmsh('baron-test-docker', 'id -nG');
    assert.doesNotMatch(groups, /\bdocker\b/, 'removed from the docker group (new login)');
    const direct = asBaron('baron-test-docker', 'docker ps 2>&1');
    assert.notEqual(direct.rc, 0);
    assert.match(direct.out, /permission denied/i, 'no direct Docker access');
    const sudoL = vmsh('baron-test-docker', 'sudo -n -l 2>&1');
    assert.match(sudoL, /\(root\) NOPASSWD: \/opt\/baron\/bin\/baron-helper/);
    assert.equal((sudoL.match(/NOPASSWD/g) ?? []).length, 1, 'exactly one passwordless rule');
    const k = await storedKey(sid);
    const etc = root('baron-test-docker', 'cat /etc/baron/*.json; grep -rl . /etc/baron /opt/baron/bin 2>/dev/null | xargs cat 2>/dev/null | head -c 2000000');
    assert.ok(!etc.includes(k.key), 'the approval key is not on the server');
    assert.ok(root('baron-test-docker', 'cat /etc/baron/approval.json').includes(keyVerifier(k.helperServerId, k.key)), 'only its one-way verifier');
    notes.push(`2 groups after install: ${groups.trim()}; direct "docker ps": ${direct.out.trim().split('\n').pop()}; sudo -n -l:\n${sudoL}`);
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
    for (const v of ['inventory', 'events', 'logs', 'container-restart', 'container-stop', 'container-start', 'container-rm', 'volume-rm', 'network-rm', 'challenge']) {
      assert.ok(verbs.includes(v), `server audit has ${v}`);
    }
    const tail = (await api.audit.read()).slice(-8).map((e) => `${e.op}:${e.outcome}`);
    notes.push(`3 live event latency ${ms}ms; local audit tail: ${tail.join(', ')}; server audit verbs ok: ${[...new Set(verbs)].join(', ')}`);
  });

  test('4 container terminal: signed exec-authorize + one-time ticket; the shell really runs in the container', async () => {
    root('baron-test-docker', 'docker exec h-web rm -f /tmp/baron-ctr-ok');
    api.setPrompter(new ScriptedPrompter([true]));
    const t = (await vscode.commands.executeCommand('baron.container.shell', { serverId: sid, containerId: cid('h-web') })) as vscode.Terminal;
    const args = (t.creationOptions as vscode.TerminalOptions).shellArgs as string[];
    assert.match(args[args.length - 1], new RegExp(`^sudo -n ${HELPER} exec-shell ${cid('h-web')} [0-9a-f]{32}$`));
    await new Promise((r) => setTimeout(r, 3000));
    t.sendText('echo BARON_CTR_OK > /tmp/baron-ctr-ok; exit');
    await until(() => root('baron-test-docker', 'docker exec h-web cat /tmp/baron-ctr-ok 2>/dev/null || true').includes('BARON_CTR_OK'), 20_000, 'container shell command');
    const a = serverAudit('baron-test-docker');
    assert.ok(a.some((r) => r.verb === 'exec-authorize' && r.result === 'ok' && r.approval === 'valid'));
    assert.ok(a.some((r) => r.verb === 'exec-shell' && r.result === 'started'));
    const ticket = args[args.length - 1].split(' ').pop()!;
    assert.ok(!JSON.stringify(a).includes(ticket), 'ticket not in the server audit');
    const replay = hcall('baron-test-docker', ['exec-shell', cid('h-web'), ticket]);
    assert.equal(replay.rc, 66, 'ticket is single-use');
    notes.push('4 container shell via helper wrote /tmp/baron-ctr-ok inside h-web; ticket replay → 66');
  });

  test('5 preflight and builder resolution read Docker only through the helper', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.runPreflight', sid);
    const r = api.preflight.get(sid)!;
    assert.equal(r.checks.find((c) => c.id === 'docker')!.status, 'pass');
    const b = await api.profiles.resolveBuilder(sid, undefined, undefined, true);
    assert.deepEqual(b.errors, []);
    const indep = root('baron-test-docker', 'docker buildx imagetools inspect docker.io/library/python:3.14-slim-trixie --format "{{.Manifest.Digest}}"').trim();
    assert.equal(b.baseImageDigest, indep);
    notes.push(`5 preflight docker=${r.checks.find((c) => c.id === 'docker')!.detail}; builder via helper ${b.baseImageDigest}`);
  });

  test('6 injection and abuse from the account\'s own shell: refused, audited, nothing executed', async () => {
    const before = root('baron-test-docker', 'docker ps -a --format "{{.Names}} {{.State}}" | sort; docker volume ls -q | sort');
    const id = cid('h-web');
    const attempts: string[][] = [
      ['run', '--privileged', '-v', '/:/host', 'busybox'], ['exec', id, 'sh'], ['cp', `${id}:/etc/passwd`, '/tmp/x'], ['load'], ['tag', 'busybox', 'mariadb:11.8'],
      ['logs', `${id};id`, '10'], ['logs', id, '$(id)'], ['logs', id, '10', '--since', '`id`'], ['logs', id, '10', '--privileged'],
      ['container-stop', `${id}\nid`], ['container-stop', '--', id], ['container-stop', id.slice(0, 12)], ['volume-rm', '../../etc'],
      ['imagetools-inspect', 'docker.io/library;id', 'python:3.14-slim-trixie'], ['imagetools-inspect', 'docker.io/library', 'busybox:latest'],
      ['exec-authorize', id, '--user', 'root'], ['audit-tail', '99999'], ['inventory', '--format', '{{.}}'], ['x'.repeat(5000)],
    ];
    const rcs = attempts.map((a) => hcall('baron-test-docker', a).rc);
    assert.ok(rcs.every((rc) => rc === 64 || rc === 66), `exit codes: ${rcs.join(',')}`);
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

  test('7 signed approvals: bound to server/verb/args, single-use (incl. 8 concurrent replays), time-limited', async () => {
    const id = cid('h-web');
    const k = await storedKey(sid);
    const R = (args: string[], input: string) => hcall('baron-test-docker', args, input).rc;
    assert.equal(R(['container-restart', id], ''), 66, 'missing approval');
    assert.equal(R(['container-restart', id], await signed('baron-test-docker', 'container-restart', [id], {}, { key: Buffer.alloc(32, 7).toString('base64') })), 66, 'SSH key alone / wrong key');
    assert.equal(R(['container-stop', id], await signed('baron-test-docker', 'container-restart', [id])), 66, 'other verb');
    assert.equal(R(['container-restart', cid('h-web').replace(/.$/, (c) => (c === 'a' ? 'b' : 'a'))], await signed('baron-test-docker', 'container-restart', [id])), 66, 'other args');
    assert.equal(R(['container-restart', id], await signed('baron-test-docker', 'container-restart', [id], {}, { serverId: '00000000-0000-4000-8000-000000000000' })), 66, 'other server');
    assert.equal(R(['container-restart', id], await signed('baron-test-docker', 'container-restart', [id], {}, { expDelta: 60 })), 66, 'expiry beyond the challenge');
    const line = await signed('baron-test-docker', 'container-restart', [id]);
    const results = await Promise.all(Array.from({ length: 8 }, () => asBaronAsync('baron-test-docker', `sudo -n ${HELPER} container-restart ${id}`, line)));
    assert.equal(results.filter((r) => r === 0).length, 1, `exactly one wins: ${results.join(',')}`);
    assert.equal(results.filter((r) => r === 66).length, 7);
    const stale = await signed('baron-test-docker', 'container-restart', [id]);
    notes.push('7 waiting 125 s for a challenge to expire…');
    await new Promise((r) => setTimeout(r, 125_000));
    assert.equal(R(['container-restart', id], stale), 66, 'expired');
    const codes = serverAudit('baron-test-docker').filter((r) => r.verb === 'container-restart' && r.result === 'refused').map((r) => r.code);
    notes.push(`7 refusal codes: ${[...new Set(codes)].join(', ')}; concurrent: ${results.join(',')}`);
    for (const c of ['approval-missing', 'approval-invalid', 'approval-replayed', 'approval-expired']) {
      assert.ok(codes.includes(c), c);
    }
    assert.ok(!JSON.stringify(serverAudit('baron-test-docker')).includes(k.key));
  });

  test('8 exec policy: privileged / docker.sock / host pid / rw host /etc → refused with the reason; normal → allowed', async () => {
    root('baron-test-docker', [
      'docker run -d --name h-priv --privileged busybox:1.36 sleep 3600 >/dev/null',
      'docker run -d --name h-sock -v /var/run/docker.sock:/var/run/docker.sock busybox:1.36 sleep 3600 >/dev/null',
      'docker run -d --name h-pid --pid host busybox:1.36 sleep 3600 >/dev/null',
      'docker run -d --name h-etc -v /etc:/host-etc busybox:1.36 sleep 3600 >/dev/null',
    ].join(' && '));
    await api.docker.refresh(sid);
    const { catalog, mintApproval } = api.testing!;
    const op = catalog.get('helper.exec-authorize')!;
    const reasons: string[] = [];
    for (const n of ['h-priv', 'h-sock', 'h-pid', 'h-etc']) {
      const args = [cid(n), ''];
      await assert.rejects(api.helper.execTicket(sid, op, args, mintApproval(op, sid, args)), (e: Error) => (reasons.push(`${n}: ${e.message}`), /exec policy/.test(e.message)));
    }
    const ok = await api.helper.execTicket(sid, op, [cid('h-web'), ''], mintApproval(op, sid, [cid('h-web'), '']));
    assert.match(ok, /^[0-9a-f]{32}$/);
    notes.push(`8 exec policy:\n${reasons.join('\n')}`);
    root('baron-test-docker', 'docker rm -f h-priv h-sock h-pid h-etc >/dev/null');
  });

  test('9 tampering is detected (fail closed, never repaired automatically); the helper refuses to run', async () => {
    const cases: [string, string, string][] = [
      ['helper writable by group', `chmod 0775 ${HELPER}`, `chmod 0755 ${HELPER}`],
      ['config replaced by a symlink', 'mv /etc/baron/helper.json /etc/baron/helper.json.real && ln -s /etc/baron/helper.json.real /etc/baron/helper.json', 'rm /etc/baron/helper.json && mv /etc/baron/helper.json.real /etc/baron/helper.json'],
      ['helper modified', `cp ${HELPER} /root/h.bak && echo '# x' >> ${HELPER}`, `cp /root/h.bak ${HELPER} && rm /root/h.bak && chmod 0755 ${HELPER}`],
      ['user re-added to docker group', 'usermod -aG docker baron', 'gpasswd -d baron docker >/dev/null'],
    ];
    const webId = cid('h-web'); // read before tampering: a failed check may leave no Docker read path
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
    await api.connections.disconnect(sid);
    await api.connections.connect(sid);
    assert.equal((await api.helper.probe(sid)).state, 'helper-verified', 'verified again after the admin restored it');
  });

  test('10 no secrets: Env values, approval key, tokens and the sudo password stay out of every output and log', async () => {
    const inv = (await api.connections.run(sid, api.testing!.catalog.get('helper.inventory')!, [])).stdout;
    assert.ok(inv.includes('DB_PASSWORD') && !inv.includes(ENV_SECRET), 'Env values redacted by the helper');
    const k = await storedKey(sid);
    const local = await fs.readFile(api.audit.path, 'utf8');
    const server = root('baron-test-docker', 'cat /var/log/baron/helper.jsonl; grep -h COMMAND= /var/log/auth.log | tail -50');
    for (const s of [k.key, pw(), ENV_SECRET]) {
      assert.ok(!local.includes(s) && !server.includes(s));
    }
    assert.doesNotMatch(server, /v1\.[0-9a-f]{8}\.[A-Za-z0-9_-]{22}\./, 'no tokens');
    notes.push(`10 local audit ${local.split('\n').length - 1} entries, server audit ${serverAudit('baron-test-docker').length} records: no key, token, sudo password or Env value`);
  });

  test('11 key rotation, revocation and reset', async () => {
    await api.docker.refresh(sid); // the cache may be empty after the tampering checks (no read path while tampered)
    const old = await storedKey(sid);
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.helper.rotateKey', sid);
    const now = await storedKey(sid);
    assert.notEqual(now.kid, old.kid);
    const id = cid('h-web');
    assert.equal(hcall('baron-test-docker', ['container-restart', id], await signed('baron-test-docker', 'container-restart', [id], {}, { key: old.key, kid: old.kid })).rc, 66, 'old key dead');
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.container.restart', { serverId: sid, containerId: id });
    assert.equal((await api.audit.read()).pop()!.outcome, 'succeeded', 'new key works');

    api.setPrompter(new ScriptedPrompter([true, 'VM Helper']));
    await vscode.commands.executeCommand('baron.helper.revokeKey', sid);
    assert.equal(await api.secrets.get(sid, 'approvalKey'), undefined);
    assert.match(root('baron-test-docker', 'ls /etc/baron'), /^(?![\s\S]*approval\.json)/);
    const p = new ScriptedPrompter([]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.container.restart', { serverId: sid, containerId: id });
    assert.equal(p.asked.length, 0, 'read-only after revocation');
    assert.ok((await api.docker.refresh(sid)).containers.length > 0, 'reads keep working');
    const forged = newApprovalKey();
    assert.equal(hcall('baron-test-docker', ['container-restart', id], await signed('baron-test-docker', 'container-restart', [id], {}, { key: forged.key, kid: forged.kid }).catch(() => '')).rc, 66);

    api.setPrompter(new ScriptedPrompter([pw(), true, 'VM Helper']));
    await vscode.commands.executeCommand('baron.helper.resetKey', sid);
    assert.equal(api.helper.get(sid)!.keyOk, true);
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.container.restart', { serverId: sid, containerId: id });
    assert.equal((await api.audit.read()).pop()!.outcome, 'succeeded');
    notes.push(`11 rotate ${old.kid} → ${now.kid} (old key refused); revoke → read-only; reset (sudo password) → ${(await storedKey(sid)).kid} works`);
  });

  test('12 removal: rule first, files gone, audit kept, groups unchanged → no Docker access (none)', async () => {
    api.docker.stopLive(sid);
    api.setPrompter(new ScriptedPrompter([pw(), true, 'VM Helper']));
    await vscode.commands.executeCommand('baron.helper.remove', sid);
    const out = root('baron-test-docker', `ls ${HELPER} /etc/sudoers.d/baron-helper /etc/baron/helper.json 2>&1; ls /var/log/baron; ls -d /run/baron-helper 2>&1; id -nG baron`);
    notes.push(`12 after removal:\n${out}`);
    assert.match(out, /No such file[\s\S]*No such file[\s\S]*No such file/);
    assert.match(out, /helper\.jsonl/);
    assert.doesNotMatch(out.split('\n').pop()!, /docker/);
    assert.doesNotMatch(vmsh('baron-test-docker', 'sudo -n -l 2>&1 || true'), /baron-helper/);
    assert.equal(api.helper.get(sid)!.state, 'none');
    assert.equal(await api.secrets.get(sid, 'approvalKey'), undefined);
  });

  test('13 nothing left behind (self-excluding probes)', async () => {
    await api.connections.disconnectAll();
    await new Promise((r) => setTimeout(r, 1500));
    const l = leftovers('baron-test-docker');
    const established = execFileSync('ss', ['-Htn', 'state', 'established', 'dst', `${process.env.BARON_VM_DOCKER_IP}:22`]).toString().split('\n').filter((x) => x.trim()).length;
    notes.push(`13 leftovers (all 0): ${JSON.stringify({ ...l, localConnections: established })}`);
    assert.deepEqual({ ...l, localConnections: established }, { helpers: 0, dockerStreams: 0, tmp: 0, jobs: 0, localConnections: 0 });
  });

  // ---------------------------------------------------------------- Ubuntu 22.04 compatibility

  const has2204 = !!process.env.BARON_VM_2204_IP;
  let id2204 = '';
  (has2204 ? test : test.skip)('14 Ubuntu 22.04: legacy read-only, helper install, Python 3.10 helper tests, real Docker via helper, removal, leftovers', async () => {
    const vm: Vm = 'baron-test-2204';
    const facts = vmsh(vm, 'lsb_release -ds; python3 --version; docker version --format "{{.Server.Version}}"; sudo --version | head -1');
    notes.push(`14 22.04 facts:\n${facts}`);
    root(vm, 'docker rm -f c-web >/dev/null 2>&1; docker run -d --name c-web busybox:1.36 sh -c "while true; do echo compat; sleep 0.5; done" >/dev/null');
    const s = await api.store.add({ name: 'VM 2204', host: process.env.BARON_VM_2204_IP!, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!, useAgent: false, environment: 'test', testTarget: true, tags: ['vm'] });
    id2204 = s.id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, process.env.BARON_VM_2204_FP!]));
    await vscode.commands.executeCommand('baron.verifyHostKey', id2204);
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.connect', id2204);
    assert.equal((await api.helper.probe(id2204)).state, 'legacy-group');

    // the helper's own unit tests, unprivileged, on the host Python of 22.04
    const tmp = vmsh(vm, 'mktemp -d /tmp/baron-helper-tests.XXXXXX').trim();
    for (const f of ['helper/baron-helper.py', 'test/helper/test_baron_helper.py', 'test/helper/fake_docker.py']) {
      vmsh(vm, `mkdir -p ${tmp}/${path.dirname(f)} && cat > ${tmp}/${f}`, readFileSync(path.resolve(__dirname, '../../..', f), 'utf8'));
    }
    const ut = asBaron(vm, `cd ${tmp} && python3 -m unittest discover -s test/helper 2>&1 | tail -4`);
    vmsh(vm, `rm -rf ${tmp}`);
    notes.push(`14 helper unit tests on 22.04 host Python:\n${ut.out.trim()}`);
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
    notes.push(`14 22.04: install/verify/stop/start/logs via helper OK; direct docker denied; removal OK; leftovers ${JSON.stringify(l)}`);
    assert.deepEqual(l, { helpers: 0, dockerStreams: 0, tmp: 0, jobs: 0 });
  });
});
