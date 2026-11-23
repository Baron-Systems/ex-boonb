import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import type { BaronNode } from '../../src/ui/tree/nodes';
import { ScriptedPrompter } from './scripted';

/**
 * REAL-VM validation (opt-in: `npm run test:vm`, needs test/vm/baron-vms.sh create).
 *   Part A — baron-test-docker: real Docker Engine + Compose (installed independently from Docker's repo).
 *   Part B — baron-test-clean: Baron's "Install Docker" flow end to end, incl. sudo, SSH drop, verification, then the
 *            explicit Baron Helper install (Phase 4d.0: the account is never added to the docker group).
 * Phase 4d.0: A2/A3 run in legacy mode (docker group, read-only); A3b installs Baron Helper, after which every Docker
 * operation (A4–A10, C1–C2) goes through it. Out-of-band Docker commands of the admin channel run as root.
 *   Part C — security checks against the real VMs.
 * Only the two disposable test VMs are contacted. The admin helper (`vmsh`) is the out-of-band channel used to build
 * fixtures and to check server state independently of Baron.
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-frappe-manager';
const SCRIPT = path.resolve(__dirname, '../../../test/vm/baron-vms.sh');
const env = (k: string) => {
  const v = process.env[k];
  if (!v) {
    throw new Error(`missing ${k} (run: npm run test:vm)`);
  }
  return v;
};
const SECRET_IN_LOGS = 'hunter2-secret-from-logs';
const MARIADB_ROOT_PW = 'RootPw-Should-Never-Appear-9f3';

/** Out-of-band admin channel to a test VM (independent of Baron). */
function vmsh(vm: 'baron-test-docker' | 'baron-test-clean', cmd: string, input?: string): string {
  return execFileSync(SCRIPT, ['ssh', vm, cmd], { input, encoding: 'utf8', timeout: 600_000 });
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

const FIXTURE = String.raw`set -e
cd "$HOME"
docker network inspect shared_db >/dev/null 2>&1 || docker network create shared_db
docker network inspect unused_net >/dev/null 2>&1 || docker network create unused_net
docker volume inspect orphan_vol >/dev/null 2>&1 || docker volume create orphan_vol
mkdir -p fixture && cd fixture
cat > infra.yml <<'EOF'
name: infra
services:
  db:
    image: mariadb:11.4
    container_name: infra-db
    environment: { MARIADB_ROOT_PASSWORD: "${MARIADB_ROOT_PW}" }
    volumes: [dbdata:/var/lib/mysql]
    networks: [shared_db]
    restart: unless-stopped
volumes: { dbdata: { name: dbdata } }
networks: { shared_db: { external: true } }
EOF
cat > site-a.yml <<'EOF'
name: site-a
services:
  web:
    image: nginx:1.27-alpine
    container_name: site-a-web
    networks: [shared_db, site_a]
    restart: unless-stopped
networks: { shared_db: { external: true }, site_a: {} }
EOF
cat > site-b.yml <<'EOF'
name: site-b
services:
  worker:
    image: busybox:1.36
    container_name: site-b-worker
    command: ["sh", "-c", "i=0; while true; do i=$$((i+1)); echo \"worker tick $$i db_password=${SECRET_IN_LOGS}\"; sleep 0.3; done"]
    networks: [shared_db]
    restart: unless-stopped
networks: { shared_db: { external: true } }
EOF
docker compose -f infra.yml up -d --quiet-pull
docker compose -f site-a.yml up -d --quiet-pull
docker compose -f site-b.yml up -d --quiet-pull
docker rm -f old-tool >/dev/null 2>&1 || true
docker run --name old-tool busybox:1.36 true
docker pull -q hello-world:latest >/dev/null
docker ps -a --format '{{.Names}} {{.State}}'
`;

(VM ? suite : suite.skip)('REAL VM validation (Ubuntu 24.04 + real Docker)', function () {
  this.timeout(900_000);
  let api: BaronApi;
  let dockerId = '';
  let cleanId = '';
  const labels = (nodes: BaronNode[]) => nodes.map((n) => String(n.toTreeItem().label));
  const sudoPw = () => readFileSync(env('BARON_VM_SUDO_PASSWORD_FILE'), 'utf8').trim();
  const cid = (name: string) => api.docker.get(dockerId)!.containers.find((c) => c.name === name)!.id;
  /** Admin channel as root (the Baron account has no direct Docker access once the helper is installed). */
  const rootsh = (vm: 'baron-test-docker' | 'baron-test-clean', cmd: string) => vmsh(vm, `echo '${sudoPw()}' | sudo -S -p '' bash -c '${cmd.replace(/'/g, `'\\''`)}'`);
  const results: string[] = [];
  const note = (s: string) => {
    results.push(s);
  };

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    note(`fixture on baron-test-docker:\n${vmsh('baron-test-docker', 'bash -s', FIXTURE)}`);
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    api?.docker.stopAll();
    await api?.connections.disconnectAll();
    for (const t of vscode.window.terminals) {
      t.dispose();
    }
    const out = path.resolve(__dirname, '../../../test/vm/last-run-notes.txt');
    await fs.writeFile(out, results.join('\n\n') + '\n');
  });

  // ---------------- Part A: real Docker ----------------

  test('A1 register + host key: wrong fingerprint refused, out-of-band fingerprint pinned', async () => {
    const s = await api.store.add({
      name: 'VM Docker', host: env('BARON_VM_DOCKER_IP'), port: 22, username: 'baron', identityFile: env('BARON_VM_KEY'),
      useAgent: false, environment: 'test', testTarget: true, tags: ['vm'],
    });
    dockerId = s.id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, 'SHA256:' + 'Z'.repeat(43)]));
    await vscode.commands.executeCommand('baron.verifyHostKey', dockerId);
    assert.equal(api.store.get(dockerId)!.status, 'unverified');
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, env('BARON_VM_DOCKER_FP')]));
    await vscode.commands.executeCommand('baron.verifyHostKey', dockerId);
    assert.equal(api.store.get(dockerId)!.hostKey!.sha256, env('BARON_VM_DOCKER_FP'));
  });

  test('A2 preflight detects real Docker + Compose on Ubuntu 24.04', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.runPreflight', dockerId);
    const r = api.preflight.get(dockerId)!;
    const st = (id: string) => r.checks.find((c) => c.id === id);
    note(`A2 preflight: ${r.checks.map((c) => `${c.id}=${c.status} (${c.detail})`).join('; ')}`);
    assert.equal(st('os')!.status, 'pass');
    assert.equal(st('docker')!.status, 'pass');
    assert.equal(st('compose')!.status, 'pass');
    assert.notEqual(st('storage')!.status, 'fail');
    assert.ok(r.facts.docker.containers.length >= 4);
  });

  test('A3 live inventory: containers grouped by project, images, networks, volumes, stats', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.connect', dockerId);
    await until(() => api.docker.isLive(dockerId) && !!api.docker.get(dockerId)?.containers.some((c) => c.name === 'infra-db'), 30_000, 'live inventory');
    const inv = api.docker.get(dockerId)!;
    note(`A3 docker ${inv.serverVersion}; containers: ${inv.containers.map((c) => `${c.name}[${c.state}${c.stats ? ` cpu=${c.stats.cpu} mem=${c.stats.mem}` : ''}]`).join(', ')}`);
    const [server] = api.tree.getChildren();
    const infra = api.tree.getChildren(server)[2];
    const [containers, images, , , networks, volumes] = api.tree.getChildren(infra);
    assert.deepEqual(labels(api.tree.getChildren(containers)), ['project: infra', 'project: site-a', 'project: site-b', 'standalone']);
    assert.ok(labels(api.tree.getChildren(images)).some((l) => l.startsWith('mariadb:11.4')));
    assert.ok(labels(api.tree.getChildren(networks)).includes('shared_db'));
    assert.ok(labels(api.tree.getChildren(volumes)).includes('dbdata'));
    assert.ok(inv.containers.find((c) => c.name === 'infra-db')!.stats?.mem, 'live stats');
    assert.equal(inv.containers.find((c) => c.name === 'infra-db')!.composeProject, 'infra');
  });

  test('A3b (4d.0) legacy server is read-only; install Baron Helper (sudo password) → verified, docker group removed', async () => {
    assert.equal((await api.helper.probe(dockerId)).state, 'legacy-group');
    const p0 = new ScriptedPrompter([]);
    api.setPrompter(p0);
    await vscode.commands.executeCommand('baron.container.restart', { serverId: dockerId, containerId: cid('infra-db') });
    assert.equal(p0.asked.length, 0, 'read-only: refused before any prompt');
    api.setPrompter(new ScriptedPrompter([sudoPw(), true, 'VM Docker']));
    await vscode.commands.executeCommand('baron.helper.install', dockerId);
    assert.equal(api.helper.get(dockerId)!.state, 'helper-verified');
    assert.doesNotMatch(vmsh('baron-test-docker', 'id -nG'), /\bdocker\b/);
    await until(() => api.docker.isLive(dockerId) && !!api.docker.get(dockerId)?.containers.some((c) => c.name === 'infra-db'), 30_000, 'live inventory via helper');
    note(`A3b helper installed and verified; groups: ${vmsh('baron-test-docker', 'id -nG').trim()}`);
  });

  test('A4 changes made outside Baron appear live (docker events), without manual refresh', async () => {
    rootsh('baron-test-docker', 'docker stop -t 1 site-a-web >/dev/null');
    const ms = await until(() => api.docker.get(dockerId)!.containers.find((c) => c.name === 'site-a-web')!.state === 'exited', 20_000, 'live stop');
    rootsh('baron-test-docker', 'docker start site-a-web >/dev/null');
    const ms2 = await until(() => api.docker.get(dockerId)!.containers.find((c) => c.name === 'site-a-web')!.state === 'running', 20_000, 'live start');
    note(`A4 live update latency: stop seen after ${ms}ms, start after ${ms2}ms`);
  });

  test('A5 impact: the shared MariaDB affects site-a and site-b', async () => {
    const { impact } = await api.docker.containerImpact(dockerId, cid('infra-db'), 'stop');
    note(`A5 impact infra-db stop: level=${impact.level}; groups=${impact.affectedGroups.join(', ')}; effects=${impact.effects.join(' | ')}`);
    assert.equal(impact.level, 'shared');
    assert.deepEqual(impact.affectedGroups.sort(), ['project: site-a', 'project: site-b']);
    assert.ok(impact.requireTypedConfirmation);
  });

  test('A6 restart / stop / start with confirmation (+ typed name for shared impact)', async () => {
    const before = rootsh('baron-test-docker', "docker inspect -f '{{.State.StartedAt}}' infra-db").trim();
    api.setPrompter(new ScriptedPrompter([true, 'infra-db']));
    await vscode.commands.executeCommand('baron.container.restart', { serverId: dockerId, containerId: cid('infra-db') });
    const after = rootsh('baron-test-docker', "docker inspect -f '{{.State.StartedAt}}' infra-db").trim();
    assert.notEqual(after, before, 'really restarted on the VM');

    api.setPrompter(new ScriptedPrompter([true, 'site-b-worker']));
    await vscode.commands.executeCommand('baron.container.stop', { serverId: dockerId, containerId: cid('site-b-worker') });
    assert.equal(rootsh('baron-test-docker', "docker inspect -f '{{.State.Status}}' site-b-worker").trim(), 'exited');
    api.setPrompter(new ScriptedPrompter([true, 'site-b-worker']));
    await vscode.commands.executeCommand('baron.container.start', { serverId: dockerId, containerId: cid('site-b-worker') });
    assert.equal(rootsh('baron-test-docker', "docker inspect -f '{{.State.Status}}' site-b-worker").trim(), 'running');

    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.container.start', { serverId: dockerId, containerId: cid('old-tool') });
    const tail = (await api.audit.read()).slice(-6).map((e) => `${e.op}:${e.outcome}`);
    note(`A6 audit tail: ${tail.join(', ')}`);
    assert.deepEqual(tail.slice(-2), ['helper.container-start:approved', 'helper.container-start:succeeded']);
    assert.equal(rootsh('baron-test-docker', "docker inspect -f '{{.State.Status}}' old-tool").trim() !== '', true);
  });

  test('A7 live logs from a real container: follow, masked secret, filter, save, stop ends the remote process', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    const uri = (await vscode.commands.executeCommand('baron.container.logs', { serverId: dockerId, containerId: cid('site-b-worker'), tail: '20', since: '', follow: true })) as vscode.Uri;
    await api.logs.waitForLines(uri, 30, 20_000);
    const remoteBefore = Number(vmsh('baron-test-docker', 'pgrep -fc "[d]ocker logs" || true').trim());
    const text = api.logs.text(uri);
    assert.match(text, /worker tick \d+/);
    assert.ok(!text.includes(SECRET_IN_LOGS), 'secret masked in the view');
    await vscode.commands.executeCommand('baron.logs.filter', uri, '/tick \\d*7 /');
    const shown = api.logs.text(uri).split('\n').filter((l) => l && !l.startsWith('#'));
    assert.ok(shown.length > 0 && shown.every((l) => /tick \d*7 /.test(l)));
    const dest = vscode.Uri.file(path.join(os.tmpdir(), `baron-vm-log-${Date.now()}.log`));
    await vscode.commands.executeCommand('baron.logs.save', uri, dest);
    assert.ok(!(await fs.readFile(dest.fsPath, 'utf8')).includes(SECRET_IN_LOGS), 'secret masked in saved file');
    await fs.rm(dest.fsPath);
    await vscode.commands.executeCommand('baron.logs.stop', uri);
    await until(() => Number(vmsh('baron-test-docker', 'pgrep -fc "[d]ocker logs" || true').trim()) === 0, 10_000, 'remote docker logs to exit');
    await until(() => Number(vmsh('baron-test-docker', 'pgrep -fc "[b]aron-helper logs" || true').trim()) === 0, 10_000, 'helper logs to exit');
    note(`A7 remote "docker logs" processes: ${remoteBefore} while following → 0 after stop`);
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
  });

  test('A8 terminals: server shell and container shell really execute on the VM / in the container', async () => {
    vmsh('baron-test-docker', 'rm -f /tmp/baron-term-ok');
    rootsh('baron-test-docker', 'docker exec site-a-web rm -f /tmp/baron-ctr-ok');
    api.setPrompter(new ScriptedPrompter([true]));
    const t1 = (await vscode.commands.executeCommand('baron.server.terminal', dockerId)) as vscode.Terminal;
    await new Promise((r) => setTimeout(r, 2500));
    t1.sendText('echo BARON_TERM_OK > /tmp/baron-term-ok; exit');
    await until(() => vmsh('baron-test-docker', 'cat /tmp/baron-term-ok 2>/dev/null || true').includes('BARON_TERM_OK'), 20_000, 'server terminal command');

    api.setPrompter(new ScriptedPrompter([true]));
    const t2 = (await vscode.commands.executeCommand('baron.container.shell', { serverId: dockerId, containerId: cid('site-a-web') })) as vscode.Terminal;
    await new Promise((r) => setTimeout(r, 2500));
    t2.sendText('echo BARON_CTR_OK > /tmp/baron-ctr-ok; exit');
    await until(() => rootsh('baron-test-docker', 'docker exec site-a-web cat /tmp/baron-ctr-ok 2>/dev/null || true').includes('BARON_CTR_OK'), 20_000, 'container terminal command');
    note('A8 terminals: server shell wrote /tmp/baron-term-ok on the VM; container shell (via Baron Helper ticket) wrote /tmp/baron-ctr-ok inside site-a-web');
  });

  test('A9 deletion rules on real resources', async () => {
    const inv = () => api.docker.get(dockerId)!;
    const img = (repo: string) => inv().images.find((i) => i.repoTags.some((t) => t.startsWith(repo)))!.id;
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.volume.remove', { serverId: dockerId, volumeName: 'dbdata' });
    await vscode.commands.executeCommand('baron.image.remove', { serverId: dockerId, imageId: img('mariadb:') });
    await vscode.commands.executeCommand('baron.network.remove', { serverId: dockerId, networkId: inv().networks.find((n) => n.name === 'shared_db')!.id });
    await vscode.commands.executeCommand('baron.container.remove', { serverId: dockerId, containerId: cid('site-a-web') });
    const blocked = (await api.audit.read()).slice(-4).map((e) => `${e.target}:${e.outcome}`);
    note(`A9 in-use/running (expected blocked): ${blocked.join(', ')}`);
    assert.ok(blocked.every((b) => b.endsWith(':blocked')));
    assert.match(rootsh('baron-test-docker', 'docker volume ls -q; docker network ls --format "{{.Name}}"; docker ps --format "{{.Names}}"'), /dbdata[\s\S]*shared_db[\s\S]*site-a-web/);

    api.setPrompter(new ScriptedPrompter([true, 'orphan_vol']));
    await vscode.commands.executeCommand('baron.volume.remove', { serverId: dockerId, volumeName: 'orphan_vol' });
    api.setPrompter(new ScriptedPrompter([true, 'unused_net']));
    await vscode.commands.executeCommand('baron.network.remove', { serverId: dockerId, networkId: inv().networks.find((n) => n.name === 'unused_net')!.id });
    api.setPrompter(new ScriptedPrompter([true, 'hello-world:latest']));
    await vscode.commands.executeCommand('baron.image.remove', { serverId: dockerId, imageId: img('hello-world') });
    const state = rootsh('baron-test-docker', 'docker volume ls -q; echo ---; docker network ls --format "{{.Name}}"; echo ---; docker image ls --format "{{.Repository}}"');
    assert.doesNotMatch(state, /orphan_vol|unused_net|hello-world/);
    note('A9 unused orphan_vol / unused_net / hello-world removed after typed confirmation');
  });

  test('A10 disconnect ends the remote docker events stream', async () => {
    const before = Number(vmsh('baron-test-docker', 'pgrep -fc "[d]ocker events" || true').trim());
    await vscode.commands.executeCommand('baron.disconnect', dockerId);
    await until(() => Number(vmsh('baron-test-docker', 'pgrep -fc "[d]ocker events" || true').trim()) === 0, 10_000, 'docker events to exit');
    note(`A10 remote "docker events" processes: ${before} while live → 0 after disconnect`);
  });

  // ---------------- Part C: security on the real VM ----------------

  test('C1 no change without a valid approval; approvals cannot be reused or retargeted', async () => {
    await api.connections.connect(dockerId);
    const id = cid('site-a-web');
    // Use the extension's own catalog/approval (the bundle), exposed only in test mode.
    const { catalog, mintApproval } = api.testing!;
    const OP_STOP = catalog.get('helper.container-stop')!;
    const OP_RESTART = catalog.get('helper.container-restart')!;
    const Approval = { mint: mintApproval };
    await assert.rejects(api.connections.run(dockerId, OP_STOP, [id]), /explicit approval/);
    const a = Approval.mint(OP_RESTART, dockerId, [id]);
    await assert.rejects(api.helper.runSigned(dockerId, OP_STOP, [id], a), /does not match/);
    await assert.rejects(api.connections.run(dockerId, OP_RESTART, [id], { approval: Approval.mint(OP_RESTART, dockerId, [id]) }), /signed approval/, 'UI approval alone is not enough');
    const b = Approval.mint(OP_RESTART, dockerId, [id]);
    await api.helper.runSigned(dockerId, OP_RESTART, [id], b);
    await assert.rejects(api.helper.runSigned(dockerId, OP_RESTART, [id], b), /explicit approval/);
    // The legacy (direct docker) operation no longer works for this account at all.
    const legacy = catalog.get('docker.container.stop')!;
    const r = await api.connections.run(dockerId, legacy, [id], { approval: Approval.mint(legacy, dockerId, [id]) });
    assert.notEqual(r.code, 0);
    assert.match(r.stdout + r.stderr, /permission denied/i);
    assert.equal(rootsh('baron-test-docker', "docker inspect -f '{{.State.Status}}' site-a-web").trim(), 'running');
    note('C1 unapproved stop refused; restart-approval rejected for stop; UI approval without signature refused; reuse rejected; direct docker access denied; container still running');
  });

  test('C2 destructive action without the typed name does nothing', async () => {
    rootsh('baron-test-docker', 'docker volume create c2_vol >/dev/null');
    await vscode.commands.executeCommand('baron.docker.refresh', dockerId);
    api.setPrompter(new ScriptedPrompter([true, undefined]));
    await vscode.commands.executeCommand('baron.volume.remove', { serverId: dockerId, volumeName: 'c2_vol' });
    assert.match(rootsh('baron-test-docker', 'docker volume ls -q'), /c2_vol/);
    rootsh('baron-test-docker', 'docker volume rm c2_vol >/dev/null');
    note('C2 volume survives when the typed confirmation is not given');
  });

  // ---------------- Part B: Install Docker on the clean VM ----------------

  test('B1 register clean VM and verify host key out-of-band', async () => {
    const s = await api.store.add({
      name: 'VM Clean', host: env('BARON_VM_CLEAN_IP'), port: 22, username: 'baron', identityFile: env('BARON_VM_KEY'),
      useAgent: false, environment: 'test', testTarget: true, tags: ['vm'],
    });
    cleanId = s.id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, env('BARON_VM_CLEAN_FP')]));
    await vscode.commands.executeCommand('baron.verifyHostKey', cleanId);
    assert.equal(api.store.get(cleanId)!.status, 'verified');
    assert.match(vmsh('baron-test-clean', 'command -v docker || echo NO_DOCKER'), /NO_DOCKER/);
  });

  test('B2 wrong sudo password: refused by sudo, nothing changes on the VM', async () => {
    const p = new ScriptedPrompter([{ pick: 'password' }, 'definitely-wrong-password', true, 'VM Clean']);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.docker.install', cleanId);
    assert.match(vmsh('baron-test-clean', 'command -v docker || echo NO_DOCKER; ls /opt/baron/jobs 2>/dev/null || echo NO_JOBS'), /NO_DOCKER[\s\S]*NO_JOBS/);
    const last = (await api.audit.read()).filter((e) => e.op === 'docker.install.run').pop()!;
    note(`B2 wrong sudo password → audit ${last.outcome}: ${last.detail ?? ''}`);
    assert.equal(last.outcome, 'failed');
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
  });

  test('B3 install Docker: plan shown, sudo password, job survives an SSH drop, verified; account NOT added to the docker group', async () => {
    const plans: string[] = [];
    const docsShow = api.docs.show.bind(api.docs);
    api.docs.show = async (title, text, lang) => {
      plans.push(text);
      return docsShow(title, text, lang);
    };
    // Run the flow, but cut SSH (kill the shared master) while the job is running, then resume following.
    const p = new ScriptedPrompter([{ pick: 'password' }, sudoPw(), true, 'VM Clean']);
    api.setPrompter(p);
    const flow = vscode.commands.executeCommand('baron.docker.install', cleanId) as Thenable<unknown>;
    await until(() => vmsh('baron-test-clean', 'ls /opt/baron/jobs 2>/dev/null || true').trim().length > 0, 120_000, 'job to start');
    const jobId = vmsh('baron-test-clean', 'ls /opt/baron/jobs').trim().split('\n')[0];
    await until(() => vmsh('baron-test-clean', `cat /opt/baron/jobs/${jobId}/status`).trim() === 'running', 60_000, 'job running');
    // SSH drop: kill every sshd session of user baron on the VM (as root, out-of-band), not the job.
    // (this also kills the admin session running pkill, so a non-zero exit is expected)
    let sessionsKilled = 'killed';
    try {
      vmsh('baron-test-clean', `echo '${sudoPw()}' | sudo -S -p '' pkill -KILL -u baron -f 'sshd: baron'`);
    } catch (e) {
      sessionsKilled = `killed (admin session dropped too: ${String((e as { status?: number }).status)})`;
    }
    const statusAfterDrop = vmsh('baron-test-clean', `cat /opt/baron/jobs/${jobId}/status`).trim();
    note(`B3 job ${jobId}: SSH sessions killed (${sessionsKilled.trim()}); job status right after drop: ${statusAfterDrop}`);
    await Promise.resolve(flow).catch(() => undefined);

    // Resume following from Baron after reconnecting; the job must have continued on its own.
    await until(() => ['done', 'failed'].includes(vmsh('baron-test-clean', `cat /opt/baron/jobs/${jobId}/status`).trim()), 900_000, 'job to finish');
    const final = vmsh('baron-test-clean', `cat /opt/baron/jobs/${jobId}/status /opt/baron/jobs/${jobId}/exit_code; tail -5 /opt/baron/jobs/${jobId}/output.log`);
    note(`B3 job result:\n${final}`);
    api.setPrompter(new ScriptedPrompter([{ pick: jobId }]));
    await vscode.commands.executeCommand('baron.jobs.show', cleanId);

    assert.match(final, /^done\n0\n/);
    assert.ok(plans.some((t) => t.includes('Exact installer script') && t.includes('9DC858229FC7DD38854AE2D88D81803C0EBFCD88')), 'plan with script and key fingerprint was shown');
    const log = vmsh('baron-test-clean', `cat /opt/baron/jobs/${jobId}/output.log`);
    assert.match(log, /STEP 4\/8 download and verify Docker signing key/);
    assert.doesNotMatch(log, /fingerprint mismatch/);
    const ver = rootsh('baron-test-clean', "docker version --format 'Engine {{.Server.Version}}' 2>&1; docker compose version; id -nG baron; systemctl is-active docker; ls -l /opt/baron/jobs/*/run.sh");
    note(`B3 verification on VM:\n${ver}`);
    assert.match(ver, /Engine \d+\.\d+/);
    assert.match(ver, /Docker Compose version v\d+\.\d+/);
    assert.doesNotMatch(vmsh('baron-test-clean', 'id -nG baron'), /\bdocker\b/, '4d.0: never added to the docker group');
    assert.match(ver, /root root/);
    assert.equal(vmsh('baron-test-clean', 'systemctl list-units --all "baron-job-*" --no-legend | wc -l').trim(), '0', 'transient unit collected');
  });

  test('B4 after install: no Docker access for the account until Baron Helper; reinstall is refused (nothing changes)', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.runPreflight', cleanId);
    const r = api.preflight.get(cleanId)!;
    assert.notEqual(r.checks.find((c) => c.id === 'docker')!.status, 'pass', 'installed but not accessible (no docker group)');
    assert.equal((await api.helper.probe(cleanId)).state, 'none');
    const p = new ScriptedPrompter([]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.docker.install', cleanId);
    assert.ok(p.infos.some((m) => /already installed/.test(m)));
    note(`B4 preflight after install (no helper yet): docker=${r.checks.find((c) => c.id === 'docker')!.detail}`);
  });

  test('B5 (4d.0) explicit Baron Helper install on the new server → preflight passes through the helper', async () => {
    api.setPrompter(new ScriptedPrompter([sudoPw(), true, 'VM Clean']));
    await vscode.commands.executeCommand('baron.helper.install', cleanId);
    assert.equal(api.helper.get(cleanId)!.state, 'helper-verified');
    api.setPrompter(new ScriptedPrompter([]));
    await vscode.commands.executeCommand('baron.runPreflight', cleanId);
    const r = api.preflight.get(cleanId)!;
    assert.equal(r.checks.find((c) => c.id === 'docker')!.status, 'pass');
    assert.equal(r.checks.find((c) => c.id === 'compose')!.status, 'pass');
    note(`B5 helper on clean VM; preflight docker=${r.checks.find((c) => c.id === 'docker')!.detail}; compose=${r.checks.find((c) => c.id === 'compose')!.detail}`);
  });

  // ---------------- Part C (continued): secrets ----------------

  test('C3 secrets never reach the audit log, Baron job output, or the server job log', async () => {
    const audit = await fs.readFile(api.audit.path, 'utf8');
    for (const s of [sudoPw(), SECRET_IN_LOGS, MARIADB_ROOT_PW]) {
      assert.ok(!audit.includes(s), 'audit log clean');
    }
    const serverSide = vmsh('baron-test-clean', 'cat /opt/baron/jobs/*/output.log /opt/baron/jobs/*/job.json');
    assert.ok(!serverSide.includes(sudoPw()), 'server job files clean');
    const authLog = vmsh('baron-test-clean', `echo '${sudoPw()}' | sudo -S -p '' grep -h 'COMMAND=' /var/log/auth.log | tail -3`);
    assert.ok(!authLog.includes(sudoPw()), 'sudo command line in auth.log has no password');
    note(`C3 audit.jsonl (${audit.split('\n').length - 1} entries), server job files and auth.log contain no secrets.\nauth.log sample:\n${authLog}`);
  });
});
