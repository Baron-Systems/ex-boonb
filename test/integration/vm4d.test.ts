import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BuildStatus } from '../../src/build/BuildService';
import type { BaronApi } from '../../src/extension';
import { HELPER_VERSION } from '../../src/helper/helperSource.generated';
import { BUILDER_VERSION } from '../../src/profiles/model';
import { Answer, ScriptedPrompter } from './scripted';

/**
 * Phase 4d on a REAL VM (opt-in: npm run test:vm4d; reset baron-test-build first). Only the disposable build VM
 * (Ubuntu 24.04, 8 GB / 4 vCPU / 80 GB) is contacted. Repositories: Baron-Systems/frappe version-16+ and
 * Baron-Systems/erp trade (public) plus one private test app on the VM's own git server (deploy key).
 * The admin channel (`vmsh`/`root`) is independent of Baron: fixtures and out-of-band verification only.
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-server-manager';
const REPO = path.resolve(__dirname, '../../..');
const SCRIPT = path.join(REPO, 'test/vm/baron-vms.sh');
const VMNAME = 'baron-test-build';
const BK = 'buildx_buildkit_baron-builder0';

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
function vmsh(cmd: string, input?: string, timeout = 900_000): string {
  return execFileSync(SCRIPT, ['ssh', VMNAME, cmd], { input, encoding: 'utf8', timeout, maxBuffer: 256 * 1024 * 1024 });
}
async function until<T>(f: () => Promise<T | undefined | false>, ms: number, what: string): Promise<T> {
  const start = Date.now();
  for (;;) {
    try {
      const v = await f();
      if (v) {
        return v;
      }
    } catch {
      /* retry */
    }
    if (Date.now() - start > ms) {
      throw new Error(`timed out after ${ms}ms waiting for ${what}`);
    }
    await new Promise((r) => setTimeout(r, 3000));
  }
}

(VM ? suite : suite.skip)('Phase 4d on a REAL VM: Frappe image build', function () {
  this.timeout(3_600_000);
  let api: BaronApi;
  let sid = '';
  let privId = '';
  const notes: string[] = [];
  const IP = process.env.BARON_VM_BUILD_IP!;
  const FP = process.env.BARON_VM_BUILD_FP!;
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const root = (cmd: string, timeout?: number) => vmsh(`echo '${pw()}' | sudo -S -p '' bash -c ${shq(cmd)}`, undefined, timeout);
  const rev = async (id: string) => (await api.profiles.list(sid)).find((x) => x.id === id)!.latest!;
  const h12 = async (id: string) => (await rev(id)).hash.slice(0, 12);
  const serverAudit = () => root('cat /var/log/baron/helper.jsonl').trim().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>);
  /** TCP connect from a throw-away container on `net`: 0 = connected. */
  const probe = (net: string, host: string, port: number) => Number(/rc=(\d+)/.exec(root(`docker run --rm --network ${net} busybox:1.37 sh -c 'nc -w 4 -z ${host} ${port}; echo rc=$?' 2>&1`))![1]);
  const newProfile = (name: string, apps: string[], perApp: Answer[]): Answer[] => [name, { pick: 'head' }, { pickMany: apps }, ...perApp, true];

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    for (const a of api.apps.list()) {
      await api.apps.remove(a.id);
    }
    for (const k of ['sources.pypiIndexUrl', 'sources.debianMirror']) {
      await vscode.workspace.getConfiguration('baron').update(k, undefined, vscode.ConfigurationTarget.Global);
    }
    notes.push(`VM: ${vmsh('lsb_release -ds; nproc; free -g | sed -n 2p; df -h / | tail -1; docker version --format "Docker {{.Server.Version}}"; docker buildx version').trim()}`);
    vmsh('umask 077; cat > /tmp/baron-git-server.sh', readFileSync(path.join(REPO, 'test/integration/fixtures/git-server.sh'), 'utf8'));
    notes.push(root('bash /tmp/baron-git-server.sh; rm -f /tmp/baron-git-server.sh').trim());
    sid = (await api.store.add({
      name: 'VM Build', host: IP, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!,
      useAgent: false, environment: 'test', testTarget: true, tags: ['vm'],
    })).id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, FP]));
    await vscode.commands.executeCommand('baron.verifyHostKey', sid);
    api.setPrompter(new ScriptedPrompter([{ pick: 'password' }, pw(), true]));
    await vscode.commands.executeCommand('baron.server.prepare', sid);
    api.setPrompter(new ScriptedPrompter([pw(), true, 'VM Build']));
    await vscode.commands.executeCommand('baron.helper.install', sid);
    const hs = api.helper.get(sid)!;
    assert.equal(hs.state, 'helper-verified', hs.problems.join('; '));
    assert.equal(hs.version, HELPER_VERSION);
    const keep = { keep: true } as const;
    api.setPrompter(new ScriptedPrompter([{ pick: 0 }, keep, keep, keep, keep, { pick: 'public' }, keep, keep]));
    await vscode.commands.executeCommand('baron.apps.add');
    api.setPrompter(new ScriptedPrompter([{ pick: -1 }, 'private_build', 'Default', '', `git@${IP}:/srv/git/private_build.git`, { pick: 'private' }, 'main', '']));
    await vscode.commands.executeCommand('baron.apps.add');
    privId = api.apps.list().find((a) => a.name === 'private_build')!.id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, FP, true, true]));
    await vscode.commands.executeCommand('baron.apps.setupKey', { serverId: sid, appId: privId });
    const pub = vmsh(`cat /opt/baron/secrets/deploy/${privId}.pub`).trim().split(' ').slice(0, 2).join(' ');
    root(`echo 'restrict ${pub}' >> /srv/git/.ssh/authorized_keys`);
    api.setPrompter(new ScriptedPrompter(newProfile('build erp', ['erpnext — Trade', 'private_build — Default'], [{ pick: 'head' }, { pick: 'head' }])));
    await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
    api.setPrompter(new ScriptedPrompter(newProfile('build fw', [], [])));
    await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
    const ids = (await api.profiles.list(sid)).map((p) => p.id).sort();
    assert.deepEqual(ids, ['p-build-erp', 'p-build-fw'], 'both profiles saved');
    root('docker pull -q busybox:1.37 >/dev/null');
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    for (const k of ['sources.pypiIndexUrl', 'sources.debianMirror']) {
      await vscode.workspace.getConfiguration('baron').update(k, undefined, vscode.ConfigurationTarget.Global);
    }
    await api?.connections.disconnectAll();
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    await fs.writeFile(path.join(REPO, 'test/vm/last-run-notes-4d.txt'), notes.join('\n\n') + '\n');
  });

  test('1 too little free disk → refused clearly before anything is created', async () => {
    const free = Number(root("df -B1 --output=avail /var/lib | tail -1").trim());
    const fill = free - 10 * 1024 ** 3;
    root(`fallocate -l ${fill} /var/tmp/baron-fill`);
    try {
      api.setPrompter(new ScriptedPrompter([true]));
      await assert.rejects(api.build.start(sid, await rev('p-build-fw'), api.build.effectiveSources()), /not enough free disk for a build: \d+\.\d GiB free, 15 GiB needed/);
    } finally {
      root('rm -f /var/tmp/baron-fill');
    }
    assert.match(root(`ls /var/lib/baron/build 2>&1 || true`), /No such file|^$/);
    notes.push('1 disk: 10 GiB free → "not enough free disk for a build: … 15 GiB needed"; nothing created');
  });

  let erpH = '';
  test('2 build Baron ERP + private app from the saved profile (command, live log): verified image and manifest', async () => {
    const r = await rev('p-build-erp');
    erpH = r.hash.slice(0, 12);
    const p = new ScriptedPrompter([true]);
    api.setPrompter(p);
    const t0 = Date.now();
    const st = (await vscode.commands.executeCommand('baron.profiles.buildImage', { serverId: sid, profileId: 'p-build-erp' })) as BuildStatus;
    const mins = ((Date.now() - t0) / 60000).toFixed(1);
    const log = await api.build.log(sid, erpH);
    assert.equal(st?.state, 'done', `${st?.state}: ${st?.message}\n${log.slice(-3000)}`);
    assert.ok(p.infos.some((m) => m.includes(`baron/frappe:${erpH} built and verified`)));
    const m = st.manifest!;
    assert.equal(m.image, `baron/frappe:${erpH}`);
    assert.deepEqual(m.profile, { id: 'p-build-erp', revision: 1, hash: r.hash });
    assert.deepEqual(m.commits, { frappe: r.framework.commit, erpnext: r.apps[0].commit, private_build: r.apps[1].commit });
    assert.equal(m.base.digest, r.builder.baseImageDigest);
    assert.equal(m.node.sha256, r.builder.nodeTarball.sha256);
    assert.match(m.verify.python, /^3\.14\./);
    assert.deepEqual(Object.keys(m.verify.apps).sort(), ['erpnext', 'frappe', 'private_build']);
    assert.match(m.verify.chromium, /^Chromium \d+/);
    assert.equal(m.verify.wkhtmltopdf, null);
    assert.deepEqual(m.verify.compilers, []);
    assert.ok(m.verify.arabicFonts!.some((f) => /Arabic/.test(f)));
    assert.equal(m.verify.uid, 1000);
    assert.equal(m.reproducible, false);
    assert.ok((m.verify.pip ?? []).some((x) => /\bfrappe==16\./.test(x)), 'pip freeze recorded (editable apps appear as comments)');
    assert.ok(['chromium=', 'fonts-noto-core=', 'mariadb-client=', 'tini='].every((p) => (m.verify.dpkg ?? []).some((x) => x.startsWith(p))), 'Debian versions recorded');
    // independent checks as root
    const insp = JSON.parse(root(`docker image inspect baron/frappe:${erpH}`))[0];
    assert.equal(insp.Config.User, 'frappe');
    assert.deepEqual(insp.Config.Entrypoint, ['/usr/bin/tini', '--']);
    assert.equal(insp.Config.Labels['com.baronsystems.profile-hash'], r.hash);
    assert.doesNotMatch(JSON.stringify(insp.Config.Env), /KEY|TOKEN|PASSWORD|SECRET|SSH/i);
    assert.equal(root(`ls -A /var/lib/baron/build/${erpH} | sort | tr '\\n' ' '`).trim(), 'Dockerfile build.log manifest.json status.json');
    assert.match(root(`systemctl is-active baron-build-${erpH} 2>&1 || true`), /inactive|unknown/);
    const bx = root('BUILDX_CONFIG=/var/lib/baron/buildx docker buildx inspect baron-builder');
    assert.match(bx, /Driver:\s+docker-container/);
    // buildx always adds network.host for container drivers (the "host" is the BuildKit container's own network = baron-build).
    // It is usable only if the client passes `--allow network.host` AND the Dockerfile asks for it: Baron does neither.
    assert.match(bx, /BuildKit daemon flags:\s+--oci-worker-gc=true --allow-insecure-entitlement=network\.host\n/);
    assert.doesNotMatch(bx, /security\.insecure/);
    const cmd = root(`grep -m1 '^\\$ /usr/bin/docker buildx build' /var/lib/baron/build/${erpH}/build.log`);
    assert.doesNotMatch(cmd, /--allow|network[= ]host|security/, 'the build never requests an entitlement');
    assert.doesNotMatch(root(`cat /var/lib/baron/build/${erpH}/Dockerfile`), /--network=|--security=/);
    assert.equal(root(`docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' ${BK}`).trim(), 'baron-build');
    assert.match(root(`head -3 /var/lib/baron/build/${erpH}/Dockerfile`), new RegExp(`Rendered by baron-helper \\(${BUILDER_VERSION.replace('/', '\\/')}\\)`));
    const audit = serverAudit().filter((e) => e.hash12 === erpH);
    assert.ok(audit.some((e) => e.verb === 'build-start') && audit.some((e) => e.verb === 'build-run'));
    notes.push(`2 build ${erpH}: ${mins} min (timings ${JSON.stringify(m.timings)}); ${(m.sizeBytes / 1024 ** 3).toFixed(2)} GiB; Python ${m.verify.python}; ${Object.entries(m.verify.apps).map(([a, v]) => `${a} ${v}`).join(', ')}; ${m.verify.chromium}; fonts ${m.verify.arabicFonts!.join(', ')}; node ${m.verify.node}; BuildKit ${m.buildkit['BuildKit version']}\n  commits ${JSON.stringify(m.commits)}\n  log tail:\n${log.trim().split('\n').slice(-6).join('\n')}`);
  });

  test('3 no secrets: image layers, history, build log, BuildKit state, build directory', async () => {
    const needle = vmsh(`sed -n 2p /opt/baron/secrets/deploy/${privId}`).trim().slice(0, 48);
    assert.ok(needle.length > 40);
    const n = shq(needle);
    const out = root([
      `echo layers=$(docker image save baron/frappe:${erpH} | grep -a -c -F ${n})`,
      `echo layersPem=$(docker image save baron/frappe:${erpH} | grep -a -c -F "OPENSSH PRIVATE KEY")`,
      `echo history=$(docker history --no-trunc baron/frappe:${erpH} | grep -c -i -E "ssh|key-|token|password")`,
      `echo log=$(grep -c -F ${n} /var/lib/baron/build/${erpH}/build.log)`,
      `echo bk=$(docker exec ${BK} sh -c "grep -r -l -F ${needle} /var/lib/buildkit 2>/dev/null | wc -l")`,
      `echo dir=$(find /var/lib/baron/build -name "key-*" | wc -l)`,
      `echo ctx=$(grep -r -l -F ${n} /var/lib/baron/build 2>/dev/null | wc -l)`,
    ].join('; '), 1_800_000);
    notes.push(`3 secret scan (deploy-key body, 48 chars): ${out.trim().replace(/\n/g, ' · ')}`);
    for (const k of ['layers', 'layersPem', 'history', 'log', 'bk', 'dir', 'ctx']) {
      assert.match(out, new RegExp(`${k}=0\\b`), k);
    }
  });

  test('4 same profile revision again → existing image reused, nothing built', async () => {
    const before = root(`stat -c %Y /var/lib/baron/build/${erpH}/build.log`).trim();
    const p = new ScriptedPrompter([true]);
    api.setPrompter(p);
    const st = (await vscode.commands.executeCommand('baron.profiles.buildImage', { serverId: sid, profileId: 'p-build-erp' })) as BuildStatus;
    assert.equal(st.state, 'done');
    assert.ok(p.infos.some((m) => m.includes('already exists') && m.includes('reused')));
    assert.equal(root(`stat -c %Y /var/lib/baron/build/${erpH}/build.log`).trim(), before);
    notes.push(`4 reuse: "${p.infos.find((m) => m.includes('reused'))}"`);
  });

  test('4c (1.1.0) one app changed → new revision rebuilds only that app; frappe and erpnext layers come from the cache', async () => {
    root(`runuser -u git -- sh -c 'set -e; w=$(mktemp -d); cd $w; git clone -q /srv/git/private_build.git r; cd r; printf "# v3\n" >> README.md; git add -A; git -c user.email=t@example.invalid -c user.name=tester commit -qm "third on main"; git push -q origin HEAD:main; rm -rf $w'`);
    api.setPrompter(new ScriptedPrompter([{ pick: 'keep' }, { pickMany: ['● erpnext — Trade', '● private_build — Default'] }, { pick: 'keep' }, { pick: 'head' }, true]));
    await vscode.commands.executeCommand('baron.profiles.newRevision', { serverId: sid, profileId: 'p-build-erp' });
    const r2 = await rev('p-build-erp');
    assert.equal(r2.revision, 2);
    assert.equal(r2.builder.version, 'baron-builder/4');
    const h2 = r2.hash.slice(0, 12);
    assert.notEqual(h2, erpH);
    const p = new ScriptedPrompter([true]);
    api.setPrompter(p);
    const t0 = Date.now();
    const st = (await vscode.commands.executeCommand('baron.profiles.buildImage', { serverId: sid, profileId: 'p-build-erp' })) as BuildStatus;
    const mins = ((Date.now() - t0) / 60000).toFixed(1);
    const log = await api.build.log(sid, h2);
    assert.equal(st?.state, 'done', `${st?.state}: ${st?.message}\n${log.slice(-3000)}`);
    // BuildKit plain progress: "#12 [build 9/16] RUN … --app erpnext …" then "#12 CACHED" when reused
    const step = (needle: string) => {
      const m = new RegExp(`^#(\\d+) \\[build [^\\]]*\\] RUN .*${needle}`, 'm').exec(log);
      assert.ok(m, `step "${needle}" in the log`);
      return new RegExp(`^#${m![1]} CACHED$`, 'm').test(log);
    };
    assert.equal(step('frappe build --app frappe '), true, 'frappe layer reused');
    assert.equal(step('frappe build --app erpnext '), true, 'erpnext layer reused');
    assert.equal(step('frappe build --app private_build '), false, 'the changed app is rebuilt');
    const img = (h: string) => root(`docker run --rm --network none --entrypoint sh baron/frappe:${h} -c 'cat apps.txt; git -C ../apps/private_build log -1 --format=%s;
      python -c "import json;k=json.load(open(\\"assets/assets.json\\"));print(\\"keys\\",len(k),\\"desk\\",\\"desk.bundle.js\\" in k)"; echo erpjs $(ls ../apps/erpnext/erpnext/public/dist/js 2>/dev/null | wc -l)'`);
    const apps = img(h2);
    assert.match(apps, /^frappe\nerpnext\nprivate_build\n/);
    assert.match(apps, /third on main/, '.git of the new commit in the image');
    assert.match(apps, /desk True/, 'frappe assets kept after the later apps were built one by one');
    assert.match(apps, /erpjs [1-9]/, 'erpnext assets built');
    const keys = (t: string) => Number(/keys (\d+)/.exec(t)![1]);
    assert.equal(keys(apps), keys(img(erpH)), 'the same asset entries as the first build');
    notes.push(`4c rebuild after one commit to private_build: ${mins} min (first build: see 2; timings ${JSON.stringify(st.manifest!.timings)}); frappe + erpnext layers CACHED; ${keys(apps)} asset entries`);
  });

  test('5 build network policy (decision B): private/metadata/host/docker0/IPv6/rebinding blocked and logged; public works; other containers unaffected', async () => {
    root('docker rm -f baron-test-web >/dev/null 2>&1; docker run -d --name baron-test-web busybox:1.37 httpd -f -p 8080 >/dev/null');
    try {
      const web = root(`docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' baron-test-web`).trim();
      const gw = '192.168.122.1';
      const rows: Array<[string, string, number, number, number | undefined]> = [];
      const check = (label: string, host: string, port: number, expectBuild: number, control?: number) => {
        const b = probe('baron-build', host, port) === 0 ? 0 : 1;
        const c = control === undefined ? undefined : probe('bridge', host, port) === 0 ? 0 : 1;
        rows.push([label, host, port, b, c]);
        assert.equal(b, expectBuild, `${label} from the build network`);
        if (control !== undefined) {
          assert.equal(c, control, `${label} from the default bridge (other containers unaffected)`);
        }
      };
      const t0 = root('date -u +"%Y-%m-%d %H:%M:%S"').trim();
      check('cloud metadata', '169.254.169.254', 80, 1);
      check('private container (default bridge)', web, 8080, 1, 0);
      check('private LAN host (libvirt gateway DNS)', gw, 53, 1, 0);
      check('the server itself (public IP)', IP, 22, 1, 0);
      check('the server via docker0', '172.17.0.1', 22, 1, 0);
      check('the server via the build gateway', '10.210.255.1', 22, 1);
      check('CGNAT', '100.64.0.1', 80, 1);
      check('rebinding name → private (sslip.io)', `${gw}.sslip.io`, 53, 1, 0);
      check('public IP', '1.1.1.1', 443, 0, 0);
      check('pypi.org (DNS + https port)', 'pypi.org', 443, 0);
      check('github.com', 'github.com', 443, 0);
      const resolves = root(`docker run --rm --network baron-build busybox:1.37 nslookup ${gw}.sslip.io 2>&1 | grep -c ${gw} || true`).trim();
      assert.notEqual(resolves, '0', 'the rebinding name does resolve inside the build network — only the connection is blocked');
      const v6 = root(`docker network inspect -f '{{.EnableIPv6}}' baron-build; docker run --rm --network baron-build busybox:1.37 sh -c 'ip -6 addr show scope global | grep -c inet6; nc -w 4 -z 2606:4700:4700::1111 443; echo rc=$?'`);
      assert.match(v6, /^false\n0\n[\s\S]*rc=[1-9]/);
      const logs = root(`journalctl -k --since ${shq(t0)} --utc 2>/dev/null | grep BARON-BUILD-DROP | grep -o "DST=[0-9.]*" | sort | uniq -c`);
      // logged by BARON-BUILD; a container on another bridge is already dropped by Docker's own raw-table isolation (no log)
      for (const d of ['169.254.169.254', gw, '100.64.0.1']) {
        assert.ok(logs.includes(`DST=${d}`), `drop logged for ${d}`);
      }
      const chain = root('iptables -S BARON-BUILD; iptables -S DOCKER-USER | grep 10.210.255; iptables -S INPUT | grep 10.210.255');
      notes.push(`5 network policy (build=baron-build, control=default bridge; 0 = connected):\n${rows.map(([l, h, p, b, c]) => `  ${l.padEnd(42)} ${h}:${p}  build=${b}${c === undefined ? '' : `  bridge=${c}`}`).join('\n')}\n  IPv6: ${v6.trim().replace(/\n/g, ' | ')}\n  kernel log (since ${t0}):\n${logs.trimEnd()}\n  rules:\n${chain.trimEnd()}`);
    } finally {
      root('docker rm -f baron-test-web >/dev/null 2>&1; true');
    }
  });

  test('6 configured private source → narrow exception; metadata/loopback sources refused before anything runs', async () => {
    const cfg = () => vscode.workspace.getConfiguration('baron');
    const fw = await rev('p-build-fw');
    const fwH = fw.hash.slice(0, 12);
    try {
      await cfg().update('sources.pypiIndexUrl', 'https://169.254.169.254.sslip.io/simple', vscode.ConfigurationTarget.Global);
      api.setPrompter(new ScriptedPrompter([true]));
      await assert.rejects(api.build.start(sid, fw, api.build.effectiveSources()), /source pypi \(169\.254\.169\.254\.sslip\.io\) resolves to 169\.254\.169\.254, which builds may never reach/);
      await cfg().update('sources.pypiIndexUrl', 'https://127.0.0.1.sslip.io/simple', vscode.ConfigurationTarget.Global);
      api.setPrompter(new ScriptedPrompter([true]));
      await assert.rejects(api.build.start(sid, fw, api.build.effectiveSources()), /resolves to 127\.0\.0\.1, which builds may never reach/);
      await cfg().update('sources.pypiIndexUrl', `https://${IP}.sslip.io/simple`, vscode.ConfigurationTarget.Global);
      api.setPrompter(new ScriptedPrompter([true]));
      await assert.rejects(api.build.start(sid, fw, api.build.effectiveSources()), /which builds may never reach/, 'the server itself');
      await cfg().update('sources.pypiIndexUrl', 'https://192.168.122.1.sslip.io/simple', vscode.ConfigurationTarget.Global);
      api.setPrompter(new ScriptedPrompter([true]));
      assert.equal((await api.build.start(sid, fw, api.build.effectiveSources())).state, 'started');
      const rule = await until(async () => /-A BARON-BUILD -d 192\.168\.122\.1\/32 -p tcp -m tcp --dport 443 -j RETURN/.exec(root('iptables -S BARON-BUILD'))?.[0], 300_000, 'exception rule');
      api.setPrompter(new ScriptedPrompter([true]));
      assert.equal(await api.build.cancel(sid, fwH), 'cancelled');
      notes.push(`6 sources: metadata / loopback / the server itself → refused before start; private 192.168.122.1 → rule "${rule}" (that address and port only)`);
    } finally {
      await cfg().update('sources.pypiIndexUrl', undefined, vscode.ConfigurationTarget.Global);
      root('iptables -D BARON-BUILD -d 192.168.122.1/32 -p tcp -m tcp --dport 443 -j RETURN 2>/dev/null; true');
    }
  });

  test('7 a long build survives SSH disconnects; Cancel stops the whole unit and removes temporary files', async () => {
    const fwH = await h12('p-build-fw');
    api.setPrompter(new ScriptedPrompter([true]));
    const r = (await vscode.commands.executeCommand('baron.profiles.buildImage', { serverId: sid, profileId: 'p-build-fw', noWait: true })) as { state: string };
    assert.equal(r.state, 'started');
    await until(async () => (await api.build.status(sid, fwH))?.step === 'build image' || undefined, 900_000, 'build step');
    await new Promise((res) => setTimeout(res, 30_000));
    await api.connections.disconnectAll(); // closes the SSH master connection: the extension is gone from the server
    await new Promise((res) => setTimeout(res, 20_000));
    const st = (await api.build.status(sid, fwH))!;
    assert.equal(st.state, 'building', JSON.stringify(st));
    assert.equal(st.unitActive, true);
    const running = root(`systemctl show -p ActiveState,MainPID baron-build-${fwH}; systemd-cgls -u baron-build-${fwH} --no-pager | head -8`);
    api.setPrompter(new ScriptedPrompter([true]));
    const state = await vscode.commands.executeCommand('baron.profiles.cancelBuild', { serverId: sid, profileId: 'p-build-fw' });
    assert.equal(state, 'cancelled');
    const after = (await api.build.status(sid, fwH))!;
    assert.equal(after.state, 'cancelled');
    const left = root([
      `systemctl is-active baron-build-${fwH} 2>&1 || true`,
      `ls -A /var/lib/baron/build/${fwH} | sort | tr '\\n' ' '; echo`,
      'pgrep -fc "[b]uildx build" || true',
      `docker exec ${BK} sh -c 'ps -o comm | grep -c -E "^(pip|python|yarn|node|git|apt-get)" || true'`,
      `docker image inspect baron/frappe:${fwH} >/dev/null 2>&1 && echo image || echo noimage`,
    ].join('; '));
    const [active, files, cli, inner, img] = left.trim().split('\n');
    assert.match(active, /inactive|unknown/);
    assert.equal(files.trim(), 'Dockerfile build.log status.json');
    assert.equal(cli.trim(), '0');
    assert.equal(inner.trim(), '0');
    assert.equal(img, 'noimage');
    notes.push(`7 cancel: survived disconnect (state ${st.state}, unit active) →\n${running.trimEnd()}\n  after cancel: unit ${active}; dir: ${files}; buildx CLI ${cli}; build processes in BuildKit ${inner}; ${img}; log tail: ${(await api.build.log(sid, fwH)).trim().split('\n').slice(-2).join(' | ')}`);
  });

  test('7b two developers start the same revision at once → one build; a build whose unit dies ends the live log', async () => {
    const fw = await rev('p-build-fw');
    const fwH = fw.hash.slice(0, 12);
    const src = api.build.effectiveSources();
    api.setPrompter(new ScriptedPrompter([true, true]));
    const res = await Promise.allSettled([api.build.start(sid, fw, src), api.build.start(sid, fw, src)]);
    const ok = res.filter((r) => r.status === 'fulfilled');
    const refused = res.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
    assert.equal(ok.length, 1, JSON.stringify(res));
    assert.equal(refused.length, 1);
    assert.match(String(refused[0].reason?.message), /already running/);
    assert.equal(root("systemctl list-units --plain --no-legend 'baron-build-*' | wc -l").trim(), '1', 'one build unit');
    await until(async () => (await api.build.status(sid, fwH))?.step === 'build image' || undefined, 900_000, 'build step');
    const t0 = Date.now();
    const follow = api.build.follow(sid, fwH, () => undefined);
    await new Promise((r) => setTimeout(r, 5000));
    root(`kill -KILL $(systemctl show -p MainPID --value baron-build-${fwH}.service)`); // like a crash: no cleanup code runs
    await follow;
    const secs = Math.round((Date.now() - t0) / 1000);
    assert.ok(secs < 60, `live log ended ${secs}s after start (5s before the kill)`);
    const st = (await api.build.status(sid, fwH))!;
    assert.equal(st.state, 'failed');
    assert.match(st.message ?? '', /no longer running/);
    const tail = (await api.build.log(sid, fwH)).trim().split('\n').slice(-2).join(' | ');
    // the next start of this revision prepares a fresh directory (the killed run could not clean up)
    api.setPrompter(new ScriptedPrompter([true]));
    assert.equal((await api.build.start(sid, fw, src)).state, 'started');
    api.setPrompter(new ScriptedPrompter([true]));
    assert.equal(await api.build.cancel(sid, fwH), 'cancelled');
    const left = root(`ls -A /var/lib/baron/build/${fwH} | sort | tr '\\n' ' '; systemctl list-units --plain --no-legend 'baron-build-*' | wc -l`);
    notes.push(`7b simultaneous starts: 1 started, 1 refused ("${refused[0].reason?.message}"); unit killed → live log ended after ${secs}s, status "${st.message}", log tail: ${tail}; restart + cancel → ${left.trim().replace(/\n/g, ' · ')}`);
    assert.match(left, /^(Dockerfile )?build\.log status\.json 0\s*$/, 'only status and log remain (Dockerfile if the build step was reached); no unit');
  });

  test('8 smoke test of the built image (offline): site + ERP, DB, migrate, backup/restore, HTTP, worker; PDF and version overlays', async () => {
    const dir = `/root/baron-smoke-${Date.now()}`;
    const up = '/tmp/baron-smoke-upload';
    vmsh(`rm -rf ${up}; umask 077; mkdir ${up}`);
    for (const [name, file] of [['smoke.sh', 'test/integration/fixtures/smoke.sh'], ['pdf_matrix.py', 'test/integration/fixtures/pdf_matrix.py'],
      ['pdf.patch', 'proposals/baron-frappe-pdf-chromium.patch'], ['version.patch', 'proposals/baron-frappe-version-16.19.0.patch']] as const) {
      vmsh(`cat > ${up}/${name}`, readFileSync(path.join(REPO, file), 'utf8'));
    }
    root(`install -d -m 0700 ${dir} && cp ${up}/* ${dir}/ && rm -rf ${up}`);
    const out = root(`bash ${dir}/smoke.sh baron/frappe:${erpH} ${dir} 2>&1`, 3_000_000);
    const kv: Record<string, string> = {};
    for (const m of out.matchAll(/^@@SMOKE (\w+)=(.*)$/gm)) {
      kv[m[1]] = m[2].trim();
    }
    const pdf = JSON.parse(/^@@PDF@@(.*)$/m.exec(out)?.[1] ?? '{}');
    notes.push(`8 smoke:\n${out.split('\n').filter((l) => !l.startsWith('@@PDF@@')).join('\n').trimEnd()}\n  PDF: ${JSON.stringify(pdf)}`);
    assert.equal(kv.done, '1', out.slice(-3000));
    assert.equal(kv.pid1, 'tini');
    assert.equal(kv.user, '1000');
    assert.equal(kv.internet, 'no');
    assert.equal(kv.newsite, '0');
    assert.match(kv.apps, /frappe\s+16\.\S+.*erpnext\s+16\./, 'the site has frappe + ERP (private_build is in the image, not installed on the site)');
    assert.equal(kv.dbCharset, 'utf8mb4');
    assert.ok(Number(kv.dbTables) > 500);
    assert.match(kv.dbGrants, /^GRANT ALL PRIVILEGES ON `[^`]+`\.\* TO/, 'the site user owns only its own database');
    for (const k of ['migrate', 'backup', 'restore', 'workerBurst', 'pdfOverlay', 'pdfRc', 'verOverlay', 'verMigrate', 'verRestoreForce']) {
      assert.equal(kv[k], '0', k);
    }
    assert.match(kv.restoredApps, /erpnext/);
    assert.equal(kv.restoredTables, kv.dbTables);
    assert.match(kv.http, /\/api\/method\/ping:200:\{"message":"pong"\}/);
    assert.match(kv.http, /\/login:200/);
    assert.ok(Number(kv.assets) > 0);
    // PDF (patch B, offline)
    assert.match(String(pdf.engine), /chrom/i);
    assert.equal(pdf.wkhtmltopdf, null);
    assert.equal(pdf.chromium, '/usr/bin/chromium');
    assert.equal(pdf.benchChromiumDir, false);
    assert.equal(pdf.benchChromiumDirAfter, false, 'no Chromium download');
    assert.equal(pdf.company, true);
    for (const k of ['valid', 'itemOnPage1', 'docNumberEveryPage', 'headerEveryPage', 'pageNumbers', 'privateImageOnPage1']) {
      assert.equal(pdf.standard[k], true, `standard.${k}`);
    }
    assert.ok(pdf.standard.pages >= 2);
    assert.ok(pdf.jinjaArabic.title && pdf.jinjaArabic.customer && pdf.jinjaArabic.arabicFont);
    assert.equal(pdf.bulk.merged, pdf.bulk.perInvoice.reduce((a: number, b: number) => a + b, 0));
    assert.equal(pdf.emailAttachment.valid, true);
    assert.equal(pdf.landscape.ok, true);
    const near = (a: number[], b: number[]) => a.every((v, i) => Math.abs(v - b[i]) <= 2);
    assert.ok(near(pdf.pageSizes.A4, [595, 842]) && near(pdf.pageSizes.Letter, [612, 792]), JSON.stringify(pdf.pageSizes));
    assert.deepEqual([pdf.password.encrypted, pdf.password.wrong, pdf.password.right > 0, pdf.password.text], [true, 0, true, true]);
    assert.deepEqual(pdf.statementOfAccounts, { Portrait: { pdfs: 1, landscape: false }, Landscape: { pdfs: 1, landscape: true } });
    assert.equal(kv.chromiumAfter, '0', 'no Chromium left after the PDF jobs');
    assert.equal(kv.zombiesAfter, '0', 'tini reaps');
    // version correction overlay
    assert.equal(kv.verFrappe, '16.19.0');
    assert.match(kv.verApps, /erpnext/);
    assert.notEqual(kv.verRestoreNoForce, '0', 'a 16.23.0 backup is a "downgrade" for 16.19.0 without --force (documented)');
    assert.match(kv.verData, /invoices=3 .*installed=16\.19\.0/);
  });

  test('9 Clear build cache: typed confirmation; images and manifests kept', async () => {
    const before = root('BUILDX_CONFIG=/var/lib/baron/buildx docker buildx du --builder baron-builder 2>/dev/null | tail -1');
    api.setPrompter(new ScriptedPrompter([true, 'VM Build']));
    await vscode.commands.executeCommand('baron.builder.prune', { serverId: sid });
    const after = root('BUILDX_CONFIG=/var/lib/baron/buildx docker buildx du --builder baron-builder 2>/dev/null | tail -1');
    assert.match(root(`docker image inspect -f ok baron/frappe:${erpH}`), /ok/);
    assert.match(root(`ls /var/lib/baron/build/${erpH}/manifest.json`), /manifest\.json/);
    notes.push(`9 prune: before "${before.trim()}" → after "${after.trim()}"; image and manifest kept`);
  });

  test('10 server audit and leftovers', async () => {
    const audit = serverAudit().filter((e) => /^build|^builder/.test(String(e.verb)));
    const verbs = new Set(audit.map((e) => e.verb));
    for (const v of ['build-start', 'build-run', 'build-status', 'build-log', 'build-cancel', 'builder-prune']) {
      assert.ok(verbs.has(v), v);
    }
    const left = root([
      'systemctl list-units --all --plain --no-legend "baron-build-*" | wc -l',
      'find /var/lib/baron/build -mindepth 2 -maxdepth 2 \\( -name src -o -name home -o -name spec.json \\) | wc -l',
      'find / -xdev -name "key-*" -path "*baron*" 2>/dev/null | wc -l',
      'ls -A /run/baron-helper/dockercfg 2>/dev/null | wc -l',
      'ls -A /etc/baron/docker-config | wc -l',
      'docker ps -aq --filter ancestor=busybox:1.37 | wc -l',
    ].join('; '));
    root('docker image rm busybox:1.37 >/dev/null 2>&1; true');
    assert.deepEqual(left.trim().split('\n'), ['0', '0', '0', '0', '0', '0'], `${left}\n${root('find / -xdev -name "key-*" -path "*baron*" 2>/dev/null | head; true')}`);
    notes.push(`10 audit build verbs: ${[...verbs].join(', ')} (${audit.length} records); leftovers: units/temp/keys/dockercfg/docker-config/test containers = ${left.trim().split('\n').join('/')}`);
  });
});
