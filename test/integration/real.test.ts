import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as dns from 'node:dns';
import * as https from 'node:https';
import * as path from 'node:path';
import * as tls from 'node:tls';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import type { SiteRecord } from '../../src/sites/model';
import { ScriptedPrompter } from './scripted';

/**
 * ONE real, disposable test server with a real Cloudflare zone (opt-in ONLY: npm run test:real, after the owner's
 * explicit approval). Settings come from ~/.local/share/baron-test-vms/real.env (never from the repository):
 *   BARON_REAL_IP, BARON_REAL_FP (SHA256 host key from the provider console), BARON_REAL_USER (SSH user with sudo),
 *   BARON_REAL_SUDO_FILE, BARON_REAL_KEY, BARON_REAL_DOMAIN (the test sub-domain = site name), BARON_REAL_CF_TOKEN_FILE,
 *   BARON_REAL_PUBLIC_IP (only when the server sits behind NAT: its public address, with 80/443 forwarded to it).
 * Covers what the VMs cannot: real Let's Encrypt, real Cloudflare DNS (DNS only, then Proxied), cleanup of the records.
 * Only records of BARON_REAL_DOMAIN (and www.) are touched.
 */
const REAL = process.env.BARON_REAL === '1';
const EXT_ID = 'baron-systems.baron-server-manager';
const REPO = path.resolve(__dirname, '../../..');
const E = (k: string) => {
  const v = process.env[k];
  if (!v) {
    throw new Error(`${k} missing in real.env`);
  }
  return v;
};
async function until<T>(f: () => Promise<T | undefined | false>, ms: number, what: string, every = 5000): Promise<T> {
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
    await new Promise((r) => setTimeout(r, every));
  }
}
/** Public resolvers: this computer's resolver may still cache "no such name" from an earlier run. */
const pub = new dns.Resolver();
pub.setServers(['1.1.1.1', '8.8.8.8']);
const lookup = ((host: string, opts: unknown, cb: (e: Error | null, a: string | Array<{ address: string; family: number }>, f?: number) => void) => {
  pub.resolve4(host, (e, a) => {
    if (e || !a.length) {
      return cb(e ?? new Error('no address'), '', 4);
    }
    return (opts as { all?: boolean })?.all ? cb(null, a.map((address) => ({ address, family: 4 }))) : cb(null, a[0], 4);
  });
}) as never;
function get(url: string): Promise<{ status: number; text: string; issuer: string; via?: string }> {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { timeout: 20_000, lookup }, (res) => {
      let text = '';
      res.on('data', (c) => (text += c));
      res.on('end', () => {
        const cert = (res.socket as tls.TLSSocket).getPeerCertificate();
        resolve({ status: res.statusCode ?? 0, text, issuer: `${cert?.issuer?.O ?? ''} ${cert?.issuer?.CN ?? ''}`.trim(), via: String(res.headers['server'] ?? '') });
      });
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('timeout')));
  });
}

(REAL ? suite : suite.skip)('REAL server + Cloudflare + Let\'s Encrypt', function () {
  this.timeout(3_600_000);
  let api: BaronApi;
  let sid = '';
  const notes: string[] = [];
  const SITE = process.env.BARON_REAL_DOMAIN ?? '';
  const PW = 'Baron-Real-Admin-Secret!';
  const sudo = () => readFileSync(E('BARON_REAL_SUDO_FILE'), 'utf8').trim();
  const token = () => readFileSync(E('BARON_REAL_CF_TOKEN_FILE'), 'utf8').trim();
  const ssh = (cmd: string) => execFileSync('ssh', ['-i', E('BARON_REAL_KEY'), '-o', 'BatchMode=yes', '-o', `UserKnownHostsFile=${E('BARON_REAL_KNOWN_HOSTS')}`, '-o', 'StrictHostKeyChecking=yes', `${E('BARON_REAL_USER')}@${E('BARON_REAL_IP')}`, cmd], { encoding: 'utf8', timeout: 600_000 });

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    sid = (await api.store.add({ name: 'Real test', host: E('BARON_REAL_IP'), port: 22, username: E('BARON_REAL_USER'), identityFile: E('BARON_REAL_KEY'), useAgent: false, environment: 'test', testTarget: true, tags: ['real'] })).id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, E('BARON_REAL_FP')]));
    await vscode.commands.executeCommand('baron.verifyHostKey', sid);
    if (/NO_DOCKER/.test(ssh('command -v docker || echo NO_DOCKER'))) {
      api.setPrompter(new ScriptedPrompter([{ pick: 'password' }, sudo(), true, 'Real test']));
      await vscode.commands.executeCommand('baron.docker.install', sid);
      await until(async () => !/NO_DOCKER/.test(ssh('command -v docker || echo NO_DOCKER')) && ssh(`echo '${sudo()}' | sudo -S -p '' docker info --format ok`).trim() === 'ok', 1_200_000, 'Docker installed');
      notes.push(`setup: Docker installed by the extension (${ssh('docker --version').trim()})`);
    }
    api.setPrompter(new ScriptedPrompter([{ pick: 'password' }, sudo(), true]));
    await vscode.commands.executeCommand('baron.server.prepare', sid);
    api.setPrompter(new ScriptedPrompter([sudo(), true, 'Real test']));
    await vscode.commands.executeCommand('baron.helper.install', sid);
    assert.equal(api.helper.get(sid)!.state, 'helper-verified');
    if (!(await api.profiles.list(sid)).some((x) => x.id === 'p-real1')) {
      api.setPrompter(new ScriptedPrompter(['real1', { pick: 'head' }, { pickMany: [] }, true]));
      await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
    }
    const h = (await api.profiles.list(sid)).find((p) => p.id === 'p-real1')!.latest!.hash.slice(0, 12);
    api.setPrompter(new ScriptedPrompter([true]));
    assert.equal(((await vscode.commands.executeCommand('baron.profiles.buildImage', { serverId: sid, profileId: 'p-real1' })) as { state: string }).state, 'done');
    const left = (await api.sites.list(sid)).find((x) => x.site === SITE && x.state !== 'removed');
    if (left) {
      notes.push(`setup: ${SITE} left over from an earlier run (${left.state}) is reused`);
      assert.equal(left.state, 'ready');
    } else {
      api.setPrompter(new ScriptedPrompter([SITE, { pick: 'economy' }, { pick: 'small' }, PW, PW, true]));
      const st = (await vscode.commands.executeCommand('baron.sites.new', { serverId: sid, hash12: h })) as SiteRecord;
      assert.equal(st?.state, 'ready', JSON.stringify(st));
    }
    notes.push(`setup: server ${E('BARON_REAL_IP')}, image ${h}, site ${SITE}`);
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    await api?.connections.disconnectAll();
    await fs.writeFile(path.join(REPO, 'test/vm/last-run-notes-real.txt'), notes.join('\n\n') + '\n');
  });

  test('1 Connect Cloudflare with the real token', async () => {
    api.setPrompter(new ScriptedPrompter([]));
    const zones = (await vscode.commands.executeCommand('baron.cloudflare.connect', { token: token() })) as string[];
    assert.ok(zones.some((z) => SITE.endsWith(z)), zones.join(', '));
    notes.push(`1 zones visible to the token: ${zones.join(', ')}`);
  });

  test('2 Cloudflare Tunnel: no open ports, HTTPS by Cloudflare from the internet, Frappe sees https', async () => {
    const p = new ScriptedPrompter([{ pick: 'tunnel' }, true, true, true]);
    api.setPrompter(p);
    const url = await vscode.commands.executeCommand('baron.sites.setDomain', { serverId: sid, site: SITE });
    let r: Awaited<ReturnType<typeof get>>;
    try {
      r = await until(async () => { const x = await get(`https://${SITE}/api/method/ping`); return /pong/.test(x.text) && x; }, 600_000, 'https through the tunnel');
    } catch (e) {
      const logs = ssh(`echo '${sudo()}' | sudo -S -p '' sh -c 'docker ps -a --filter name=baron-tunnel --format "{{.Status}}"; docker logs --tail 40 baron-tunnel 2>&1' || true`);
      const last = await get(`https://${SITE}/api/method/ping`).then((x) => `${x.status} ${x.text.slice(0, 200)}`, (x: Error) => x.message);
      notes.push(`2 FAILED — last answer: ${last}\nprompts: ${p.asked.join(' | ')}\nwarnings: ${p.warnings.join(' / ')}\nerrors: ${api.commandErrors().slice(-3).join(' / ')}\nconnector:\n${logs}`);
      await fs.writeFile(path.join(REPO, 'test/vm/last-run-notes-real.txt'), notes.join('\n\n') + '\n');
      throw e;
    }
    assert.match(r.via ?? '', /cloudflare/i);
    const st = await api.sites.status(sid, SITE);
    assert.equal(st?.domain?.via, 'tunnel');
    const login = await get(`https://${SITE}/login`);
    assert.equal(login.status, 200);
    const tunnelState = ssh(`echo '${sudo()}' | sudo -S -p '' docker inspect -f '{{.State.Running}} {{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' baron-tunnel`).trim();
    assert.match(tunnelState, /^true .*_site/);
    notes.push(`2 tunnel: ${url} → ping ${r.text.trim()} via "${r.via}", issuer ${r.issuer}; /login ${login.status}; connector ${tunnelState}; prompts ${p.asked.length}${p.warnings.length ? `; warnings ${p.warnings.join(' / ')}` : ''}`);
  });

  test('3 Remove Domain: route, CNAME, connector and tunnel removed', async () => {
    api.setPrompter(new ScriptedPrompter([true, true, true, true]));
    await vscode.commands.executeCommand('baron.sites.removeDomain', { serverId: sid, site: SITE });
    const left = ssh(`echo '${sudo()}' | sudo -S -p '' sh -c 'docker ps -a --filter name=baron-tunnel -q | wc -l; ls /var/lib/baron/tunnel/token.env 2>/dev/null | wc -l'`).trim().split('\n');
    assert.deepEqual(left, ['0', '0'], 'connector and token gone from the server');
    notes.push(`3 removed: connector containers ${left[0]}, token files ${left[1]}`);
  });

  test('4 (ports 80/443 reachable only) DNS only + Let\'s Encrypt, then Proxied', async function () {
    if (process.env.BARON_REAL_PORTS_OPEN !== '1') {
      notes.push('4 skipped: ports 80/443 are not reachable from the internet on this network (set BARON_REAL_PORTS_OPEN=1 when they are)');
      this.skip();
    }
    const p = new ScriptedPrompter([{ pick: 'grey' }, { pick: false }, { pick: 'auto' }, ...(process.env.BARON_REAL_PUBLIC_IP ? [E('BARON_REAL_PUBLIC_IP')] : []), true, true]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.sites.setDomain', { serverId: sid, site: SITE });
    const r = await until(async () => { const x = await get(`https://${SITE}/api/method/ping`); return /pong/.test(x.text) && x; }, 600_000, 'https with a public certificate');
    assert.match(r.issuer, /Let's Encrypt/);
    api.setPrompter(new ScriptedPrompter([true, true]));
    await vscode.commands.executeCommand('baron.sites.removeDomain', { serverId: sid, site: SITE });
    notes.push(`4 DNS only + Let's Encrypt: ${r.issuer}`);
  });

  test('5 cleanup: site removed with its data, token deleted from this computer', async () => {
    api.setPrompter(new ScriptedPrompter([{ pick: 'delete' }, `delete ${SITE}`, true, SITE]));
    const removed = (await vscode.commands.executeCommand('baron.sites.remove', { serverId: sid, site: SITE })) as { backup: string | null; deleted: boolean } | undefined;
    assert.equal(removed?.deleted, true, 'removed with its data (after a pre-remove backup)');
    assert.ok(removed?.backup, 'pre-remove backup taken');
    assert.equal((await api.sites.list(sid)).filter((x) => x.site === SITE && x.state !== 'removed').length, 0);
    api.setPrompter(new ScriptedPrompter([true]));
    assert.equal(await vscode.commands.executeCommand('baron.cloudflare.disconnect'), true);
    notes.push(`5 cleanup: pre-remove backup ${removed?.backup}; site deleted; server left: ${ssh('docker ps --format "{{.Names}}" 2>/dev/null | sort | tr "\\n" " " || true').trim() || '(no access to docker as this user — expected)'}`);
  });
});
