import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs, readFileSync } from 'node:fs';
import * as https from 'node:https';
import * as http from 'node:http';
import * as path from 'node:path';
import * as vscode from 'vscode';
import type { BaronApi } from '../../src/extension';
import type { SiteRecord } from '../../src/sites/model';
import { CF_FAKE_TOKEN, fakeCloudflareServer } from '../fakes/cloudflare';
import { Answer, ScriptedPrompter } from './scripted';

/**
 * Phase 5 on a REAL VM (opt-in: npm run test:vm5; reset baron-test-build first). Domains and HTTPS through the Baron
 * proxy (Caddy) with the INTERNAL certificate authority: the VM has no public DNS name, so Let's Encrypt cannot issue
 * here (the DNS refusal for Let's Encrypt is tested with real public DNS). Names are sent to the VM with a fixed address
 * (like curl --resolve) and the proxy's own root certificate is trusted for the requests.
 */
const VM = process.env.BARON_VM_TESTS === '1';
const EXT_ID = 'baron-systems.baron-server-manager';
const REPO = path.resolve(__dirname, '../../..');
const SCRIPT = path.join(REPO, 'test/vm/baron-vms.sh');
const VMNAME = 'baron-test-build';
const ERP = 'erp.example.com';
const SHOP = 'shop.example.com';
const PW = 'Baron-Admin-5-Secret!';

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
function vmsh(cmd: string, timeout = 900_000, input?: string): string {
  return execFileSync(SCRIPT, ['ssh', VMNAME, cmd], { input, encoding: 'utf8', timeout, maxBuffer: 256 * 1024 * 1024 });
}
async function until<T>(f: () => Promise<T | undefined | false>, ms: number, what: string, every = 3000): Promise<T> {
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

interface Reply { status: number; headers: http.IncomingHttpHeaders; text: string; issuer?: string; cookies: string[] }

(VM ? suite : suite.skip)('Phase 5 on a REAL VM: domains and HTTPS', function () {
  this.timeout(3_600_000);
  let api: BaronApi;
  let sid = '';
  let h12 = '';
  let ca = '';
  const notes: string[] = [];
  const IP = process.env.BARON_VM_BUILD_IP!;
  const FP = process.env.BARON_VM_BUILD_FP!;
  const pw = () => readFileSync(process.env.BARON_VM_SUDO_PASSWORD_FILE!, 'utf8').trim();
  const root = (cmd: string, timeout?: number) => vmsh(`echo '${pw()}' | sudo -S -p '' bash -c ${shq(cmd)}`, timeout);
  const status = async (site: string) => (await api.sites.status(sid, site))!;
  /** A request to <host> sent to the VM's address (like curl --resolve), trusting only the proxy's internal root. */
  const req = (scheme: 'http' | 'https', host: string, p: string, init: { method?: string; body?: string; cookies?: string[] } = {}): Promise<Reply> =>
    new Promise((resolve, reject) => {
      const mod = scheme === 'https' ? https : http;
      const r = mod.request({
        host: IP, port: scheme === 'https' ? 443 : 80, path: p, method: init.method ?? 'GET', servername: host, ca: ca || undefined,
        headers: { host, ...(init.body ? { 'content-type': 'application/json' } : {}), ...(init.cookies?.length ? { cookie: init.cookies.join('; ') } : {}) },
        timeout: 30_000,
      }, (res) => {
        let text = '';
        res.on('data', (c) => (text += c));
        res.on('end', () => {
          const cert = scheme === 'https' ? (res.socket as unknown as { getPeerCertificate(): { issuer?: { CN?: string } } }).getPeerCertificate() : undefined;
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, issuer: cert?.issuer?.CN, cookies: (res.headers['set-cookie'] ?? []).map((c) => c.split(';')[0]) });
        });
      });
      r.on('error', reject);
      r.on('timeout', () => r.destroy(new Error('timeout')));
      if (init.body) {
        r.write(init.body);
      }
      r.end();
    });
  const login = async (host: string) => {
    const r = await req('https', host, '/api/method/login', { method: 'POST', body: JSON.stringify({ usr: 'Administrator', pwd: PW }) });
    assert.match(r.text, /Logged In/, `${host} login`);
    return r.cookies;
  };
  const newSite = async (name: string, apps: string[]) => {
    api.setPrompter(new ScriptedPrompter([name, { pick: 'economy' }, { pick: 'small' }, { pickMany: apps }, PW, PW, true]));
    const st = (await vscode.commands.executeCommand('baron.sites.new', { serverId: sid, hash12: h12 })) as SiteRecord;
    assert.equal(st?.state, 'ready', JSON.stringify(st));
  };
  const setDomain = async (site: string, www: boolean, tls: 'auto' | 'internal', extra: Answer[] = [true]) => {
    api.setPrompter(new ScriptedPrompter([{ pick: www }, { pick: tls }, ...extra]));
    return (await vscode.commands.executeCommand('baron.sites.setDomain', { serverId: sid, site })) as string | undefined;
  };
  const proxyNets = () => root("docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' baron-proxy").trim().split(' ').sort();

  suiteSetup(async () => {
    api = await vscode.extensions.getExtension<BaronApi>(EXT_ID)!.activate();
    for (const s of api.store.list()) {
      await api.store.remove(s.id);
    }
    for (const a of api.apps.list()) {
      await api.apps.remove(a.id);
    }
    try {
      root('systemctl start apt-daily.service apt-daily-upgrade.service', 1_800_000);
    } catch {
      /* the session may drop when dbus/ssh restart */
    }
    await until(async () => root("pgrep -fc '[/]usr/bin/unattended-upgrade|[a]pt.systemd.daily|[/]usr/bin/dpkg|[a]pt-get' || true", 30_000).trim() === '0'
      && root('systemctl is-active apt-daily.service apt-daily-upgrade.service | grep -cx -e active -e activating || true', 30_000).trim() === '0'
      && root('docker info --format ok', 30_000).trim() === 'ok', 1_800_000, 'automatic updates finished and Docker up', 10_000);
    sid = (await api.store.add({ name: 'VM Build', host: IP, port: 22, username: 'baron', identityFile: process.env.BARON_VM_KEY!, useAgent: false, environment: 'test', testTarget: true, tags: ['vm'] })).id;
    api.setPrompter(new ScriptedPrompter([{ pick: 'manual' }, FP]));
    await vscode.commands.executeCommand('baron.verifyHostKey', sid);
    api.setPrompter(new ScriptedPrompter([{ pick: 'password' }, pw(), true]));
    await vscode.commands.executeCommand('baron.server.prepare', sid);
    api.setPrompter(new ScriptedPrompter([pw(), true, 'VM Build']));
    await vscode.commands.executeCommand('baron.helper.install', sid);
    assert.equal(api.helper.get(sid)!.state, 'helper-verified');
    const keep = { keep: true } as const;
    api.setPrompter(new ScriptedPrompter([{ pick: 0 }, keep, keep, keep, keep, { pick: 'public' }, keep, keep]));
    await vscode.commands.executeCommand('baron.apps.add');
    api.setPrompter(new ScriptedPrompter(['sites erp', { pick: 'head' }, { pickMany: ['erpnext — Trade'] }, { pick: 'head' }, true]));
    await vscode.commands.executeCommand('baron.profiles.new', { serverId: sid });
    h12 = (await api.profiles.list(sid)).find((p) => p.id === 'p-sites-erp')!.latest!.hash.slice(0, 12);
    api.setPrompter(new ScriptedPrompter([true]));
    const st = (await vscode.commands.executeCommand('baron.profiles.buildImage', { serverId: sid, profileId: 'p-sites-erp' })) as { state: string };
    assert.equal(st.state, 'done', 'image built');
    await newSite(ERP, ['erpnext']);
    await newSite(SHOP, []);
    notes.push(`setup: image baron/frappe:${h12}; sites ${ERP} (erpnext) and ${SHOP} (frappe only), Economy/Small`);
  });

  suiteTeardown(async () => {
    api?.setPrompter(undefined);
    await api?.connections.disconnectAll();
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
    await fs.writeFile(path.join(REPO, 'test/vm/last-run-notes-5.txt'), notes.join('\n\n') + '\n');
  });

  test('1 ports 80/443 in use by something else → refused with the culprit; nothing created', async () => {
    root('docker rm -f baron-test-port80 >/dev/null 2>&1; docker run -d --name baron-test-port80 -p 80:80 busybox:1.37 httpd -f -p 80 >/dev/null');
    try {
      const p = new ScriptedPrompter([{ pick: false }, { pick: 'internal' }]);
      api.setPrompter(p);
      await vscode.commands.executeCommand('baron.sites.setDomain', { serverId: sid, site: ERP });
      const st = await api.sites.proxyStatus(sid);
      assert.equal(st.proxy.exists, false);
      assert.deepEqual(st.portsBusy.map((b) => b.port), [80]);
      assert.equal(p.remaining, 0);
      assert.equal(root('ls /var/lib/baron/proxy 2>&1 || true').includes('compose.yaml'), false);
      notes.push(`1 port 80 busy → proxy-status portsBusy ${JSON.stringify(st.portsBusy)}; Set Domain refused before any approval; no proxy created`);
    } finally {
      root('docker rm -f baron-test-port80 >/dev/null 2>&1; docker image rm busybox:1.37 >/dev/null 2>&1; true');
    }
  });

  test("2 Let's Encrypt is refused while DNS does not point to the server (real public DNS); nothing changed", async () => {
    const p = new ScriptedPrompter([{ pick: false }, { pick: 'auto' }]);
    api.setPrompter(p);
    await vscode.commands.executeCommand('baron.sites.setDomain', { serverId: sid, site: ERP });
    const doc = vscode.workspace.textDocuments.filter((d) => d.uri.scheme === 'baron-doc' && d.getText().includes('DNS is not ready for HTTPS')).pop();
    assert.ok(doc, 'DNS explanation shown');
    assert.match(doc.getText(), new RegExp(`\`erp\\.example\\.com\`: points to (nothing \\(no A/AAAA record\\)|[0-9a-f.:, ]+) — needs an A record → ${IP.replace(/\./g, '\\.')}\\n`),
      'only the server\'s real address (no Docker bridges)');
    assert.equal((await status(ERP)).domain ?? null, null);
    assert.equal((await api.sites.proxyStatus(sid)).proxy.exists, false);
    notes.push(`2 Let's Encrypt + public DNS of ${ERP}: ${doc.getText().split('\n').find((l) => l.startsWith('- `'))}`);
  });

  test('3 Set Domain (internal certificate, www): HTTPS, redirects, Frappe behind the proxy, realtime', async () => {
    const url = await setDomain(ERP, true, 'internal');
    assert.equal(url, `https://${ERP}`);
    ca = root('docker exec baron-proxy cat /data/caddy/pki/authorities/local/root.crt');
    assert.match(ca, /BEGIN CERTIFICATE/);
    const ping = await until(async () => { const r = await req('https', ERP, '/api/method/ping'); return /pong/.test(r.text) && r; }, 120_000, 'https ping', 2000);
    assert.match(ping.issuer ?? '', /Caddy Local Authority/);
    const plain = await req('http', ERP, '/login');
    assert.equal(plain.status, 308);
    assert.equal(plain.headers.location, `https://${ERP}/login`);
    const www = await req('https', `www.${ERP}`, '/app?x=1');
    assert.equal(www.status, 301);
    assert.equal(www.headers.location, `https://${ERP}/app?x=1`);
    const loginPage = await req('https', ERP, '/login');
    assert.equal(loginPage.status, 200);
    const css = /\/assets\/[^"]+\.css/.exec(loginPage.text)![0];
    assert.equal((await req('https', ERP, css)).status, 200);
    assert.match((await req('https', ERP, '/socket.io/?EIO=4&transport=polling')).text, /"sid":/);
    const who = await req('https', ERP, '/api/method/frappe.auth.get_logged_user', { cookies: await login(ERP) });
    assert.match(who.text, /Administrator/);
    assert.equal(JSON.parse(root(`docker exec baron-erp-example-com-backend-1 cat /home/frappe/frappe-bench/sites/${ERP}/site_config.json`)).host_name, `https://${ERP}`);
    const listen = root("ss -ltnH '( sport = :80 or sport = :443 )' | awk '{print $4}' | sort -u").trim();
    const tunnel = (await vscode.commands.executeCommand('baron.sites.open', { serverId: sid, site: ERP, noBrowser: true })) as string;
    notes.push(`3 ${ERP}: https ping ${ping.text.trim()} (issuer ${ping.issuer}); http → ${plain.status} ${plain.headers.location}; www → ${www.status} ${www.headers.location}; css 200; socket.io ok; logged in as ${who.text.trim()}; listening ${listen.replace(/\n/g, ', ')}; tunnel still ${tunnel}`);
  });

  test('4 a second site with its own domain: the proxy routes each name to its own site and joins only their networks', async () => {
    await setDomain(SHOP, false, 'internal');
    await until(async () => /pong/.test((await req('https', SHOP, '/api/method/ping')).text), 120_000, 'shop https', 2000);
    const vErp = await req('https', ERP, '/api/method/frappe.utils.change_log.get_versions', { cookies: await login(ERP) });
    const vShop = await req('https', SHOP, '/api/method/frappe.utils.change_log.get_versions', { cookies: await login(SHOP) });
    assert.match(vErp.text, /"erpnext"/);
    assert.doesNotMatch(vShop.text, /"erpnext"/);
    assert.deepEqual(proxyNets(), ['baron-erp-example-com_site', 'baron-proxy_default', 'baron-shop-example-com_site']);
    const ps = await api.sites.proxyStatus(sid);
    assert.deepEqual(ps.domains.map((d) => [d.site, d.tls, /Caddy Local Authority/.test(d.certificate?.issuer ?? ''), !!d.certificate?.notAfter]).sort(),
      [[ERP, 'internal', true, true], [SHOP, 'internal', true, true]]);
    notes.push(`4 routing: ${ERP} apps ${Object.keys(JSON.parse(vErp.text).message).join('+')}, ${SHOP} apps ${Object.keys(JSON.parse(vShop.text).message).join('+')}; proxy networks ${proxyNets().join(', ')}; certificates ${ps.domains.map((d) => `${d.site} until ${d.certificate?.notAfter}`).join('; ')}`);
  });

  test('5 Remove Domain: back to the tunnel; the proxy leaves that site network; the other domain keeps working', async () => {
    api.setPrompter(new ScriptedPrompter([true]));
    await vscode.commands.executeCommand('baron.sites.removeDomain', { serverId: sid, site: SHOP });
    assert.equal((await status(SHOP)).domain ?? null, null);
    assert.deepEqual(proxyNets(), ['baron-erp-example-com_site', 'baron-proxy_default']);
    const gone = await req('https', SHOP, '/api/method/ping').then((r) => `status ${r.status}`, (e: Error) => `refused (${e.message.slice(0, 60)})`);
    assert.doesNotMatch(gone, /status 200/);
    assert.match((await req('https', ERP, '/api/method/ping')).text, /pong/);
    assert.equal(JSON.parse(root(`docker exec baron-shop-example-com-backend-1 cat /home/frappe/frappe-bench/sites/${SHOP}/site_config.json`)).host_name, '');
    const tunnel = (await vscode.commands.executeCommand('baron.sites.open', { serverId: sid, site: SHOP, noBrowser: true })) as string;
    assert.match(tunnel, /^http:\/\/127\.0\.0\.1:\d+$/);
    notes.push(`5 ${SHOP} domain removed → https ${gone}; ${ERP} still pong; Open Site → ${tunnel}`);
  });

  test('6 after a server reboot the proxy and HTTPS come back', async () => {
    api.tunnels.dispose();
    await api.connections.disconnectAll();
    try {
      root('systemctl reboot', 20_000);
    } catch {
      /* the connection drops */
    }
    await new Promise((r) => setTimeout(r, 20_000));
    await until(async () => vmsh('uptime', 15_000).includes('up'), 300_000, 'VM back');
    const ping = await until(async () => { const r = await req('https', ERP, '/api/method/ping'); return /pong/.test(r.text) && r.text; }, 300_000, 'https after reboot', 3000);
    notes.push(`6 reboot → https://${ERP} ${ping.trim()}`);
  });

  test('7 removing a site removes its domain; the proxy stays for the others', async () => {
    api.setPrompter(new ScriptedPrompter([{ pick: 'delete' }, `delete ${ERP}`, true, ERP]));
    await vscode.commands.executeCommand('baron.sites.remove', { serverId: sid, site: ERP });
    const left = root('ls /var/lib/baron/proxy/caddy/sites | wc -l; docker ps --filter name=baron-proxy --format "{{.Status}}" | wc -l').trim().split('\n');
    assert.deepEqual(left, ['0', '1']);
    assert.deepEqual(proxyNets(), ['baron-proxy_default']);
    notes.push(`7 ${ERP} removed with its data → proxy site files ${left[0]}, proxy running ${left[1]}, networks ${proxyNets().join(', ')}`);
  });

  test('8 Cloudflare (fake API): connect, records planned and created (conflicts only with the typed name), removed with the domain', async () => {
    const cf = await fakeCloudflareServer([{ id: 'z1', name: 'example.com' }], [
      { id: 'old-a', type: 'A', name: SHOP, content: '198.51.100.9', proxied: false },
      { id: 'old-aaaa', type: 'AAAA', name: SHOP, content: '2a01:4f8::99', proxied: false },
      { id: 'other', type: 'A', name: 'mail.example.com', content: '198.51.100.20', proxied: false },
    ]);
    process.env.BARON_CLOUDFLARE_API = cf.url;
    try {
      api.setPrompter(new ScriptedPrompter([]));
      assert.deepEqual(await vscode.commands.executeCommand('baron.cloudflare.connect', { token: CF_FAKE_TOKEN }), ['example.com']);
      // the VM has only private addresses → the public IP is asked for (NAT / cloud instances)
      const p = new ScriptedPrompter([{ pick: 'grey' }, { pick: false }, { pick: 'internal' }, '203.0.113.10', true, SHOP, true]);
      api.setPrompter(p);
      await vscode.commands.executeCommand('baron.sites.setDomain', { serverId: sid, site: SHOP });
      assert.equal(p.remaining, 0, p.asked.join(' | '));
      const shop = cf.records.filter((r) => r.name === SHOP);
      assert.deepEqual(shop.map((r) => [r.type, r.content, r.proxied, r.comment]), [['A', '203.0.113.10', false, `baron-server-manager:${SHOP}`]]);
      assert.ok(cf.records.some((r) => r.id === 'other'), 'other records untouched');
      await until(async () => /pong/.test((await req('https', SHOP, '/api/method/ping')).text), 120_000, 'shop https', 2000);
      api.setPrompter(new ScriptedPrompter([true, true]));
      await vscode.commands.executeCommand('baron.sites.removeDomain', { serverId: sid, site: SHOP });
      assert.deepEqual(cf.records.map((r) => r.id), ['other'], 'only Baron\'s records are deleted');
      const audit = await fs.readFile(api.audit.path, 'utf8').catch(() => '');
      assert.ok(!audit.includes(CF_FAKE_TOKEN), 'the token is never logged');
      api.setPrompter(new ScriptedPrompter([true]));
      assert.equal(await vscode.commands.executeCommand('baron.cloudflare.disconnect'), true);
      notes.push(`8 Cloudflare fake: conflicts A/AAAA replaced after typed name; A ${SHOP} → 203.0.113.10 (DNS only, Baron comment); https ok; Remove Domain deleted only Baron's record; token not in the audit log`);
    } finally {
      delete process.env.BARON_CLOUDFLARE_API;
      await cf.close();
    }
  });
});
