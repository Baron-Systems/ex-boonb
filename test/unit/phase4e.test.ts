import * as assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { gunzipSync, gzipSync } from 'node:zlib';
import { renderSite } from '../../src/commands/siteCommands';
import { HELPER_SHA256, HELPER_SOURCE } from '../../src/helper/helperSource.generated';
import { HELPER_INSTALL_SCRIPT, HELPER_REMOVE_SCRIPT } from '../../src/helper/scripts';
import { CATALOG, checkArgs, helperArgv, OP_HELPER_INSTALL, OP_H_SITE_CREATE, OP_H_SITE_LOG, OP_H_SITE_REMOVE, OP_H_SITE_START } from '../../src/ops/catalog';
import { checkSiteName, SITE_NAME_RE, SiteRecord, TIERS } from '../../src/sites/model';
import { SiteService } from '../../src/sites/SiteService';
import { remoteCommand } from '../../src/transport/ConnectionManager';
import { tunnelArgs } from '../../src/transport/ssh/sshArgs';
import { validInput } from './fixtures';

const SITE = 'erp.example.com';
const block = (name: string) => new RegExp(`^${name} = r'''([\\s\\S]*?)'''$`, 'm').exec(HELPER_SOURCE)![1];

suite('4e: site names, operations and templates', () => {
  test('site name = final domain: lowercase, at least one dot, no tricks; same rule as the helper', () => {
    for (const ok of ['erp.example.com', 'a1.b2.co', 'my-erp.example.sa', 'x.yz']) {
      assert.equal(checkSiteName(ok), undefined, ok);
    }
    for (const bad of ['localhost', 'Erp.example.com', '-a.example.com', 'a-.example.com', 'a..example.com', 'erp.example.com.', 'erp_x.example.com',
      'erp.example.com;id', 'erp example.com', `${'e'.repeat(70)}.com`, '../etc', '']) {
      assert.ok(checkSiteName(bad), bad);
    }
    const py = /"site": re\.compile\(r"(.*?)"\)/.exec(HELPER_SOURCE)![1];
    assert.equal(SITE_NAME_RE.source, `^${py}$`, 'extension and helper use the same grammar');
  });

  test('site operations: catalogued, validated, risk levels; site-create and tunnel-up take secret stdin', () => {
    const args = [SITE, 'ab12cd34ef56', 'economy', 'small', 'erpnext', 'docker.io/library'];
    assert.equal(checkArgs(OP_H_SITE_CREATE, args), undefined);
    for (const [i, v] of [[0, 'Erp.example.com'], [1, 'ab12'], [2, 'shared'], [3, 'huge'], [4, 'erpnext;id'], [4, 'Erp'], [5, 'https://docker.io']] as const) {
      const a = [...args];
      a[i] = v;
      assert.ok(checkArgs(OP_H_SITE_CREATE, a), `${i}=${v}`);
    }
    assert.equal(OP_H_SITE_CREATE.risk, 'change');
    assert.equal(OP_H_SITE_REMOVE.risk, 'destructive');
    assert.equal(OP_H_SITE_CREATE.helper!.secretStdin, true);
    assert.deepEqual([...CATALOG.values()].filter((o) => o.helper?.secretStdin).map((o) => o.id), ['helper.site-create', 'helper.tunnel-up', 'helper.offsite-config', 'helper.backup-import'], 'secrets on stdin: the Administrator password, the tunnel token (0.11.0) and the offsite backup key (0.12.0) only');
    assert.equal(remoteCommand(OP_H_SITE_CREATE, args), `sudo -n /opt/baron/bin/baron-helper 'site-create' ${args.map((x) => `'${x}'`).join(' ')}`);
    assert.doesNotMatch(remoteCommand(OP_H_SITE_CREATE, args), /assword/);
    assert.deepEqual(helperArgv(OP_H_SITE_REMOVE.helper!, [SITE, '1']), [SITE, '--delete-data']);
    assert.deepEqual(helperArgv(OP_H_SITE_REMOVE.helper!, [SITE, '0']), [SITE]);
    assert.deepEqual(helperArgv(OP_H_SITE_LOG.helper!, [SITE, '1']), [SITE, '--follow']);
    assert.ok(checkArgs(OP_H_SITE_START, ['$(id).example.com']));
  });

  test('compose template: frontend on 127.0.0.1 only; no privileged, host network/pid, docker socket or host paths', () => {
    const compose = block('COMPOSE');
    const ports = [...compose.matchAll(/ports: \[(.*)\]/g)].map((m) => m[1]);
    assert.deepEqual(ports, ['"127.0.0.1:{port}:8080"'], 'one published port, loopback only');
    const all = compose + block('COMPOSE_DB') + block('SHARED_DB_COMPOSE');
    assert.doesNotMatch(all, /privileged|network_mode|pid:|ipc:|docker\.sock|cap_add|devices|:\/host/);
    const sources = [...all.matchAll(/^\s+- ([^:\s]+):\S+/gm)].map((m) => m[1]);
    assert.ok(sources.length >= 6);
    for (const src of sources) {
      assert.match(src, /^(sites|logs|db|data|\.\/nginx\.conf|\.\/secrets\/[a-z_]+)$/, `mount source ${src}: only named volumes or files of the site directory`);
    }
    assert.match(compose, /cap_drop: \[ALL\]/);
    assert.match(compose, /user: "1000:1000"/);
    assert.match(compose, /restart: unless-stopped/);
    for (const svc of ['backend', 'websocket', 'worker', 'scheduler', 'frontend', 'redis-cache', 'redis-queue']) {
      assert.match(compose, new RegExp(`^  ${svc}:$`, 'm'), svc);
    }
    assert.match(compose, /allkeys-lru/);
    assert.match(compose, /noeviction/);
    const nginx = block('NGINX_CONF');
    assert.match(nginx, /proxy_set_header X-Frappe-Site-Name \{site\};/);
    assert.match(nginx, /listen 8080;/);
    // 1.0.0: Docker's DNS per request — a restarted backend may get another address (a fixed upstream answered 502)
    assert.match(nginx, /resolver 127\.0\.0\.11 valid=10s ipv6=off;/);
    assert.doesNotMatch(nginx, /upstream |proxy_pass http:/);
    assert.match(nginx, /set \$baron_backend http:\/\/backend:8000;\s+proxy_pass \$baron_backend;/);
    assert.match(nginx, /set \$baron_ws http:\/\/websocket:9000;\s+proxy_pass \$baron_ws;/);
    assert.match(block('SITE_SETUP_SCRIPT'), /json\.load\(open\("\/run\/baron\/setup\.json"\)\)/, 'secrets from a mounted file, never argv');
  });

  test('tunnel: one local forward to 127.0.0.1 on the server, no shell, no sharing; forwarding is not cleared', () => {
    const server = { ...validInput(), id: '6f1c2c0e-3d7a-4b4e-9a51-0d6c1e2f3a4b', status: 'verified', hostKey: { algorithm: 'ssh-ed25519', sha256: 'SHA256:x', method: 'manual', verifiedAt: 'x' } };
    const { args } = tunnelArgs(server as never, { knownHostsFile: '/tmp/kh', controlDir: '/tmp/cm' }, { connectTimeoutSec: 10, controlPersistSec: 60 }, 43210, 18000);
    assert.equal(args[0], '-N');
    assert.deepEqual(args.slice(-2), ['-L', '127.0.0.1:43210:127.0.0.1:18000']);
    const opts = args.filter((_, i) => args[i - 1] === '-o');
    assert.ok(opts.includes('ClearAllForwardings=no') && !opts.includes('ClearAllForwardings=yes'));
    assert.ok(opts.includes('ControlMaster=no') && opts.includes('ControlPath=none') && opts.includes('ExitOnForwardFailure=yes'));
    assert.ok(opts.includes('StrictHostKeyChecking=yes') && opts.includes('UserKnownHostsFile=/tmp/kh') && opts.includes('ForwardAgent=no'));
  });

  test('render a site; tiers match the helper', () => {
    const s: SiteRecord = {
      site: SITE, slug: 'erp-example-com', project: 'baron-erp-example-com', image: 'baron/frappe:ab12cd34ef56', hash12: 'ab12cd34ef56', mode: 'economy',
      tier: 'small', apps: ['erpnext'], subnet: '10.210.0.0/27', port: 18000, state: 'ready', createdAt: 'x', createdIn: 190,
      services: [{ Service: 'backend', Name: 'b', ID: 'x', State: 'running', Status: 'Up 1 minute' }],
    };
    const md = renderSite(s);
    assert.match(md, /State: \*\*ready\*\*/);
    assert.match(md, /127\.0\.0\.1:18000/);
    assert.match(md, /backend: running/);
    for (const [t, v] of Object.entries(TIERS)) {
      assert.match(HELPER_SOURCE, new RegExp(`"${t}": \\{"workers": ${v.workers},.*"estimate": \\{"economy": ${v.estimate.economy}, "isolated": ${v.estimate.isolated}\\}`));
    }
  });
});

suite('4e: helper installation transport', () => {
  test('the helper travels gzip+base64 in one argument well below the limits; the checksum is of the decompressed program', () => {
    const arg = gzipSync(Buffer.from(HELPER_SOURCE, 'utf8'), { level: 9 }).toString('base64');
    assert.ok(arg.length < 96000, `${arg.length} chars`);
    assert.equal(checkArgs(OP_HELPER_INSTALL, [arg, HELPER_SHA256, '6f1c2c0e-3d7a-4b4e-9a51-0d6c1e2f3a4b', 'baron', '1']), undefined);
    assert.equal(createHash('sha256').update(gunzipSync(Buffer.from(arg, 'base64'))).digest('hex'), HELPER_SHA256);
    assert.match(HELPER_INSTALL_SCRIPT, /printf %s "\$1" \| base64 -d \| gzip -dc > "\$tmp"\nsha="\$\(sha256sum "\$tmp"/);
    assert.ok(Buffer.from(HELPER_SOURCE).toString('base64').length > 96000, 'uncompressed it would no longer fit (why gzip is used)');
  });

  test('installation protects running builds / site creations from needrestart (automatic security updates)', () => {
    assert.match(HELPER_INSTALL_SCRIPT, /\$nrconf\{override_rc\}\{qr\(\^baron-\(build\|site\)-\)\} = 0;/);
    assert.match(HELPER_INSTALL_SCRIPT, /mv -f "\$t" \/etc\/needrestart\/conf\.d\/baron\.conf/);
    assert.match(HELPER_REMOVE_SCRIPT, /\/etc\/needrestart\/conf\.d\/baron\.conf/, 'removed with the helper');
  });
});

suite('4e: SiteService', () => {
  function svc(reply: string, code = 0) {
    const calls: Array<{ op: string; args: readonly string[]; opts: { secretStdin?: string } }> = [];
    const requests: Array<{ op: { id: string }; impact?: { requireTypedConfirmation: boolean; effects: string[] }; confirmName: string }> = [];
    const secrets: string[] = [];
    const s = new SiteService(
      { require: () => ({ id: 's1', name: 'vm' }) } as never,
      { run: async () => ({ code: 0, stdout: reply, stderr: '' }) } as never,
      { request: async (r: never) => (requests.push(r), { id: 'a' }), record: async () => undefined } as never,
      { assertCanManage: async () => undefined, runChange: async (_s: string, op: { id: string }, args: string[], _a: unknown, opts: { secretStdin?: string }) => (calls.push({ op: op.id, args, opts }), { code, stdout: reply, stderr: '' }) } as never,
      { info: () => undefined, redactor: { addSecret: (x: string) => secrets.push(x) } } as never,
    );
    return { s, calls, requests, secrets };
  }

  test('create: password only as secret stdin (redacted), never in the arguments', async () => {
    const { s, calls, secrets } = svc('{"ok":true,"site":"erp.example.com","state":"creating","port":18000}');
    const r = await s.create('s1', { site: SITE, hash12: 'ab12cd34ef56', mode: 'economy', tier: 'small', apps: ['erpnext'], registry: 'docker.io/library' }, 'Admin-Pass-1');
    assert.deepEqual(r, { state: 'creating', port: 18000 });
    assert.deepEqual(calls[0].args, [SITE, 'ab12cd34ef56', 'economy', 'small', 'erpnext', 'docker.io/library']);
    assert.equal(calls[0].opts.secretStdin, JSON.stringify({ adminPassword: 'Admin-Pass-1' }));
    assert.ok(secrets.includes('Admin-Pass-1'));
    assert.ok(!JSON.stringify(calls[0].args).includes('Admin-Pass-1'));
  });

  test('remove asks with the site name typed; delete-data is a separate flag', async () => {
    const { s, calls, requests } = svc('{"ok":true,"site":"erp.example.com","backup":"/var/lib/baron/backups/erp-example-com/1","dataDeleted":true}');
    const r = await s.remove('s1', SITE, true);
    assert.equal(r.backup, '/var/lib/baron/backups/erp-example-com/1');
    assert.deepEqual(calls[0].args, [SITE, '1']);
    assert.equal(requests[0].confirmName, SITE);
    assert.equal(requests[0].impact!.requireTypedConfirmation, true);
    assert.ok(requests[0].impact!.effects.some((e) => /DELETES the site data/.test(e)));
    assert.ok(requests[0].impact!.effects.some((e) => /backup .* is taken first/.test(e)));
  });

  test('a refused creation is a clear error', async () => {
    const { s } = svc('{"ok": false, "code": "resources", "message": "not enough available memory for this site: 900 MiB available, about 1356 MiB needed (economy, small)"}', 65);
    await assert.rejects(s.create('s1', { site: SITE, hash12: 'ab12cd34ef56', mode: 'economy', tier: 'small', apps: [], registry: 'docker.io/library' }, 'Admin-Pass-1'),
      /not enough available memory/);
  });
});
