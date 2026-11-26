import * as assert from 'node:assert/strict';
import { CF_COMMENT_PREFIX, CfRecord, CloudflareClient, describePlan, isPublicIp, planRecords } from '../../src/dns/cloudflare';
import { CF_FAKE_TOKEN, fakeCloudflare } from '../fakes/cloudflare';
import { removeDomain, setDomain } from '../../src/commands/siteCommands';
import { ScriptedPrompter } from '../integration/scripted';

const TOKEN = CF_FAKE_TOKEN;

suite('8: Cloudflare DNS', () => {
  test('public addresses only', () => {
    for (const a of ['8.8.8.8', '95.216.1.2', '2a01:4f8:1:2::5']) {
      assert.equal(isPublicIp(a), true, a);
    }
    for (const a of ['10.0.0.1', '192.168.1.2', '172.20.0.1', '127.0.0.1', '169.254.1.1', '100.64.0.1', 'fe80::1', 'fd00::1', '::1', '2001:db8::1', 'x']) {
      assert.equal(isPublicIp(a), false, a);
    }
  });

  test('plan: create what is missing, keep what is right, report every other record as a conflict', () => {
    const existing: CfRecord[] = [
      { id: 'a', type: 'A', name: 'erp.example.com', content: '198.51.100.9', proxied: false },
      { id: 'b', type: 'AAAA', name: 'erp.example.com', content: '2a01:4f8::99', proxied: false },
      { id: 'c', type: 'CNAME', name: 'www.erp.example.com', content: 'elsewhere.example.net', proxied: true },
      { id: 'd', type: 'A', name: 'other.example.com', content: '1.1.1.1', proxied: false },
    ];
    const p = planRecords(['erp.example.com', 'www.erp.example.com'], existing, ['8.8.4.4', '10.0.0.5']);
    assert.deepEqual(p.create, [{ type: 'A', name: 'erp.example.com', content: '8.8.4.4' }, { type: 'A', name: 'www.erp.example.com', content: '8.8.4.4' }]);
    assert.deepEqual(p.conflicts.map((r) => r.id), ['a', 'b', 'c'], 'a stray AAAA breaks Let\'s Encrypt too');
    assert.deepEqual(planRecords(['erp.example.com'], [{ id: 'k', type: 'A', name: 'erp.example.com', content: '8.8.4.4', proxied: true }], ['8.8.4.4']),
      { create: [], keep: [{ id: 'k', type: 'A', name: 'erp.example.com', content: '8.8.4.4', proxied: true }], conflicts: [] });
    const text = describePlan({ id: 'z', name: 'example.com' }, p, true);
    assert.match(text, /A erp\.example\.com → 8\.8\.4\.4/);
    assert.match(text, /CNAME www\.erp\.example\.com → elsewhere\.example\.net` \(proxied\)/);
    assert.match(text, /DNS only first/);
  });

  test('client: verify, zone by longest suffix, records, create/update/delete; token only in the header', async () => {
    const f = fakeCloudflare([{ id: 'z1', name: 'example.com' }], [{ id: 'x', type: 'TXT', name: 'erp.example.com', content: 'v=spf1', proxied: false }]);
    const c = new CloudflareClient(TOKEN, 'https://api.test/client/v4', f.fetchImpl);
    await c.verify();
    assert.deepEqual(await c.findZone('erp.sub.example.com'), { id: 'z1', name: 'example.com', accountId: 'acc1' });
    assert.deepEqual(f.calls.filter((x) => x.path.startsWith('/zones?name=')).map((x) => x.path), [
      '/zones?name=erp.sub.example.com&status=active', '/zones?name=sub.example.com&status=active', '/zones?name=example.com&status=active']);
    assert.equal(await c.findZone('erp.example.org'), undefined);
    assert.deepEqual(await c.records('z1', 'erp.example.com'), [], 'TXT and other types are ignored');
    const r = await c.create('z1', { type: 'A', name: 'erp.example.com', content: '8.8.4.4', proxied: false, comment: CF_COMMENT_PREFIX + 'erp.example.com' });
    assert.equal((f.calls.at(-1)!.body as { ttl: number }).ttl, 1, 'automatic TTL');
    await c.update('z1', r.id, { type: 'A', name: 'erp.example.com', content: '8.8.4.4', proxied: true, comment: CF_COMMENT_PREFIX + 'erp.example.com' });
    assert.equal((await c.records('z1', 'erp.example.com'))[0].proxied, true);
    await c.remove('z1', r.id);
    assert.deepEqual(await c.records('z1', 'erp.example.com'), []);
    assert.equal(await c.sslMode('z1'), 'strict');
    assert.ok(f.calls.every((x) => !x.path.includes(TOKEN) && !JSON.stringify(x.body ?? '').includes(TOKEN)));
  });

  test('client: Cloudflare errors become clear messages; unreachable API too', async () => {
    const f = fakeCloudflare([]);
    const bad = new CloudflareClient('wrong-token-xxxxxxxxxxxxxxxx', 'https://api.test/client/v4', f.fetchImpl);
    await assert.rejects(bad.verify(), (e: Error & { kind?: string }) => e.kind === 'Auth' && /Authentication error \(10000\)/.test(e.message));
    const down = new CloudflareClient(TOKEN, 'https://api.test', async () => {
      throw new Error('ENOTFOUND api.test');
    });
    await assert.rejects(down.zones(), /Cloudflare API unreachable: ENOTFOUND/);
  });

  test('a token without Zone Settings → Read: the SSL mode call fails clearly (the command then keeps DNS only)', async () => {
    const f = fakeCloudflare([{ id: 'z1', name: 'example.com' }], [], 'denied');
    const c = new CloudflareClient(TOKEN, 'https://api.test/client/v4', f.fetchImpl);
    await assert.rejects(c.sslMode('z1'), /Unauthorized to access requested resource \(9109\)/);
  });
});

suite('8: Cloudflare Tunnel (Set Domain / Remove Domain)', () => {
  test('tunnel created once per server, connector token only to tunnelUp, ingress + proxied CNAME; removal cleans up', async () => {
    const f = fakeCloudflare([{ id: 'z1', name: 'example.com' }], [{ id: 'old', type: 'A', name: 'erp.example.com', content: '198.51.100.9', proxied: false }]);
    const client = new CloudflareClient(TOKEN, 'https://api.test/client/v4', f.fetchImpl);
    const calls: string[] = [];
    let domain: { via?: string } | null = null;
    const secrets: string[] = [];
    const site = () => ({ site: 'erp.example.com', state: 'ready', mode: 'economy', tier: 'small', domain });
    const deps = {
      servers: { require: () => ({ id: 's1', name: 'Office LXC', host: '192.168.88.73' }), list: () => [], get: () => undefined },
      sites: {
        list: async () => [site()],
        tunnelUp: async (_s: string, token: string) => calls.push(`tunnelUp:${token.length > 40}`),
        siteTunnel: async () => {
          calls.push('siteTunnel');
          domain = { via: 'tunnel' };
          return 'http://baron-erp-example-com-frontend-1:8080';
        },
        removeDomain: async () => {
          calls.push('removeDomain');
          domain = null;
        },
        tunnelDown: async () => calls.push('tunnelDown'),
      },
      docs: { show: async () => undefined },
      build: { effectiveSources: () => ({ imageRegistry: 'docker.io/library' }) },
      cloudflare: async () => client,
      addSecret: (v: string) => secrets.push(v),
      httpsPing: async () => true,
      waitMs: { dns: 50, cert: 50, every: 10 },
    };
    const p = new ScriptedPrompter([{ pick: 'tunnel' }, true, 'erp.example.com']);
    const url = await setDomain({ ...deps, prompter: () => p } as never, { serverId: 's1', site: 'erp.example.com' });
    assert.equal(url, 'https://erp.example.com');
    assert.equal(p.remaining, 0, p.asked.join(' | '));
    assert.deepEqual(calls, ['tunnelUp:true', 'siteTunnel']);
    assert.equal(f.tunnels.length, 1);
    assert.match(f.tunnels[0].name, /^baron-office-lxc-s1$/);
    assert.deepEqual(f.tunnels[0].ingress, [{ hostname: 'erp.example.com', service: 'http://baron-erp-example-com-frontend-1:8080' }]);
    assert.deepEqual(f.records.map((r) => [r.type, r.name, r.content, r.proxied, r.comment]), [['CNAME', 'erp.example.com', `${f.tunnels[0].id}.cfargotunnel.com`, true, `${CF_COMMENT_PREFIX}erp.example.com`]]);
    assert.equal(secrets.length, 1, 'the connector token is registered with the log redactor');
    const r = new ScriptedPrompter([true, true]);
    await removeDomain({ ...deps, prompter: () => r } as never, { serverId: 's1', site: 'erp.example.com' });
    assert.equal(r.remaining, 0, r.asked.join(' | '));
    assert.deepEqual(calls.slice(2), ['removeDomain', 'tunnelDown']);
    assert.deepEqual([f.tunnels.length, f.records.length], [0, 0], 'tunnel and CNAME deleted');
  });

  test('a tunnel created now is deleted again when the connector cannot start', async () => {
    const f = fakeCloudflare([{ id: 'z1', name: 'example.com' }]);
    const client = new CloudflareClient(TOKEN, 'https://api.test/client/v4', f.fetchImpl);
    const deps = {
      servers: { require: () => ({ id: 's1', name: 'Office', host: '10.0.0.2' }), list: () => [], get: () => undefined },
      sites: {
        list: async () => [{ site: 'erp.example.com', state: 'ready', mode: 'economy', tier: 'small', domain: null }],
        tunnelUp: async () => {
          throw new Error('could not pull');
        },
      },
      docs: { show: async () => undefined },
      build: { effectiveSources: () => ({ imageRegistry: 'docker.io/library' }) },
      cloudflare: async () => client,
    };
    const p = new ScriptedPrompter([{ pick: 'tunnel' }, true]);
    await assert.rejects(setDomain({ ...deps, prompter: () => p } as never, { serverId: 's1', site: 'erp.example.com' }), /could not pull/);
    assert.deepEqual([f.tunnels.length, f.records.length], [0, 0], 'no orphan tunnel, no DNS record');
  });
});
