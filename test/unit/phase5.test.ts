import * as assert from 'node:assert/strict';
import { HELPER_SOURCE } from '../../src/helper/helperSource.generated';
import { checkArgs, helperArgv, OP_H_PROXY_STATUS, OP_H_SITE_DOMAIN, OP_H_SITE_DOMAIN_REMOVE } from '../../src/ops/catalog';
import { checkDns, explainDns } from '../../src/sites/dnsCheck';
import { ACME_EMAIL_RE, certificateLabel } from '../../src/sites/model';
import { SiteService } from '../../src/sites/SiteService';

const SITE = 'erp.example.com';
const block = (name: string) => new RegExp(`^${name} = r?'''([\\s\\S]*?)'''$`, 'm').exec(HELPER_SOURCE)![1];

suite('5: domain operations and proxy templates', () => {
  test('domain operations: validated arguments; www and e-mail are flags', () => {
    assert.equal(checkArgs(OP_H_SITE_DOMAIN, [SITE, 'auto', 'docker.io/library', '1', 'ops@example.com']), undefined);
    assert.equal(checkArgs(OP_H_SITE_DOMAIN, [SITE, 'internal', 'docker.io/library', '0', '']), undefined);
    for (const [i, v] of [[1, 'letsencrypt'], [2, 'https://docker.io'], [3, 'yes'], [4, 'not-an-email'], [4, 'a@b.c;id'], [0, 'Erp.example.com']] as const) {
      const a = [SITE, 'auto', 'docker.io/library', '0', ''];
      a[i] = v;
      assert.ok(checkArgs(OP_H_SITE_DOMAIN, a), `${i}=${v}`);
    }
    assert.deepEqual(helperArgv(OP_H_SITE_DOMAIN.helper!, [SITE, 'auto', 'docker.io/library', '1', 'ops@example.com']), [SITE, 'auto', 'docker.io/library', '--www', '--email', 'ops@example.com']);
    assert.deepEqual(helperArgv(OP_H_SITE_DOMAIN.helper!, [SITE, 'internal', 'docker.io/library', '0', '']), [SITE, 'internal', 'docker.io/library']);
    assert.equal(OP_H_SITE_DOMAIN.risk, 'change');
    assert.equal(OP_H_SITE_DOMAIN_REMOVE.risk, 'change');
    assert.equal(OP_H_PROXY_STATUS.risk, 'read');
    assert.ok(ACME_EMAIL_RE.test('') && ACME_EMAIL_RE.test('a.b+c@mail.example.sa') && !ACME_EMAIL_RE.test('a@b') && !ACME_EMAIL_RE.test('a b@c.com'));
    const py = /"email": re\.compile\(r"(.*?)"\)/.exec(HELPER_SOURCE)![1];
    assert.equal(ACME_EMAIL_RE.source, `^$|^${py}$`, 'same grammar as the helper');
  });

  test('proxy: only 80/443 published; minimal capabilities; config read-only; sites proxied to their own frontend', () => {
    const compose = block('PROXY_COMPOSE');
    assert.match(compose, /ports: \["80:80", "443:443"\]/);
    assert.match(compose, /cap_drop: \[ALL\]\n\s+cap_add: \[NET_BIND_SERVICE\]/);
    assert.match(compose, /no-new-privileges:true/);
    assert.match(compose, /\.\/caddy:\/etc\/caddy:ro/);
    assert.doesNotMatch(compose, /privileged|network_mode|docker\.sock/);
    assert.match(block('CADDY_SITE'), /reverse_proxy \{upstream\}:8080/);
    assert.match(block('CADDY_WWW'), /redir https:\/\/\{site\}\{\{uri\}\} permanent/);
    assert.match(block('CADDY_MAIN'), /import \/etc\/caddy\/sites\/\*\.caddy/);
    assert.match(block('NGINX_CONF'), /map \$http_x_forwarded_proto \$baron_proto/, 'Frappe sees https behind the proxy');
  });
});

suite('5: DNS check before Let\'s Encrypt', () => {
  const server = ['203.0.113.7', '10.0.0.5', '2001:db8::7'];
  const fake = (m: Record<string, string[] | Error>) => async (n: string) => {
    const v = m[n];
    if (v instanceof Error) {
      throw v;
    }
    return v ?? [];
  };

  test('ok only when every name points to the server', async () => {
    const r = await checkDns([SITE, `www.${SITE}`], server, fake({ [SITE]: ['203.0.113.7'], [`www.${SITE}`]: ['2001:DB8::7'] }));
    assert.deepEqual(r.map((x) => x.ok), [true, true]);
    const bad = await checkDns([SITE, `www.${SITE}`], server, fake({ [SITE]: ['198.51.100.1'], [`www.${SITE}`]: new Error('ENOTFOUND') }));
    assert.deepEqual(bad.map((x) => x.ok), [false, false]);
    assert.equal(bad[1].error, 'ENOTFOUND');
    const none = await checkDns([SITE], server, fake({}));
    assert.equal(none[0].error, 'no A/AAAA record');
    const md = explainDns(bad, server);
    assert.match(md, /`erp\.example\.com`: points to 198\.51\.100\.1 — needs an A record → 203\.0\.113\.7 or 10\.0\.0\.5/);
    assert.match(md, /Internal certificate/);
  });

  test("every record must be the server's: a stray AAAA (Let's Encrypt prefers IPv6) or an old A record fails the check", async () => {
    const r = await checkDns([SITE], server, fake({ [SITE]: ['203.0.113.7', '2001:db8::99'] }));
    assert.equal(r[0].ok, false);
    assert.deepEqual(r[0].foreign, ['2001:db8::99']);
    assert.match(explainDns(r, server), /remove the records that point elsewhere \(2001:db8::99\)/);
    const both = await checkDns([SITE], server, fake({ [SITE]: ['203.0.113.7', '2001:db8::7'] }));
    assert.equal(both[0].ok, true);
  });

  test('certificate label: expiry date, warning under 14 days, issuer, not issued yet', () => {
    const in90 = new Date(Date.now() + 90 * 86_400_000).toUTCString();
    const in5 = new Date(Date.now() + 5.5 * 86_400_000).toUTCString();
    assert.match(certificateLabel({ issuer: "C=US, O=Let's Encrypt, CN=R11", notAfter: in90 }), /^certificate until \d{4}-\d{2}-\d{2} · Let's Encrypt$/);
    assert.match(certificateLabel({ issuer: 'CN=Caddy Local Authority - ECC Intermediate', notAfter: in5 }), /\(5 days left\) · internal CA$/);
    assert.match(certificateLabel({ issuer: 'x', notAfter: new Date(Date.now() - 86_400_000).toUTCString() }), /EXPIRED/);
    assert.equal(certificateLabel(undefined), 'certificate not issued yet');
    assert.equal(certificateLabel({ issuer: null, notAfter: null }), 'certificate not issued yet');
  });
});

suite('5: SiteService domains', () => {
  test('list adds the certificate the proxy serves to sites with a domain (for the tree)', async () => {
    const replies: Record<string, string> = {
      'helper.site-list': JSON.stringify({ ok: true, sites: [{ site: SITE, domain: { name: SITE, www: false, tls: 'auto', since: 'x' } }, { site: 'b.example.com' }] }),
      'helper.proxy-status': JSON.stringify({ ok: true, proxy: { exists: true, running: true }, portsBusy: [], ufw: null, addresses: [], domains: [{ site: SITE, name: SITE, www: false, tls: 'auto', certificate: { issuer: "O=Let's Encrypt", notAfter: 'Feb 23 10:00:00 2027 GMT' } }] }),
    };
    const s = new SiteService({} as never, { run: async (_s: string, op: { id: string }) => ({ code: 0, stdout: replies[op.id], stderr: '' }) } as never, {} as never, {} as never, {} as never);
    const list = await s.list('s1');
    assert.equal(list[0].certificate?.notAfter, 'Feb 23 10:00:00 2027 GMT');
    assert.equal(list[1].certificate, undefined);
  });

  test('setDomain sends the validated arguments after one approval; the plan names ports, certificate and scope', async () => {
    const calls: Array<{ op: string; args: readonly string[] }> = [];
    const requests: Array<{ impact: { effects: string[]; requireTypedConfirmation: boolean } }> = [];
    const s = new SiteService(
      { require: () => ({ id: 's1', name: 'vm' }) } as never,
      {} as never,
      { request: async (r: never) => (requests.push(r), { id: 'a' }), record: async () => undefined } as never,
      { assertCanManage: async () => undefined, runChange: async (_s: string, op: { id: string }, args: string[]) => (calls.push({ op: op.id, args }), { code: 0, stdout: '{"ok":true,"url":"https://erp.example.com"}', stderr: '' }) } as never,
      { info: () => undefined, redactor: { addSecret: () => undefined } } as never,
    );
    const url = await s.setDomain('s1', SITE, { www: true, tls: 'auto', email: '', registry: 'docker.io/library' });
    assert.equal(url, 'https://erp.example.com');
    assert.deepEqual(calls[0], { op: 'helper.site-domain', args: [SITE, 'auto', 'docker.io/library', '1', ''] });
    const effects = requests[0].impact.effects.join(' ');
    assert.match(effects, /Let's Encrypt/);
    assert.match(effects, /ports 80 and 443/);
    assert.match(effects, /other sites are not changed/);
  });
});
