import * as http from 'node:http';
import type { CfRecord, FetchLike } from '../../src/dns/cloudflare';

export const CF_FAKE_TOKEN = 'cf-test-token-0123456789abcdef';
const TOKEN = CF_FAKE_TOKEN;

/** Minimal in-memory Cloudflare API (same shapes as api.cloudflare.com/client/v4). */
export function fakeCloudflare(zones: Array<{ id: string; name: string }>, records: CfRecord[] = [], ssl = 'strict') {
  const tunnels: Array<{ id: string; name: string; ingress: Array<{ hostname?: string; service: string }> }> = [];
  const calls: Array<{ method: string; path: string; body?: unknown; auth?: string }> = [];
  let n = 0;
  const ok = (result: unknown) => ({ status: 200, json: async () => ({ success: true, errors: [], result }) });
  const fetchImpl: FetchLike = async (url, init) => {
    const u = new URL(url);
    const path = u.pathname.replace(/^\/client\/v4/, '');
    const body = init.body ? JSON.parse(init.body) : undefined;
    calls.push({ method: init.method, path: path + u.search, body, auth: init.headers.Authorization });
    if (init.headers.Authorization !== `Bearer ${TOKEN}`) {
      return { status: 401, json: async () => ({ success: false, errors: [{ code: 10000, message: 'Authentication error' }], result: null }) };
    }
    if (path === '/user/tokens/verify') {
      return ok({ status: 'active' });
    }
    if (path === '/zones') {
      const name = u.searchParams.get('name');
      return ok(zones.filter((z) => !name || z.name === name).map((z) => ({ ...z, account: { id: 'acc1' } })));
    }
    const t = /^\/accounts\/acc1\/cfd_tunnel(?:\/([^/]+))?(?:\/(token|configurations|connections))?$/.exec(path);
    if (t) {
      const tun = tunnels.find((x) => x.id === t[1]);
      if (!t[1] && init.method === 'GET') {
        return ok(tunnels.filter((x) => x.name === u.searchParams.get('name')).map(({ id, name }) => ({ id, name })));
      }
      if (!t[1] && init.method === 'POST') {
        const x = { id: `tun${tunnels.length + 1}`, name: (body as { name: string }).name, ingress: [] };
        tunnels.push(x);
        return ok({ id: x.id, name: x.name });
      }
      if (tun && t[2] === 'token') {
        return ok(`eyJ0dW5uZWwiOiIke3R1bi5pZH0iLCJzZWNyZXQiOiJ0b3Atc2VjcmV0LXR1bm5lbC10b2tlbi1mb3ItdGVzdHMifQ${tun.id}`);
      }
      if (tun && t[2] === 'configurations' && init.method === 'GET') {
        return ok({ config: { ingress: [...tun.ingress, { service: 'http_status:404' }] } });
      }
      if (tun && t[2] === 'configurations' && init.method === 'PUT') {
        tun.ingress = ((body as { config: { ingress: Array<{ hostname?: string; service: string }> } }).config.ingress).filter((r) => r.hostname);
        return ok({});
      }
      if (tun && t[2] === 'connections') {
        return ok({});
      }
      if (tun && init.method === 'DELETE') {
        tunnels.splice(tunnels.indexOf(tun), 1);
        return ok({ id: tun.id });
      }
    }
    const m = /^\/zones\/([^/]+)\/(dns_records|settings\/ssl)(?:\/([^/]+))?$/.exec(path);
    if (m && m[2] === 'settings/ssl') {
      if (ssl === 'denied') {
        return { status: 403, json: async () => ({ success: false, errors: [{ code: 9109, message: 'Unauthorized to access requested resource' }], result: null }) };
      }
      return ok({ id: 'ssl', value: ssl });
    }
    if (m && init.method === 'GET') {
      return ok(records.filter((r) => r.name === u.searchParams.get('name')));
    }
    if (m && init.method === 'POST') {
      const r = { id: `r${++n}`, ...(body as object) } as CfRecord;
      records.push(r);
      return ok(r);
    }
    if (m && init.method === 'PUT') {
      const i = records.findIndex((r) => r.id === m[3]);
      records[i] = { ...records[i], ...(body as object) };
      return ok(records[i]);
    }
    if (m && init.method === 'DELETE') {
      records.splice(records.findIndex((r) => r.id === m[3]), 1);
      return ok({ id: m[3] });
    }
    return { status: 404, json: async () => ({ success: false, errors: [{ message: 'not found' }], result: null }) };
  };
  return { fetchImpl, calls, records, tunnels };
}


/** The same fake as a local HTTP server (integration tests: the extension uses real fetch). */
export async function fakeCloudflareServer(zones: Array<{ id: string; name: string }>, records: CfRecord[] = [], ssl = 'strict') {
  const f = fakeCloudflare(zones, records, ssl);
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', async () => {
      const r = await f.fetchImpl(`http://x${req.url}`, { method: req.method!, headers: { Authorization: String(req.headers.authorization ?? '') }, ...(body ? { body } : {}) });
      res.writeHead(r.status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(await r.json()));
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const port = (srv.address() as { port: number }).port;
  return { ...f, url: `http://127.0.0.1:${port}/client/v4`, close: () => new Promise<void>((r) => srv.close(() => r())) };
}
