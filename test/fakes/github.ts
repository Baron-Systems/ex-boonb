import * as http from 'node:http';

/** A tiny GitHub REST fake for New App / Deploy tests (user, orgs, repositories, branch heads). */
export async function fakeGitHubServer(login = 'baron-dev', orgs: string[] = ['baron-systems']) {
  const repos = new Map<string, { private: boolean; description: string }>();
  const heads = new Map<string, string>();
  const tokens: string[] = [];
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      tokens.push(String(req.headers.authorization ?? ''));
      const send = (status: number, obj: unknown) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      const url = req.url ?? '';
      const repoObj = (full: string) => ({ full_name: full, clone_url: `https://github.com/${full}.git`, html_url: `https://github.com/${full}`, private: repos.get(full)!.private, default_branch: 'main' });
      if (req.method === 'GET' && url === '/user') {
        return send(200, { login });
      }
      if (req.method === 'GET' && url.startsWith('/user/orgs')) {
        return send(200, orgs.map((o) => ({ login: o })));
      }
      let m = /^\/repos\/([^/]+)\/([^/]+)$/.exec(url);
      if (req.method === 'GET' && m) {
        const full = `${m[1]}/${m[2]}`;
        return repos.has(full) ? send(200, repoObj(full)) : send(404, { message: 'Not Found' });
      }
      m = /^\/repos\/([^/]+)\/([^/]+)\/commits\/([^/]+)$/.exec(url);
      if (req.method === 'GET' && m) {
        const sha = heads.get(`${m[1]}/${m[2]}@${m[3]}`);
        return sha ? send(200, { sha, commit: { message: 'head', committer: { date: '2026-11-27T00:00:00Z' } } }) : send(404, { message: 'Not Found' });
      }
      m = /^\/(?:user|orgs\/([^/]+))\/repos$/.exec(url);
      if (req.method === 'POST' && m) {
        const b = JSON.parse(body || '{}') as { name: string; private: boolean; description: string };
        const full = `${m[1] ?? login}/${b.name}`;
        if (repos.has(full)) {
          return send(422, { message: 'Repository creation failed.', errors: [{ message: 'name already exists on this account' }] });
        }
        repos.set(full, { private: b.private, description: b.description });
        return send(201, repoObj(full));
      }
      return send(404, { message: `fake: no route ${req.method} ${url}` });
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const port = (srv.address() as { port: number }).port;
  return { url: `http://127.0.0.1:${port}`, repos, heads, tokens, close: () => new Promise<void>((r) => srv.close(() => r())) };
}
