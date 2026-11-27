import { execFile } from 'node:child_process';
import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { BaronError } from '../core/errors';

/**
 * Phase 10: GitHub through the token of VS Code's own GitHub sign-in (scope "repo"). The token is used only on this
 * computer: for the REST API and for one `git push` (through GIT_ASKPASS, never on a command line). It never reaches a server.
 */
export const GITHUB_API = 'https://api.github.com';

export type Fetch = (url: string, init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal }) => Promise<{ status: number; json(): Promise<unknown> }>;

export interface GhRepo {
  fullName: string;
  cloneUrl: string;
  htmlUrl: string;
  private: boolean;
  defaultBranch: string;
}

export class GitHubClient {
  constructor(
    private readonly token: string,
    private readonly base = GITHUB_API,
    private readonly fetchImpl: Fetch = (u, i) => fetch(u, i) as never,
  ) {}

  private async call<T>(method: string, p: string, body?: unknown, okMissing = false): Promise<T | undefined> {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 20_000);
    let res: { status: number; json(): Promise<unknown> };
    try {
      res = await this.fetchImpl(`${this.base}${p}`, {
        method,
        headers: { Authorization: `Bearer ${this.token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': 'application/json', 'User-Agent': 'baron-server-manager' },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        signal: ctl.signal,
      });
    } catch (e) {
      throw new BaronError('Connection', `GitHub unreachable: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      clearTimeout(t);
    }
    if (okMissing && res.status === 404) {
      return undefined;
    }
    const data = (await res.json().catch(() => ({}))) as { message?: string; errors?: Array<{ message?: string }> };
    if (res.status >= 300) {
      const msg = [data?.message, ...(data?.errors ?? []).map((e) => e.message)].filter(Boolean).join('; ') || `HTTP ${res.status}`;
      throw new BaronError(res.status === 401 || res.status === 403 ? 'Auth' : 'Remote', `GitHub: ${msg}`);
    }
    return data as T;
  }

  async login(): Promise<string> {
    return (await this.call<{ login: string }>('GET', '/user'))!.login;
  }

  async orgs(): Promise<string[]> {
    return ((await this.call<Array<{ login: string }>>('GET', '/user/orgs?per_page=100')) ?? []).map((o) => o.login);
  }

  async repo(owner: string, name: string): Promise<GhRepo | undefined> {
    const r = await this.call<Record<string, unknown>>('GET', `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`, undefined, true);
    return r ? toRepo(r) : undefined;
  }

  /** An EMPTY repository (no README), so the scaffold is its first commit. */
  async createRepo(owner: string, me: string, name: string, priv: boolean, description: string): Promise<GhRepo> {
    const body = { name, private: priv, description, auto_init: false, has_wiki: false };
    const r = await this.call<Record<string, unknown>>('POST', owner === me ? '/user/repos' : `/orgs/${encodeURIComponent(owner)}/repos`, body);
    return toRepo(r!);
  }

  /** Newest commit of a branch (Deploy). */
  async headOf(owner: string, name: string, branch: string): Promise<{ sha: string; message: string; date: string } | undefined> {
    const r = await this.call<{ sha: string; commit: { message: string; committer: { date: string } } }>('GET', `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/commits/${encodeURIComponent(branch)}`, undefined, true);
    return r ? { sha: r.sha, message: r.commit.message.split('\n')[0], date: r.commit.committer.date } : undefined;
  }

  /** Commits between two shas (newest first), for the Deploy summary. */
  async compare(owner: string, name: string, from: string, to: string): Promise<Array<{ sha: string; message: string; author: string }>> {
    const r = await this.call<{ commits: Array<{ sha: string; commit: { message: string; author: { name: string } } }> }>('GET', `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/compare/${from}...${to}`, undefined, true);
    return (r?.commits ?? []).map((c) => ({ sha: c.sha, message: c.commit.message.split('\n')[0], author: c.commit.author.name })).reverse();
  }
}

function toRepo(r: Record<string, unknown>): GhRepo {
  return { fullName: String(r.full_name), cloneUrl: String(r.clone_url), htmlUrl: String(r.html_url), private: !!r.private, defaultBranch: String(r.default_branch ?? 'main') };
}

/** owner/name of a GitHub URL (https or ssh form), else undefined. */
export function githubRepoOf(url: string): { owner: string; name: string } | undefined {
  const m = /^(?:https:\/\/github\.com\/|(?:ssh:\/\/)?git@github\.com[:/])([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?\/?$/.exec(url);
  return m ? { owner: m[1], name: m[2] } : undefined;
}

export type GitRunner = (args: string[], opts: { cwd: string; env: NodeJS.ProcessEnv }) => Promise<{ code: number; stdout: string; stderr: string }>;

export const runGit: GitRunner = (args, opts) =>
  new Promise((resolve) => {
    execFile('git', args, { cwd: opts.cwd, env: opts.env, timeout: 300_000, maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) =>
      resolve({ code: err ? (typeof (err as { code?: unknown }).code === 'number' ? (err as { code: number }).code : 1) : 0, stdout, stderr }));
  });

/**
 * First commit of a new app folder and push to an empty GitHub repository. The token reaches git through GIT_ASKPASS
 * (a temporary 0700 script that prints an environment variable) — never in a URL, an argument or a config file.
 */
export async function pushNewRepo(dir: string, cloneUrl: string, token: string, author: { name: string; email: string }, git: GitRunner = runGit, branch = 'main'): Promise<string> {
  if (!/^https:\/\/github\.com\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\.git$/.test(cloneUrl) && !process.env.BARON_GITHUB_TEST_REMOTE) {
    throw new BaronError('Validation', `Unexpected repository URL ${cloneUrl}.`);
  }
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-askpass-'));
  const askpass = path.join(tmp, 'askpass.sh');
  await fs.writeFile(askpass, '#!/bin/sh\ncase "$1" in Username*) echo x-access-token ;; *) printf "%s\\n" "$BARON_GH_TOKEN" ;; esac\n', { mode: 0o700 });
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH, HOME: process.env.HOME, LANG: 'C', GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: askpass, BARON_GH_TOKEN: token,
    GIT_AUTHOR_NAME: author.name, GIT_AUTHOR_EMAIL: author.email, GIT_COMMITTER_NAME: author.name, GIT_COMMITTER_EMAIL: author.email,
  };
  const remote = process.env.BARON_GITHUB_TEST_REMOTE || cloneUrl;
  try {
    for (const args of [
      ['init', '-q', '-b', branch], ['add', '-A'], ['-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'Initial commit (Baron Server Manager: New App)'],
      ['remote', 'add', 'origin', remote], ['-c', 'credential.helper=', 'push', '-q', '-u', 'origin', branch],
    ]) {
      const r = await git(args, { cwd: dir, env });
      if (r.code !== 0) {
        throw new BaronError('Remote', `git ${args.find((x) => !x.startsWith('-') && !x.includes('=')) ?? args[0]} failed: ${(r.stderr || r.stdout).replace(token, '***').trim().slice(-300)}`);
      }
    }
    const head = await git(['rev-parse', 'HEAD'], { cwd: dir, env });
    if (remote !== cloneUrl) {
      await git(['remote', 'set-url', 'origin', cloneUrl], { cwd: dir, env });
    }
    return head.stdout.trim();
  } finally {
    await fs.rm(tmp, { recursive: true, force: true });
  }
}
