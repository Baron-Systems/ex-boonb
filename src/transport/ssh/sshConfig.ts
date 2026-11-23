import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

/**
 * Minimal ~/.ssh/config reader used ONLY to list importable Host aliases.
 * Effective options for a connection always come from `ssh -G <alias>` (OpenSSH's own resolver).
 */
export interface SshConfigHost {
  alias: string;
  /** File and 1-based line where the alias was declared. */
  source: string;
  line: number;
  /** Options written explicitly inside this Host block (lower-cased keys). */
  explicit: Record<string, string>;
  /** True when the same alias was already declared earlier (ssh uses the first values; later ones only fill gaps). */
  duplicate: boolean;
}

const MAX_INCLUDE_DEPTH = 8;

export async function readSshConfigHosts(configPath = path.join(os.homedir(), '.ssh', 'config')): Promise<SshConfigHost[]> {
  const hosts: SshConfigHost[] = [];
  await parseFile(configPath, hosts, 0, new Set());
  return hosts;
}

async function parseFile(file: string, hosts: SshConfigHost[], depth: number, seen: Set<string>): Promise<void> {
  if (depth > MAX_INCLUDE_DEPTH || seen.has(file)) {
    return;
  }
  seen.add(file);
  let text: string;
  try {
    text = await fs.readFile(file, 'utf8');
  } catch {
    return;
  }
  const includes: string[] = [];
  parseSshConfigText(text, file, hosts, includes);
  for (const inc of includes) {
    for (const f of await expandInclude(inc, path.dirname(file))) {
      await parseFile(f, hosts, depth + 1, seen);
    }
  }
}

/** Pure parser (exported for tests). Appends to `hosts`; collects Include targets in `includes`. */
export function parseSshConfigText(text: string, source: string, hosts: SshConfigHost[], includes: string[] = []): void {
  let current: SshConfigHost[] = [];
  let inMatch = false;
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, i) => {
    const line = raw.replace(/^\s+/, '');
    if (!line || line.startsWith('#')) {
      return;
    }
    const m = /^(\S+?)(?:\s*=\s*|\s+)(.*)$/.exec(line);
    if (!m) {
      return;
    }
    const key = m[1].toLowerCase();
    const value = stripComment(m[2]).trim();
    if (key === 'host') {
      inMatch = false;
      current = [];
      for (const pattern of splitArgs(value)) {
        if (/[*?!]/.test(pattern)) {
          continue; // wildcard / negated patterns are not concrete servers
        }
        const h: SshConfigHost = {
          alias: pattern,
          source,
          line: i + 1,
          explicit: {},
          duplicate: hosts.some((x) => x.alias === pattern),
        };
        hosts.push(h);
        current.push(h);
      }
      return;
    }
    if (key === 'match') {
      inMatch = true;
      current = [];
      return;
    }
    if (key === 'include') {
      includes.push(...splitArgs(value));
      return;
    }
    if (inMatch) {
      return;
    }
    for (const h of current) {
      if (!(key in h.explicit)) {
        h.explicit[key] = unquote(value);
      }
    }
  });
}

function stripComment(v: string): string {
  let q = false;
  for (let i = 0; i < v.length; i++) {
    if (v[i] === '"') {
      q = !q;
    } else if (v[i] === '#' && !q && (i === 0 || /\s/.test(v[i - 1]))) {
      return v.slice(0, i);
    }
  }
  return v;
}

function splitArgs(v: string): string[] {
  const out: string[] = [];
  const re = /"([^"]*)"|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(v))) {
    out.push(m[1] ?? m[2]);
  }
  return out;
}

function unquote(v: string): string {
  return v.length >= 2 && v.startsWith('"') && v.endsWith('"') ? v.slice(1, -1) : v;
}

async function expandInclude(pattern: string, baseDir: string): Promise<string[]> {
  let p = pattern.startsWith('~/') ? path.join(os.homedir(), pattern.slice(2)) : pattern;
  if (!path.isAbsolute(p)) {
    p = path.join(path.join(os.homedir(), '.ssh'), p);
  }
  void baseDir;
  if (!/[*?]/.test(path.basename(p))) {
    return [p];
  }
  const dir = path.dirname(p);
  const re = new RegExp('^' + path.basename(p).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$');
  try {
    return (await fs.readdir(dir)).filter((f) => re.test(f)).sort().map((f) => path.join(dir, f));
  } catch {
    return [];
  }
}

/** Effective options from `ssh -G` output (keys lower-cased; multi-valued keys keep all values). */
export interface ResolvedSshOptions {
  hostname: string;
  user: string;
  port: number;
  identityFiles: string[];
  proxyJump?: string;
  proxyCommand?: string;
  raw: Record<string, string[]>;
}

export function parseSshG(output: string): ResolvedSshOptions {
  const raw: Record<string, string[]> = {};
  for (const line of output.split('\n')) {
    const m = /^(\S+)\s+(.*)$/.exec(line.trim());
    if (!m) {
      continue;
    }
    const k = m[1].toLowerCase();
    (raw[k] ??= []).push(m[2]);
  }
  const first = (k: string) => raw[k]?.[0];
  const proxyJump = first('proxyjump');
  const proxyCommand = first('proxycommand');
  return {
    hostname: first('hostname') ?? '',
    user: first('user') ?? '',
    port: Number(first('port') ?? 22),
    identityFiles: raw.identityfile ?? [],
    ...(proxyJump && proxyJump !== 'none' ? { proxyJump } : {}),
    ...(proxyCommand && proxyCommand !== 'none' ? { proxyCommand } : {}),
    raw,
  };
}
