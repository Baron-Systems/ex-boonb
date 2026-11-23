/**
 * Pure parsing/evaluation of what git.check returns. Identity is verified from the repository STRUCTURE
 * (<pkg>/__init__.py + <pkg>/hooks.py + pyproject/setup), not from hooks.app_name alone. Reachability is NOT
 * compatibility: compatibility facts (requires-python, frappe-dependencies, required_apps) are reported here and
 * judged against a Framework Profile in Phase 4c.
 */
export interface AppMetadata {
  projectName?: string;
  requiresPython?: string;
  frappeDependencies: Record<string, string>;
  requiredApps: string[];
  hooksAppName?: string;
  hooksAppTitle?: string;
  /** __version__ from <pkg>/__init__.py */
  version?: string;
  /** engines.node from package.json */
  nodeEngine?: string;
}

export function parseInitVersion(text: string): string | undefined {
  return /^__version__\s*=\s*["']([^"']+)["']/m.exec(text)?.[1];
}

export function parsePackageJsonEngine(text: string): string | undefined {
  try {
    const v = (JSON.parse(text) as { engines?: { node?: unknown } }).engines?.node;
    return typeof v === 'string' ? v : undefined;
  } catch {
    return undefined;
  }
}

/** Minimal TOML reader for the few keys Baron needs (section headers + `key = "value"` / arrays of strings). */
export function parsePyproject(text: string): Pick<AppMetadata, 'projectName' | 'requiresPython' | 'frappeDependencies'> {
  let section = '';
  const out = { projectName: undefined as string | undefined, requiresPython: undefined as string | undefined, frappeDependencies: {} as Record<string, string> };
  for (const raw of text.split('\n')) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    const h = /^\[([^\]]+)\]$/.exec(line);
    if (h) {
      section = h[1].trim().replace(/\s/g, '');
      continue;
    }
    const kv = /^([A-Za-z0-9_.-]+|"[^"]+")\s*=\s*(["'])(.*?)\2\s*$/.exec(line);
    if (!kv) {
      continue;
    }
    const key = kv[1].replace(/^"|"$/g, '');
    if (section === 'project' && key === 'name') {
      out.projectName = kv[3];
    } else if (section === 'project' && key === 'requires-python') {
      out.requiresPython = kv[3];
    } else if (section === 'tool.bench.frappe-dependencies') {
      out.frappeDependencies[key] = kv[3];
    }
  }
  return out;
}

export function parseHooks(text: string): Pick<AppMetadata, 'requiredApps' | 'hooksAppName' | 'hooksAppTitle'> {
  const str = (k: string) => new RegExp(`^${k}\\s*=\\s*["']([^"']+)["']`, 'm').exec(text)?.[1];
  const req = /^required_apps\s*=\s*\[([\s\S]*?)\]/m.exec(text);
  const requiredApps = req ? [...req[1].matchAll(/["']([^"']+)["']/g)].map((m) => m[1]) : [];
  return {
    // A dependency may be written "org/repo" (bench fetch hint); the app name is the last path segment.
    requiredApps: [...new Set(requiredApps.map((a) => a.split('/').pop()!.replace(/\.git$/, '').replace(/-/g, '_')))],
    hooksAppName: str('app_name'),
    hooksAppTitle: str('app_title'),
  };
}

export type CheckErrorCode =
  | 'no-git'
  | 'no-key'
  | 'no-hostkey'
  | 'access'
  | 'hostkey'
  | 'branch'
  | 'fetch'
  | 'commit-not-found'
  | 'commit-not-on-branch'
  | 'structure'
  | 'unknown';

export interface CheckReport {
  ok: boolean;
  branchHead?: string;
  target?: string;
  errors: { code: CheckErrorCode; message: string }[];
  warnings: string[];
  availableBranches: string[];
  metadata?: AppMetadata;
  /** Top-level entries of the repository at the target commit. */
  topLevel: string[];
}

function classifyAccess(msg: string): { code: CheckErrorCode; message: string } {
  if (/Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED|No [A-Z0-9]+ host key is known/i.test(msg)) {
    return { code: 'hostkey', message: 'The Git server host key does not match the key pinned on this server (or none is pinned). Nothing was fetched.' };
  }
  if (/Permission denied \(publickey/i.test(msg)) {
    return { code: 'access', message: 'Access denied: the deploy key of this server is not authorised on the repository (add the public key as a read-only Deploy Key).' };
  }
  if (/Repository not found|not found|does not appear to be a git repository|could not read Username/i.test(msg)) {
    return { code: 'access', message: 'Repository not found or not accessible (check the URL; private repositories need an SSH URL and a deploy key).' };
  }
  if (/Could not resolve host|Name or service not known|Temporary failure in name resolution/i.test(msg)) {
    return { code: 'access', message: 'The server cannot resolve the Git host name.' };
  }
  if (/Connection refused|timed out|Network is unreachable|No route to host/i.test(msg)) {
    return { code: 'access', message: 'The server cannot reach the Git host (network / firewall).' };
  }
  return { code: 'access', message: `Git reported: ${msg.slice(0, 300)}` };
}

/** Parse git.check output and evaluate identity for the expected package name. */
export function evaluateCheck(out: string, expectedPkg: string): CheckReport {
  const r: CheckReport = { ok: false, errors: [], warnings: [], availableBranches: [], topLevel: [] };
  // ssh/git messages may contain bare CRs ("\r"); JS "." does not match them, so normalise before parsing.
  const lines = out.replace(/\r\n?/g, '\n').replace(/\r/g, ' ').split('\n').map((l) => l.replace(/\r/g, ' '));
  const files = new Map<string, string>();
  let pkgEntries: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    let m: RegExpExecArray | null;
    if ((m = /^@@BARON@@ error (\S+)\s?(.*)$/.exec(l))) {
      const code = m[1] as CheckErrorCode;
      const detail = m[2] ?? '';
      if (code === 'access' || code === 'fetch') {
        r.errors.push(classifyAccess(detail));
      } else if (code === 'branch') {
        r.errors.push({ code, message: 'Branch not found in the repository.' });
      } else if (code === 'commit-not-found') {
        r.errors.push({ code, message: 'The pinned commit does not exist in the repository.' });
      } else if (code === 'commit-not-on-branch') {
        r.errors.push({ code, message: 'The pinned commit exists but is not part of the selected branch.' });
      } else if (code === 'no-key') {
        r.errors.push({ code, message: 'No deploy key for this application on this server. Set one up first.' });
      } else if (code === 'no-hostkey') {
        r.errors.push({ code, message: 'The Git server host key is not verified on this server yet.' });
      } else if (code === 'no-git') {
        r.errors.push({ code, message: 'git is not installed on the server.' });
      } else {
        r.errors.push({ code: 'unknown', message: detail || code });
      }
    } else if ((m = /^@@BARON@@ branchlist (\S+)$/.exec(l))) {
      r.availableBranches.push(m[1]);
    } else if ((m = /^@@BARON@@ head ([0-9a-f]{40})$/.exec(l))) {
      r.branchHead = m[1];
    } else if ((m = /^@@BARON@@ target ([0-9a-f]{40})$/.exec(l))) {
      r.target = m[1];
    } else if ((m = /^@@BARON@@ top (.*)$/.exec(l))) {
      r.topLevel = m[1].trim().split(/\s+/).filter(Boolean);
    } else if ((m = /^@@BARON@@ pkg (.*)$/.exec(l))) {
      pkgEntries = m[1].trim().split(/\s+/).filter(Boolean);
    } else if ((m = /^@@BARON@@ file (\S+)$/.exec(l))) {
      const body: string[] = [];
      for (i++; i < lines.length && lines[i] !== '@@BARON@@ endfile'; i++) {
        body.push(lines[i]);
      }
      files.set(m[1], body.join('\n'));
    }
  }
  if (r.errors.length || !r.target) {
    if (!r.errors.length) {
      r.errors.push({ code: 'unknown', message: 'git.check produced no result.' });
    }
    return r;
  }

  // ---- identity from structure ----
  const hasPkgDir = r.topLevel.includes(expectedPkg);
  const hasInit = pkgEntries.includes('__init__.py');
  const hasHooks = pkgEntries.includes('hooks.py');
  const hasBuild = r.topLevel.includes('pyproject.toml') || r.topLevel.includes('setup.py');
  if (!hasPkgDir || !hasInit || !hasHooks) {
    const candidates = [...files.keys()].filter((f) => f.endsWith('/hooks.py')).map((f) => f.split('/')[0]);
    r.errors.push({
      code: 'structure',
      message: `The repository does not contain the Frappe app package "${expectedPkg}" (expected ${expectedPkg}/__init__.py and ${expectedPkg}/hooks.py).` +
        (r.topLevel.length ? ` Top level: ${r.topLevel.slice(0, 20).join(', ')}.` : '') +
        (candidates.length ? ` Found hooks in: ${candidates.join(', ')}.` : ''),
    });
  }
  if (!hasBuild) {
    r.errors.push({ code: 'structure', message: 'No pyproject.toml or setup.py at the repository root.' });
  }
  const py = files.get('pyproject.toml');
  const hooks = files.get(`${expectedPkg}/hooks.py`);
  const meta: AppMetadata = { frappeDependencies: {}, requiredApps: [] };
  if (py) {
    Object.assign(meta, parsePyproject(py));
    if (meta.projectName && meta.projectName.replace(/-/g, '_') !== expectedPkg) {
      r.warnings.push(`pyproject [project].name is "${meta.projectName}", registry name is "${expectedPkg}".`);
    }
  }
  if (hooks) {
    Object.assign(meta, parseHooks(hooks));
    if (meta.hooksAppName && meta.hooksAppName !== expectedPkg) {
      r.warnings.push(`hooks.py app_name is "${meta.hooksAppName}" (package directory is "${expectedPkg}").`);
    }
  }
  const init = files.get(`${expectedPkg}/__init__.py`);
  if (init) {
    meta.version = parseInitVersion(init);
  }
  const pkgJson = files.get('package.json');
  if (pkgJson) {
    meta.nodeEngine = parsePackageJsonEngine(pkgJson);
  }
  if (!meta.requiresPython) {
    r.warnings.push('No requires-python declared; Python compatibility cannot be verified from metadata.');
  }
  if (!Object.keys(meta.frappeDependencies).length) {
    r.warnings.push('No [tool.bench.frappe-dependencies] declared; Frappe version compatibility cannot be verified from metadata.');
  }
  r.metadata = meta;
  r.ok = r.errors.length === 0;
  return r;
}
