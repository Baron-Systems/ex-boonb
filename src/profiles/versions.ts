/**
 * Version-range evaluation used by profile compatibility checks.
 *  - PEP 440 subset (requires-python, tool.bench.frappe-dependencies): ==, !=, >=, <=, >, <, ~=, ===, ==X.*, !=X.*
 *  - npm semver subset (package.json engines.node): >=, <=, >, <, =, ^, ~, x-ranges, space = AND, || = OR
 * Every function returns `undefined` when it cannot interpret the input, so callers report "unverifiable" instead of
 * silently treating an unknown range as compatible.
 */
export type Tri = boolean | undefined;

export function parseVersion(v: string): number[] | undefined {
  const m = /^\s*v?(\d+(?:\.\d+)*)/.exec(v);
  return m ? m[1].split('.').map(Number) : undefined;
}

export function compareVersions(a: number[], b: number[]): number {
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d) {
      return d < 0 ? -1 : 1;
    }
  }
  return 0;
}

function pepClause(version: number[], clause: string): Tri {
  const m = /^\s*(===|==|!=|~=|>=|<=|>|<)\s*([0-9][0-9.]*)(\.\*)?\s*$/.exec(clause);
  if (!m) {
    return undefined;
  }
  const [, op, raw, wildcard] = m;
  const target = raw.replace(/\.$/, '').split('.').map(Number);
  if (wildcard) {
    const prefixEq = target.every((t, i) => (version[i] ?? 0) === t);
    return op === '==' ? prefixEq : op === '!=' ? !prefixEq : undefined;
  }
  const c = compareVersions(version, target);
  switch (op) {
    case '==':
    case '===':
      return c === 0;
    case '!=':
      return c !== 0;
    case '>=':
      return c >= 0;
    case '<=':
      return c <= 0;
    case '>':
      return c > 0;
    case '<':
      return c < 0;
    case '~=': {
      if (target.length < 2) {
        return undefined;
      }
      const upper = target.slice(0, -1);
      upper[upper.length - 1]++;
      return c >= 0 && compareVersions(version, upper) < 0;
    }
  }
  return undefined;
}

/** PEP 440 specifier set ("," = AND). */
export function satisfiesPep440(version: string, spec: string): Tri {
  const v = parseVersion(version);
  if (!v) {
    return undefined;
  }
  const clauses = spec.split(',').map((c) => c.trim()).filter(Boolean);
  if (!clauses.length) {
    return true;
  }
  let result: Tri = true;
  for (const c of clauses) {
    const r = pepClause(v, c);
    if (r === undefined) {
      return undefined;
    }
    result = result && r;
  }
  return result;
}

/**
 * A runtime known only as "major.minor" (e.g. Python 3.14 from python:3.14-slim) satisfies a spec when the whole
 * series does: checked at the first and a late patch. Mixed results → undefined (depends on the patch version).
 */
export function seriesSatisfiesPep440(series: string, spec: string): Tri {
  const lo = satisfiesPep440(`${series}.0`, spec);
  const hi = satisfiesPep440(`${series}.999`, spec);
  if (lo === undefined || hi === undefined) {
    return undefined;
  }
  return lo === hi ? lo : undefined;
}

// ---------- npm semver subset ----------

function semverComparator(version: number[], comp: string): Tri {
  const c = comp.trim();
  if (!c || c === '*' || c.toLowerCase() === 'x') {
    return true;
  }
  let m = /^\^v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?$/i.exec(c);
  if (m) {
    const [maj, min, pat] = [Number(m[1]), m[2] && /\d/.test(m[2]) ? Number(m[2]) : 0, m[3] && /\d/.test(m[3]) ? Number(m[3]) : 0];
    const lo = [maj, min, pat];
    const hi = maj > 0 ? [maj + 1, 0, 0] : min > 0 ? [0, min + 1, 0] : [0, 0, pat + 1];
    return compareVersions(version, lo) >= 0 && compareVersions(version, hi) < 0;
  }
  m = /^~v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?$/i.exec(c);
  if (m) {
    const maj = Number(m[1]);
    const hasMin = m[2] && /\d/.test(m[2]);
    const lo = [maj, hasMin ? Number(m[2]) : 0, m[3] && /\d/.test(m[3]) ? Number(m[3]) : 0];
    const hi = hasMin ? [maj, Number(m[2]) + 1, 0] : [maj + 1, 0, 0];
    return compareVersions(version, lo) >= 0 && compareVersions(version, hi) < 0;
  }
  m = /^(>=|<=|>|<|=)?\s*v?(\d+|x|\*)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?$/i.exec(c);
  if (!m) {
    return undefined;
  }
  const op = m[1] ?? '=';
  const parts = [m[2], m[3], m[4]];
  const fixed = parts.filter((p) => p !== undefined && /^\d+$/.test(p)).map(Number);
  const wild = parts.length !== fixed.length && fixed.length < 3;
  if (op === '=' && (wild || parts.filter((p) => p !== undefined).length < 3)) {
    // x-range / partial: prefix match
    return fixed.every((f, i) => version[i] === f);
  }
  const target = [fixed[0] ?? 0, fixed[1] ?? 0, fixed[2] ?? 0];
  const partial = parts.filter((p) => p !== undefined && /^\d+$/.test(p)).length;
  const cmp = compareVersions(version, target);
  switch (op) {
    case '>=':
      return cmp >= 0;
    case '<=':
      // "<=24" means "<25" (whole partial range included)
      return partial < 3 ? compareVersions(version, bump(target, partial)) < 0 : cmp <= 0;
    case '>':
      return partial < 3 ? compareVersions(version, bump(target, partial)) >= 0 : cmp > 0;
    case '<':
      return cmp < 0;
    case '=':
      return cmp === 0;
  }
  return undefined;
}

function bump(v: number[], partial: number): number[] {
  const out = [...v];
  out[Math.max(0, partial - 1)]++;
  for (let i = partial; i < 3; i++) {
    out[i] = 0;
  }
  return out;
}

export function satisfiesSemver(version: string, range: string): Tri {
  const v = parseVersion(version);
  if (!v) {
    return undefined;
  }
  if (/\s-\s/.test(range)) {
    return undefined; // hyphen ranges not supported → unverifiable
  }
  let any = false;
  let unknown = false;
  for (const alt of range.split('||')) {
    const comps = alt.trim().split(/\s+/).filter(Boolean);
    let ok: Tri = true;
    for (const c of comps.length ? comps : ['*']) {
      const r = semverComparator(v, c);
      if (r === undefined) {
        ok = undefined;
        break;
      }
      ok = ok && r;
    }
    if (ok === undefined) {
      unknown = true;
    } else if (ok) {
      any = true;
    }
  }
  return any ? true : unknown ? undefined : false;
}
