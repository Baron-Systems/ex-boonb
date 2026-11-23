import { satisfiesPep440, satisfiesSemver, seriesSatisfiesPep440 } from './versions';

/**
 * Compatibility of a set of applications with a framework + runtime. Pure. Git reachability is NOT an input:
 * only declared metadata (requires-python, frappe-dependencies, required_apps, engines.node, __version__).
 * Every problem names the application that causes it. Unverifiable metadata produces warnings, never silent success.
 */
export interface FrameworkFacts {
  version?: string;
  requiresPython?: string;
  nodeEngine?: string;
}

export interface AppFacts {
  name: string;
  /** Variant label of the registry entry (for conflict messages). */
  variant?: string;
  version?: string;
  requiresPython?: string;
  frappeDependencies: Record<string, string>;
  requiredApps: string[];
}

export interface Runtime {
  /** major.minor, e.g. "3.14" */
  python: string;
  /** exact, e.g. "24.22.3" */
  node: string;
}

export interface Issue {
  app: string; // "frappe" for the framework
  message: string;
}

export interface CompatResult {
  ok: boolean;
  errors: Issue[];
  warnings: Issue[];
  /** Install order (dependencies first). Empty when there is a cycle. */
  order: string[];
}

export function evaluateCompat(fw: FrameworkFacts, apps: AppFacts[], rt: Runtime): CompatResult {
  const errors: Issue[] = [];
  const warnings: Issue[] = [];
  const names = apps.map((a) => a.name);

  // Duplicates / framework as app
  for (const n of new Set(names)) {
    const same = apps.filter((x) => x.name === n);
    if (same.length > 1) {
      const variants = same.map((x) => x.variant).filter(Boolean);
      errors.push({
        app: n,
        message: variants.length === same.length && new Set(variants).size === variants.length
          ? `Conflicting variants of the same application "${n}" are selected: ${variants.map((v) => `"${v}"`).join(' and ')}. A profile can contain only one variant of an application — choose one.`
          : `"${n}" is selected more than once.`,
      });
    }
  }
  if (names.includes('frappe')) {
    errors.push({ app: 'frappe', message: 'The framework cannot be added as an application.' });
  }

  // Framework vs runtime
  if (fw.requiresPython) {
    const r = seriesSatisfiesPep440(rt.python, fw.requiresPython);
    if (r === false) {
      errors.push({ app: 'frappe', message: `Framework requires Python ${fw.requiresPython}; the profile runtime is Python ${rt.python}.` });
    } else if (r === undefined) {
      warnings.push({ app: 'frappe', message: `Cannot verify framework requires-python "${fw.requiresPython}" against Python ${rt.python}.` });
    }
  } else {
    warnings.push({ app: 'frappe', message: 'Framework declares no requires-python.' });
  }
  if (fw.nodeEngine) {
    const r = satisfiesSemver(rt.node, fw.nodeEngine);
    if (r === false) {
      errors.push({ app: 'frappe', message: `Framework requires Node ${fw.nodeEngine}; the profile runtime is Node ${rt.node}.` });
    } else if (r === undefined) {
      warnings.push({ app: 'frappe', message: `Cannot verify framework engines.node "${fw.nodeEngine}".` });
    }
  }
  if (!fw.version) {
    warnings.push({ app: 'frappe', message: 'Framework version (__version__) unknown; frappe-dependencies of apps cannot be verified.' });
  }

  for (const a of apps) {
    // Python
    if (a.requiresPython) {
      const r = seriesSatisfiesPep440(rt.python, a.requiresPython);
      if (r === false) {
        errors.push({ app: a.name, message: `${a.name} requires Python ${a.requiresPython}; the profile runtime is Python ${rt.python}.` });
      } else if (r === undefined) {
        warnings.push({ app: a.name, message: `Cannot verify ${a.name} requires-python "${a.requiresPython}".` });
      }
    } else {
      warnings.push({ app: a.name, message: `${a.name} declares no requires-python.` });
    }
    // frappe-dependencies
    const deps = Object.entries(a.frappeDependencies);
    if (!deps.length) {
      warnings.push({ app: a.name, message: `${a.name} declares no [tool.bench.frappe-dependencies]; Frappe compatibility is unverified.` });
    }
    for (const [dep, spec] of deps) {
      if (dep === 'frappe') {
        if (!fw.version) {
          continue;
        }
        const r = satisfiesPep440(fw.version, spec);
        if (r === false) {
          errors.push({ app: a.name, message: `${a.name} requires frappe ${spec}; the framework is ${fw.version}.` });
        } else if (r === undefined) {
          warnings.push({ app: a.name, message: `Cannot verify ${a.name} requirement frappe "${spec}".` });
        }
        continue;
      }
      const other = apps.find((x) => x.name === dep);
      if (!other) {
        errors.push({ app: a.name, message: `${a.name} requires ${dep} ${spec}, which is not in this profile.` });
      } else if (!other.version) {
        warnings.push({ app: a.name, message: `${a.name} requires ${dep} ${spec}; the version of ${dep} is unknown.` });
      } else {
        const r = satisfiesPep440(other.version, spec);
        if (r === false) {
          errors.push({ app: a.name, message: `${a.name} requires ${dep} ${spec}; ${dep} in this profile is ${other.version}.` });
        } else if (r === undefined) {
          warnings.push({ app: a.name, message: `Cannot verify ${a.name} requirement ${dep} "${spec}".` });
        }
      }
    }
    // required_apps presence
    for (const dep of a.requiredApps) {
      if (dep !== 'frappe' && !names.includes(dep)) {
        errors.push({ app: a.name, message: `${a.name} lists ${dep} in required_apps, but ${dep} is not in this profile.` });
      }
    }
  }

  const order = installOrder(apps, errors);
  return { ok: errors.length === 0, errors: dedupe(errors), warnings: dedupe(warnings), order };
}

/** Kahn's algorithm, stable by selection order. Cycles are reported (naming the apps involved). */
export function installOrder(apps: AppFacts[], errors: Issue[] = []): string[] {
  const names = apps.map((a) => a.name);
  const deps = new Map(apps.map((a) => [a.name, new Set([...a.requiredApps, ...Object.keys(a.frappeDependencies)].filter((d) => d !== 'frappe' && names.includes(d) && d !== a.name))]));
  const order: string[] = [];
  const remaining = [...names];
  while (remaining.length) {
    const next = remaining.find((n) => [...(deps.get(n) ?? [])].every((d) => order.includes(d)));
    if (!next) {
      errors.push({ app: remaining[0], message: `Circular dependency between: ${remaining.join(', ')}.` });
      return [];
    }
    order.push(next);
    remaining.splice(remaining.indexOf(next), 1);
  }
  return order;
}

function dedupe(list: Issue[]): Issue[] {
  const seen = new Set<string>();
  return list.filter((i) => {
    const k = `${i.app}\u0000${i.message}`;
    if (seen.has(k)) {
      return false;
    }
    seen.add(k);
    return true;
  });
}
