import { Check, CheckStatus, PreflightFacts, PreflightThresholds } from './types';

/**
 * Turns facts into checks. Pure. Thresholds are configurable (baron.preflight.*) — the numbers are starting estimates
 * to be replaced by measured values in Phase 4, not hard limits. Nothing here blocks the user permanently: later phases
 * allow an explicit, logged override of resource warnings.
 */
export const SUPPORTED_UBUNTU = ['22.04', '24.04'];
export const MIN_DOCKER_MAJOR = 24;
export const MIN_COMPOSE = [2, 20] as const;

const GB = 1024 ** 3;
const gb = (b: number | undefined) => (b === undefined ? '?' : `${(b / GB).toFixed(1)} GB`);

export function majorMinor(v: string | undefined): [number, number] | undefined {
  const m = /^(\d+)\.(\d+)/.exec(v ?? '');
  return m ? [Number(m[1]), Number(m[2])] : undefined;
}

/** The df entry with the longest mount point that is a prefix of `path`. */
export function diskFor(facts: PreflightFacts, path: string) {
  return [...facts.disks]
    .filter((d) => path === d.mount || path.startsWith(d.mount.endsWith('/') ? d.mount : `${d.mount}/`) || d.mount === '/')
    .sort((a, b) => b.mount.length - a.mount.length)[0];
}

const PROXY_HINT = /(^|\/)(nginx|traefik|caddy|haproxy|httpd|apache)(:|$|@)/i;
const DB_HINT = /(^|\/)(mariadb|mysql|postgres)(:|$|@)/i;
const REDIS_HINT = /(^|\/)(redis|valkey|keydb)(:|$|@)/i;
const FRAPPE_HINT = /frappe|erpnext/i;

export function detectedProxies(f: PreflightFacts): string[] {
  const out: string[] = [];
  for (const s of ['nginx', 'apache2', 'caddy', 'traefik', 'haproxy']) {
    if (f.services[s] === 'active') {
      out.push(`${s} (host service)`);
    }
  }
  for (const c of f.docker.containers) {
    if (PROXY_HINT.test(c.image)) {
      out.push(`${c.name} (container ${c.image}, ${c.state})`);
    }
  }
  return out;
}

export function detectedDatabases(f: PreflightFacts): string[] {
  const out: string[] = [];
  for (const s of ['mariadb', 'mysql', 'postgresql']) {
    if (f.services[s] === 'active') {
      out.push(`${s} (host service)`);
    }
  }
  for (const c of f.docker.containers) {
    if (DB_HINT.test(c.image)) {
      out.push(`${c.name} (container ${c.image}, ${c.state})`);
    }
  }
  for (const l of f.listeners) {
    if ((l.port === 3306 || l.port === 5432) && !out.some((o) => o.includes(`:${l.port}`))) {
      out.push(`listener ${l.address}:${l.port}`);
    }
  }
  return out;
}

export function detectedRedis(f: PreflightFacts): string[] {
  const out: string[] = [];
  if (f.services['redis-server'] === 'active') {
    out.push('redis-server (host service)');
  }
  for (const c of f.docker.containers) {
    if (REDIS_HINT.test(c.image)) {
      out.push(`${c.name} (container ${c.image}, ${c.state})`);
    }
  }
  return out;
}

export function evaluate(f: PreflightFacts, t: PreflightThresholds): Check[] {
  const checks: Check[] = [];
  const add = (id: string, title: string, status: CheckStatus, detail: string, hint?: string) =>
    checks.push({ id, title, status, detail, ...(hint ? { hint } : {}) });

  // OS
  const osName = f.os.prettyName ?? `${f.os.id ?? 'unknown'} ${f.os.versionId ?? ''}`.trim();
  if (f.os.id === 'ubuntu' && f.os.versionId && SUPPORTED_UBUNTU.includes(f.os.versionId)) {
    add('os', 'Operating system', 'pass', osName);
  } else if (f.os.id === 'ubuntu') {
    add('os', 'Operating system', 'warn', `${osName} is not a supported release`, `Supported: Ubuntu ${SUPPORTED_UBUNTU.join(' / ')} LTS.`);
  } else {
    add('os', 'Operating system', 'fail', `${osName} is not supported`, `Supported: Ubuntu ${SUPPORTED_UBUNTU.join(' / ')} LTS.`);
  }

  // Architecture
  if (f.arch === 'x86_64' || f.arch === 'aarch64') {
    add('arch', 'CPU architecture', 'pass', f.arch);
  } else {
    add('arch', 'CPU architecture', 'fail', f.arch ?? 'unknown', 'Only x86_64 and aarch64 are supported.');
  }

  // CPU
  const cores = f.cpu.cores;
  if (cores === undefined) {
    add('cpu', 'CPU cores', 'warn', 'unknown');
  } else {
    add('cpu', 'CPU cores', cores >= t.minCpuCores ? 'pass' : 'warn', `${cores} core(s)${f.cpu.model ? ` — ${f.cpu.model}` : ''}`,
      cores >= t.minCpuCores ? undefined : `At least ${t.minCpuCores} cores recommended; image builds will be slow.`);
  }

  // RAM
  const ram = f.mem.totalBytes;
  if (ram === undefined) {
    add('ram', 'Memory', 'warn', 'unknown');
  } else {
    const ramGb = ram / GB;
    const detail = `${gb(ram)} total, ${gb(f.mem.availableBytes)} available`;
    // Small tolerance: a "4 GB" VPS usually reports ~3.8 GB.
    if (ramGb + 0.4 < t.minRamGB) {
      add('ram', 'Memory', 'fail', detail, `Below ${t.minRamGB} GB: limited experiments only, not suitable for production. Can be overridden manually later.`);
    } else if (ramGb + 0.4 < t.recommendedRamGB) {
      add('ram', 'Memory', 'warn', detail, `Below ${t.recommendedRamGB} GB: experimental / very small sites only.`);
    } else {
      add('ram', 'Memory', 'pass', detail);
    }
  }

  // Swap
  if (f.mem.swapTotalBytes !== undefined) {
    add('swap', 'Swap', f.mem.swapTotalBytes > 0 ? 'pass' : 'warn', f.mem.swapTotalBytes > 0 ? gb(f.mem.swapTotalBytes) : 'none',
      f.mem.swapTotalBytes > 0 ? undefined : 'No swap: image builds (yarn/esbuild) may be OOM-killed on small servers.');
  }

  // Disk (where Docker stores data)
  const dataPath = f.docker.rootDir ?? '/var/lib/docker';
  const disk = diskFor(f, dataPath);
  if (!disk) {
    add('disk', 'Disk space', 'warn', 'unknown');
  } else {
    const free = disk.availBytes / GB;
    const detail = `${gb(disk.availBytes)} free of ${gb(disk.sizeBytes)} on ${disk.mount} (Docker data: ${dataPath})`;
    add('disk', 'Disk space', free < t.minDiskGB ? 'fail' : free < t.recommendedDiskGB ? 'warn' : 'pass', detail,
      free < t.recommendedDiskGB ? `At least ${t.recommendedDiskGB} GB free recommended for images, volumes and backups.` : undefined);
  }

  // Docker
  const d = f.docker;
  if (!d.installed) {
    add('docker', 'Docker Engine', 'warn', 'not installed', 'Baron can install Docker Engine later, only with your explicit approval.');
  } else if (!d.accessible) {
    add('docker', 'Docker Engine', 'warn', `installed (${d.path}) but not accessible: ${d.accessError ?? 'unknown error'}`,
      `The SSH user "${f.user.name ?? '?'}" is not in the docker group, or the daemon is stopped. No change was made.`);
  } else {
    const mm = majorMinor(d.serverVersion);
    const okVer = mm !== undefined && mm[0] >= MIN_DOCKER_MAJOR;
    add('docker', 'Docker Engine', okVer ? 'pass' : 'warn', `server ${d.serverVersion}${d.rootless ? ' (rootless)' : ''}`,
      okVer ? undefined : `Docker ${MIN_DOCKER_MAJOR}+ is recommended.`);
  }
  if (d.installed) {
    const cmm = majorMinor(d.composeVersion);
    if (!d.composeVersion) {
      add('compose', 'Docker Compose v2', 'warn', d.composeV1Path ? `only legacy docker-compose v1 (${d.composeV1Path})` : 'not installed',
        'The docker compose v2 plugin is required.');
    } else {
      const okC = !!cmm && (cmm[0] > MIN_COMPOSE[0] || (cmm[0] === MIN_COMPOSE[0] && cmm[1] >= MIN_COMPOSE[1]));
      add('compose', 'Docker Compose v2', okC ? 'pass' : 'warn', d.composeVersion, okC ? undefined : `Compose ${MIN_COMPOSE.join('.')}+ recommended.`);
    }
    if (d.accessible) {
      if (d.storageDriver) {
        // overlay2 (classic) or overlayfs (containerd image store, default for new Docker 29+ installs).
        const goodDriver = d.storageDriver === 'overlay2' || d.storageDriver === 'overlayfs';
        add('storage', 'Storage driver', goodDriver ? 'pass' : 'warn', d.storageDriver,
          goodDriver ? undefined : 'overlay2 / overlayfs is recommended.');
      }
      const userNets = d.networks.filter((n) => !['bridge', 'host', 'none'].includes(n.name));
      add('networks', 'Docker networks', userNets.length > 25 ? 'warn' : 'info', `${d.networks.length} network(s), ${userNets.length} user-defined`,
        userNets.length > 25 ? 'Default address pools are nearly exhausted; Baron will allocate explicit subnets.' : undefined);
      add('containers', 'Containers', 'info', `${d.containersRunning ?? 0} running / ${d.containersTotal ?? d.containers.length} total, ${d.volumes.length} volume(s), ${d.images ?? '?'} image(s)`);
    }
  }

  // User privileges (informational; nothing is executed with sudo in Phase 2)
  const isRoot = f.user.uid === 0;
  const inDocker = f.user.groups.includes('docker');
  const canSudo = f.user.groups.some((g) => g === 'sudo' || g === 'admin' || g === 'wheel');
  add('user', 'SSH user', isRoot ? 'warn' : 'info',
    `${f.user.name ?? '?'} (uid ${f.user.uid ?? '?'})${inDocker ? ', in docker group' : ''}${canSudo ? ', in sudo group' : ''}`,
    isRoot ? 'Connecting as root works, but a dedicated non-root user (in the docker group) is recommended.' : undefined);

  // Ports 80/443
  const webPorts = f.listeners.filter((l) => l.port === 80 || l.port === 443);
  const proxies = detectedProxies(f);
  if (webPorts.length) {
    add('ports', 'Ports 80/443', 'warn', `in use: ${webPorts.map((l) => `${l.address}:${l.port}`).join(', ')}${proxies.length ? ` — ${proxies.join('; ')}` : ''}`,
      'An existing web server/proxy holds 80/443. Baron will never stop it automatically; you will choose how to integrate.');
  } else {
    add('ports', 'Ports 80/443', 'pass', 'free');
  }
  if (proxies.length && !webPorts.length) {
    add('proxy', 'Reverse proxy', 'info', proxies.join('; '));
  }

  const dbs = detectedDatabases(f);
  if (dbs.length) {
    add('databases', 'Existing databases', 'info', dbs.join('; '));
  }
  const redis = detectedRedis(f);
  if (redis.length) {
    add('redis', 'Existing Redis', 'info', redis.join('; '));
  }

  // Existing Frappe
  const frappeContainers = d.containers.filter((c) => FRAPPE_HINT.test(c.image) || FRAPPE_HINT.test(c.name));
  if (f.baronStatePresent || frappeContainers.length || f.benchConfigs.length) {
    const parts = [
      f.baronStatePresent ? 'Baron state found (/opt/baron/state.json)' : '',
      frappeContainers.length ? `${frappeContainers.length} Frappe-like container(s)` : '',
      f.benchConfigs.length ? `bench(es): ${f.benchConfigs.map((p) => p.replace(/\/sites\/common_site_config\.json$/, '')).join(', ')}` : '',
    ].filter(Boolean);
    add('frappe', 'Existing Frappe', 'info', parts.join('; '));
  }

  // Time sync (needed for TLS)
  if (f.timesync.ntpSynchronized !== undefined) {
    add('time', 'Time sync', f.timesync.ntpSynchronized ? 'pass' : 'warn',
      `${f.timesync.ntpSynchronized ? 'synchronised' : 'NOT synchronised'}${f.timesync.timezone ? `, ${f.timesync.timezone}` : ''}`,
      f.timesync.ntpSynchronized ? undefined : 'Clock drift breaks TLS certificate issuance.');
  }

  return checks;
}

export function summarise(checks: Check[]): Record<CheckStatus, number> {
  const s: Record<CheckStatus, number> = { pass: 0, warn: 0, fail: 0, info: 0 };
  for (const c of checks) {
    s[c.status]++;
  }
  return s;
}
