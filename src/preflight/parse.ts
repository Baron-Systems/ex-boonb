import { DiskInfo, DockerContainer, DockerFacts, DockerNetwork, DockerVolume, Listener, PreflightFacts } from './types';

/** Split probe output into sections. Pure and defensive: unknown or truncated sections are ignored. */
export interface Section {
  output: string;
  rc: number;
}

export function splitSections(stdout: string): Map<string, Section> {
  const out = new Map<string, Section>();
  const re = /^@@BARON@@ begin (\S+)\n([\s\S]*?)\n?@@BARON@@ end \1 (\d+)$/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(stdout))) {
    out.set(m[1], { output: m[2].replace(/\n$/, ''), rc: Number(m[3]) });
  }
  return out;
}

const ok = (s: Section | undefined): string | undefined => (s && s.rc === 0 ? s.output.trim() : undefined);

function parseOsRelease(text: string | undefined): PreflightFacts['os'] {
  const kv: Record<string, string> = {};
  for (const line of (text ?? '').split('\n')) {
    const m = /^([A-Z_]+)=(.*)$/.exec(line.trim());
    if (m) {
      kv[m[1]] = m[2].replace(/^"(.*)"$/, '$1');
    }
  }
  return { id: kv.ID, versionId: kv.VERSION_ID, prettyName: kv.PRETTY_NAME, codename: kv.VERSION_CODENAME };
}

function parseMeminfo(text: string | undefined): PreflightFacts['mem'] {
  const kb = (k: string) => {
    const m = new RegExp(`^${k}:\\s+(\\d+) kB`, 'm').exec(text ?? '');
    return m ? Number(m[1]) * 1024 : undefined;
  };
  return { totalBytes: kb('MemTotal'), availableBytes: kb('MemAvailable'), swapTotalBytes: kb('SwapTotal'), swapFreeBytes: kb('SwapFree') };
}

export function parseDf(text: string | undefined): DiskInfo[] {
  const out: DiskInfo[] = [];
  for (const line of (text ?? '').split('\n').slice(1)) {
    const p = line.trim().split(/\s+/);
    if (p.length >= 6 && /^\d+$/.test(p[1])) {
      out.push({ filesystem: p[0], sizeBytes: Number(p[1]), usedBytes: Number(p[2]), availBytes: Number(p[3]), mount: p.slice(5).join(' ') });
    }
  }
  return out;
}

export function parseSs(text: string | undefined): Listener[] {
  const out: Listener[] = [];
  for (const line of (text ?? '').split('\n')) {
    const p = line.trim().split(/\s+/);
    // State Recv-Q Send-Q Local:Port Peer:Port
    const local = p.length >= 4 ? p[3] : undefined;
    const m = local ? /^(.*):(\d+)$/.exec(local) : null;
    if (m && !out.some((l) => l.address === m[1] && l.port === Number(m[2]))) {
      out.push({ address: m[1], port: Number(m[2]) });
    }
  }
  return out.sort((a, b) => a.port - b.port);
}

function jsonLines<T>(text: string | undefined): T[] {
  const out: T[] = [];
  for (const line of (text ?? '').split('\n')) {
    const t = line.trim();
    if (t.startsWith('{')) {
      try {
        out.push(JSON.parse(t) as T);
      } catch {
        /* skip */
      }
    }
  }
  return out;
}

function jsonObject(text: string | undefined): Record<string, unknown> | undefined {
  if (!text) {
    return undefined;
  }
  const start = text.indexOf('{');
  const end = text.lastIndexOf('}');
  if (start < 0 || end <= start) {
    return undefined;
  }
  try {
    return JSON.parse(text.slice(start, end + 1)) as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

const str = (v: unknown): string | undefined => (typeof v === 'string' && v ? v : undefined);
const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);

function parseDocker(s: Map<string, Section>): DockerFacts {
  const path = ok(s.get('docker_path'));
  const version = jsonObject(s.get('docker_version')?.output);
  const client = (version?.Client ?? undefined) as Record<string, unknown> | undefined;
  const server = (version?.Server ?? undefined) as Record<string, unknown> | undefined;
  const info = jsonObject(s.get('docker_info')?.output);
  const infoErrors = Array.isArray(info?.ServerErrors) ? (info!.ServerErrors as unknown[]).map(String) : [];
  const rawErr = [s.get('docker_version')?.output, s.get('docker_info')?.output].join('\n');
  const accessible = !!path && !!str(server?.Version) && infoErrors.length === 0 && s.get('docker_ps')?.rc === 0;
  let accessError: string | undefined;
  if (path && !accessible) {
    const m = /(permission denied[^\n]*|Cannot connect to the Docker daemon[^\n]*|error during connect[^\n]*)/i.exec(rawErr);
    accessError = m?.[1] ?? infoErrors[0] ?? 'Docker daemon is not reachable.';
  }
  const securityOptions = Array.isArray(info?.SecurityOptions) ? (info!.SecurityOptions as unknown[]).map(String) : [];

  const containers: DockerContainer[] = accessible
    ? jsonLines<Record<string, unknown>>(s.get('docker_ps')?.output).map((c) => ({
        id: String(c.ID ?? ''),
        name: String(c.Names ?? ''),
        image: String(c.Image ?? ''),
        state: String(c.State ?? ''),
        status: String(c.Status ?? ''),
        ports: String(c.Ports ?? ''),
        labels: String(c.Labels ?? ''),
        networks: String(c.Networks ?? ''),
      }))
    : [];
  const networks: DockerNetwork[] = accessible
    ? jsonLines<Record<string, unknown>>(s.get('docker_networks')?.output).map((n) => ({
        id: String(n.ID ?? ''),
        name: String(n.Name ?? ''),
        driver: String(n.Driver ?? ''),
        scope: String(n.Scope ?? ''),
        internal: n.Internal === true || n.Internal === 'true',
      }))
    : [];
  const volumes: DockerVolume[] = accessible
    ? jsonLines<Record<string, unknown>>(s.get('docker_volumes')?.output).map((v) => ({
        name: String(v.Name ?? ''),
        driver: String(v.Driver ?? ''),
        labels: String(v.Labels ?? ''),
      }))
    : [];

  return {
    installed: !!path,
    ...(path ? { path } : {}),
    clientVersion: str(client?.Version),
    serverVersion: str(server?.Version),
    accessible,
    ...(accessError ? { accessError } : {}),
    composeVersion: ok(s.get('compose_version'))?.replace(/^v/, '').split('\n')[0] || undefined,
    composeV1Path: ok(s.get('compose_v1')) || undefined,
    rootDir: str(info?.DockerRootDir),
    storageDriver: str(info?.Driver),
    cgroupVersion: str(info?.CgroupVersion),
    rootless: securityOptions.some((o) => /rootless/.test(o)),
    containersTotal: num(info?.Containers),
    containersRunning: num(info?.ContainersRunning),
    images: num(info?.Images),
    containers,
    networks,
    volumes,
  };
}

export function parseProbe(stdout: string): PreflightFacts {
  const s = splitSections(stdout);
  const idOut = ok(s.get('id')) ?? '';
  const uid = /uid=(\d+)\(([^)]+)\)/.exec(idOut);
  const groupsPart = /groups=(.*)$/.exec(idOut)?.[1] ?? '';
  const groups = [...groupsPart.matchAll(/\d+\(([^)]+)\)/g)].map((m) => m[1]);
  const load = ok(s.get('loadavg'))?.split(/\s+/).slice(0, 3).map(Number);
  const timesync = ok(s.get('timesync')) ?? '';
  const ntp = /NTPSynchronized=(yes|no)/.exec(timesync)?.[1];
  const services: Record<string, string> = {};
  const svcNames = ['docker', 'containerd', 'nginx', 'apache2', 'caddy', 'traefik', 'haproxy', 'mariadb', 'mysql', 'postgresql', 'redis-server'];
  const svcLines = (s.get('services')?.output ?? '').split('\n').map((l) => l.trim()).filter(Boolean);
  if (svcLines.length === svcNames.length) {
    svcNames.forEach((n, i) => (services[n] = svcLines[i]));
  }
  const cores = Number(ok(s.get('cpu')));

  return {
    probeVersion: Number(ok(s.get('probe'))) || undefined,
    os: parseOsRelease(ok(s.get('os'))),
    kernel: ok(s.get('kernel')),
    arch: ok(s.get('arch')),
    virt: s.get('virt')?.output.trim() || undefined,
    hostname: ok(s.get('hostname')),
    cpu: { cores: Number.isFinite(cores) && cores > 0 ? cores : undefined, model: ok(s.get('cpumodel'))?.replace(/^model name\s*:\s*/, '') },
    mem: parseMeminfo(ok(s.get('meminfo'))),
    disks: parseDf(s.get('df')?.output),
    load: load && load.length === 3 && load.every(Number.isFinite) ? (load as [number, number, number]) : undefined,
    uptimeSec: Number(ok(s.get('uptime'))?.split(/\s+/)[0]) || undefined,
    user: { uid: uid ? Number(uid[1]) : undefined, name: uid?.[2], groups },
    timesync: { ntpSynchronized: ntp === undefined ? undefined : ntp === 'yes', timezone: /Timezone=(\S+)/.exec(timesync)?.[1] },
    listeners: parseSs(ok(s.get('listen'))),
    services,
    docker: parseDocker(s),
    baronStatePresent: s.get('baron_state')?.rc === 0,
    benchConfigs: (s.get('benches')?.output ?? '').split('\n').map((l) => l.trim()).filter((l) => l.startsWith('/') && l.endsWith('common_site_config.json')),
  };
}
