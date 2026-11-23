import { splitSections } from '../preflight/parse';

/** Live Docker inventory of one server (from OP_DOCKER_INVENTORY). */
export interface ContainerInfo {
  id: string;
  name: string;
  image: string;
  imageId: string;
  state: string; // running | exited | paused | restarting | created | dead
  health?: string;
  status: string;
  startedAt?: string;
  restartPolicy: string;
  labels: Record<string, string>;
  networks: string[];
  /** Named volumes and bind mounts (source for binds). */
  volumes: string[];
  binds: string[];
  ports: string[];
  composeProject?: string;
  composeService?: string;
  baronSite?: string;
  baronManaged: boolean;
  stats?: { cpu: string; mem: string; memPerc: string; net: string; block: string };
}

export interface ImageInfo {
  id: string;
  repoTags: string[];
  size: string;
  created: string;
}

export interface NetworkInfo {
  id: string;
  name: string;
  driver: string;
  scope: string;
  internal: boolean;
  labels: string;
}

export interface VolumeInfo {
  name: string;
  driver: string;
  labels: string;
}

export interface DockerInventory {
  collectedAt: string;
  serverVersion?: string;
  accessible: boolean;
  error?: string;
  containers: ContainerInfo[];
  images: ImageInfo[];
  networks: NetworkInfo[];
  volumes: VolumeInfo[];
}

export const LABEL_COMPOSE_PROJECT = 'com.docker.compose.project';
export const LABEL_COMPOSE_SERVICE = 'com.docker.compose.service';
export const LABEL_BARON_MANAGED = 'com.baronsystems.managed';
export const LABEL_BARON_SITE = 'com.baronsystems.site';

function jsonLines(text: string | undefined): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  for (const l of (text ?? '').split('\n')) {
    const t = l.trim();
    if (t.startsWith('{')) {
      try {
        out.push(JSON.parse(t) as Record<string, unknown>);
      } catch {
        /* skip */
      }
    }
  }
  return out;
}

function parseLabelString(s: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of s.split(',')) {
    const i = part.indexOf('=');
    if (i > 0) {
      out[part.slice(0, i)] = part.slice(i + 1);
    }
  }
  return out;
}

const str = (v: unknown) => (typeof v === 'string' ? v : '');
const obj = (v: unknown) => (v && typeof v === 'object' ? (v as Record<string, unknown>) : {});

export function parseInspect(text: string | undefined): ContainerInfo[] {
  let arr: unknown;
  try {
    const t = (text ?? '').trim();
    arr = JSON.parse(t.slice(t.indexOf('['), t.lastIndexOf(']') + 1));
  } catch {
    return [];
  }
  if (!Array.isArray(arr)) {
    return [];
  }
  return arr.map((raw) => {
    const c = obj(raw);
    const state = obj(c.State);
    const config = obj(c.Config);
    const hostConfig = obj(c.HostConfig);
    const labels = Object.fromEntries(Object.entries(obj(config.Labels)).map(([k, v]) => [k, String(v)]));
    const nets = Object.keys(obj(obj(c.NetworkSettings).Networks));
    const mounts = Array.isArray(c.Mounts) ? (c.Mounts as unknown[]).map(obj) : [];
    const ports = Object.entries(obj(obj(c.NetworkSettings).Ports)).flatMap(([p, binds]) =>
      Array.isArray(binds) && binds.length ? (binds as unknown[]).map((b) => `${str(obj(b).HostIp) || '0.0.0.0'}:${str(obj(b).HostPort)}->${p}`) : [p],
    );
    const status = str(state.Status);
    const health = str(obj(state.Health).Status) || undefined;
    return {
      id: str(c.Id),
      name: str(c.Name).replace(/^\//, ''),
      image: str(config.Image),
      imageId: str(c.Image),
      state: status,
      ...(health ? { health } : {}),
      status: `${status}${health ? ` (${health})` : ''}${state.ExitCode && status === 'exited' ? `, exit ${state.ExitCode}` : ''}`,
      startedAt: str(state.StartedAt) || undefined,
      restartPolicy: str(obj(hostConfig.RestartPolicy).Name) || 'no',
      labels,
      networks: nets,
      volumes: mounts.filter((m) => m.Type === 'volume').map((m) => str(m.Name)),
      binds: mounts.filter((m) => m.Type === 'bind').map((m) => str(m.Source)),
      ports,
      composeProject: labels[LABEL_COMPOSE_PROJECT],
      composeService: labels[LABEL_COMPOSE_SERVICE],
      baronSite: labels[LABEL_BARON_SITE],
      baronManaged: labels[LABEL_BARON_MANAGED] === 'true',
    };
  });
}

export function parseInventory(stdout: string): DockerInventory {
  const s = splitSections(stdout);
  const version = s.get('version');
  let serverVersion: string | undefined;
  try {
    const t = version?.output ?? '';
    const v = JSON.parse(t.slice(t.indexOf('{'), t.lastIndexOf('}') + 1)) as { Server?: { Version?: string } | null };
    serverVersion = v.Server?.Version;
  } catch {
    /* ignore */
  }
  const accessible = !!serverVersion && s.get('ids')?.rc === 0;
  if (!accessible) {
    const err = [version?.output, s.get('ids')?.output].join('\n');
    const m = /(permission denied[^\n]*|Cannot connect to the Docker daemon[^\n]*|command not found|No such file or directory)/i.exec(err);
    return {
      collectedAt: new Date().toISOString(),
      accessible: false,
      error: m?.[1] ?? 'Docker daemon is not reachable.',
      containers: [],
      images: [],
      networks: [],
      volumes: [],
    };
  }

  const containers = parseInspect(s.get('inspect')?.output);
  const stats = new Map(
    jsonLines(s.get('stats')?.output).map((x) => [
      str(x.ID),
      { cpu: str(x.CPUPerc), mem: str(x.MemUsage), memPerc: str(x.MemPerc), net: str(x.NetIO), block: str(x.BlockIO) },
    ]),
  );
  for (const c of containers) {
    const st = stats.get(c.id) ?? [...stats.entries()].find(([k]) => c.id.startsWith(k) || k.startsWith(c.id))?.[1];
    if (st && c.state === 'running') {
      c.stats = st;
    }
  }

  const images = jsonLines(s.get('images')?.output).reduce<ImageInfo[]>((acc, i) => {
    const id = str(i.ID);
    const tag = str(i.Repository) && str(i.Repository) !== '<none>' ? `${str(i.Repository)}:${str(i.Tag)}` : undefined;
    const existing = acc.find((x) => x.id === id);
    if (existing) {
      if (tag) {
        existing.repoTags.push(tag);
      }
    } else {
      acc.push({ id, repoTags: tag ? [tag] : [], size: str(i.Size), created: str(i.CreatedSince) || str(i.CreatedAt) });
    }
    return acc;
  }, []);

  return {
    collectedAt: new Date().toISOString(),
    serverVersion,
    accessible: true,
    containers,
    images,
    networks: jsonLines(s.get('networks')?.output).map((n) => ({
      id: str(n.ID),
      name: str(n.Name),
      driver: str(n.Driver),
      scope: str(n.Scope),
      internal: n.Internal === true || n.Internal === 'true',
      labels: str(n.Labels),
    })),
    volumes: jsonLines(s.get('volumes')?.output).map((v) => ({ name: str(v.Name), driver: str(v.Driver), labels: str(v.Labels) })),
  };
}

export function labelsOf(s: string): Record<string, string> {
  return parseLabelString(s);
}

/** Grouping key for the tree: Baron site, else compose project, else "standalone". */
export function groupOf(c: ContainerInfo): string {
  return c.baronSite ? `site: ${c.baronSite}` : c.composeProject ? `project: ${c.composeProject}` : 'standalone';
}
