import { ContainerInfo, DockerInventory, groupOf, ImageInfo, labelsOf, LABEL_BARON_MANAGED, LABEL_BARON_SITE, NetworkInfo, VolumeInfo } from './inventory';

/**
 * Impact analysis for Docker actions. Pure. Answers "what else is affected?" BEFORE anything runs, so operations on a
 * container or shared service cannot silently affect other sites/projects.
 */
export type ImpactLevel = 'isolated' | 'group' | 'shared';

export interface Impact {
  level: ImpactLevel;
  /** Hard blocks: the action must not be offered/executed. */
  blockers: string[];
  /** Facts the user must read before confirming. */
  effects: string[];
  /** Other groups (sites / compose projects) that are affected. */
  affectedGroups: string[];
  /** Typed confirmation is required (destructive, shared, or production). */
  requireTypedConfirmation: boolean;
}

const DEFAULT_NETWORKS = new Set(['bridge', 'host', 'none']);
const SHARED_SERVICE = /(^|\/)(mariadb|mysql|postgres|redis|valkey|nginx|traefik|caddy|haproxy)(:|$|@)/i;

/** Containers that share a user-defined network with `c`, excluding `c`. */
function networkPeers(inv: DockerInventory, c: ContainerInfo): ContainerInfo[] {
  const nets = c.networks.filter((n) => !DEFAULT_NETWORKS.has(n));
  return inv.containers.filter((o) => o.id !== c.id && o.networks.some((n) => nets.includes(n)));
}

export function containerActionImpact(
  inv: DockerInventory,
  c: ContainerInfo,
  action: 'start' | 'stop' | 'restart' | 'rm',
  production: boolean,
): Impact {
  const blockers: string[] = [];
  const effects: string[] = [];
  const group = groupOf(c);
  const peers = networkPeers(inv, c);
  const otherGroups = [...new Set(peers.map(groupOf).filter((g) => g !== group))];
  const sameGroup = inv.containers.filter((o) => o.id !== c.id && groupOf(o) === group && group !== 'standalone');
  const looksShared = SHARED_SERVICE.test(c.image);

  if (action === 'start' && c.state === 'running') {
    blockers.push('The container is already running.');
  }
  if ((action === 'stop' || action === 'restart') && c.state !== 'running' && c.state !== 'restarting' && c.state !== 'paused') {
    if (action === 'stop') {
      blockers.push('The container is not running.');
    }
  }
  if (action === 'rm') {
    if (c.state === 'running' || c.state === 'restarting' || c.state === 'paused') {
      blockers.push('Running containers are never removed. Stop it first (separate, confirmed step).');
    }
    if (c.baronManaged) {
      blockers.push(`This container is managed by Baron${c.baronSite ? ` (site ${c.baronSite})` : ''}. Remove it through site operations, not directly.`);
    }
  }

  if (action === 'stop' || action === 'restart' || action === 'rm') {
    const verb = action === 'restart' ? 'briefly interrupted' : 'unavailable';
    effects.push(`${c.name} (${c.image}) will be ${verb}.`);
    if (sameGroup.length) {
      effects.push(`Same ${group}: ${sameGroup.map((o) => o.name).join(', ')} may lose this dependency.`);
    }
    if (otherGroups.length) {
      effects.push(`SHARED: containers of other groups use it via shared networks — ${otherGroups.join('; ')}.`);
    } else if (looksShared && peers.length) {
      effects.push(`Looks like a service (${c.image}) used by: ${peers.map((p) => p.name).join(', ')}.`);
    }
    if (action === 'stop' && c.restartPolicy === 'always') {
      effects.push('Restart policy "always": Docker will start it again when the daemon restarts.');
    }
    if (action === 'stop' && c.restartPolicy === 'unless-stopped') {
      effects.push('Restart policy "unless-stopped": it stays stopped until you start it.');
    }
    if (c.volumes.length && action === 'rm') {
      effects.push(`Named volumes are NOT removed: ${c.volumes.join(', ')}.`);
    }
  }
  if (action === 'start') {
    effects.push(`${c.name} will start with its existing configuration (no recreation).`);
  }

  const level: ImpactLevel = otherGroups.length ? 'shared' : sameGroup.length ? 'group' : 'isolated';
  return {
    level,
    blockers,
    effects,
    affectedGroups: otherGroups,
    requireTypedConfirmation: action === 'rm' || level === 'shared' || (production && action !== 'start'),
  };
}

export function imageRemoveImpact(inv: DockerInventory, img: ImageInfo): Impact {
  const users = inv.containers.filter((c) => c.imageId === img.id);
  const blockers: string[] = [];
  if (users.length) {
    blockers.push(`In use by ${users.length} container(s): ${users.map((c) => `${c.name} (${c.state})`).join(', ')}.`);
  }
  if (img.repoTags.length > 1) {
    blockers.push(`Image has ${img.repoTags.length} tags (${img.repoTags.join(', ')}); Baron does not force-remove multi-tag images.`);
  }
  return {
    level: 'isolated',
    blockers,
    effects: [`Image ${img.repoTags[0] ?? img.id.slice(7, 19)} (${img.size}) will be deleted from this server. It can be pulled/built again later.`],
    affectedGroups: [],
    requireTypedConfirmation: true,
  };
}

export function networkRemoveImpact(inv: DockerInventory, net: NetworkInfo): Impact {
  const users = inv.containers.filter((c) => c.networks.includes(net.name));
  const labels = labelsOf(net.labels);
  const blockers: string[] = [];
  if (DEFAULT_NETWORKS.has(net.name)) {
    blockers.push('Default Docker networks cannot be removed.');
  }
  if (users.length) {
    blockers.push(`Attached containers (running or stopped): ${users.map((c) => c.name).join(', ')}.`);
  }
  if (labels[LABEL_BARON_MANAGED] === 'true') {
    blockers.push(`Managed by Baron${labels[LABEL_BARON_SITE] ? ` (site ${labels[LABEL_BARON_SITE]})` : ''}; use site operations.`);
  }
  return {
    level: 'isolated',
    blockers,
    effects: [`Network ${net.name} (${net.driver}) will be deleted.`],
    affectedGroups: [],
    requireTypedConfirmation: true,
  };
}

export function volumeRemoveImpact(inv: DockerInventory, vol: VolumeInfo): Impact {
  const users = inv.containers.filter((c) => c.volumes.includes(vol.name));
  const labels = labelsOf(vol.labels);
  const blockers: string[] = [];
  if (users.length) {
    blockers.push(`Used by container(s) (running or stopped): ${users.map((c) => `${c.name} (${c.state})`).join(', ')}.`);
  }
  if (labels[LABEL_BARON_MANAGED] === 'true') {
    blockers.push(`Managed by Baron${labels[LABEL_BARON_SITE] ? ` (site ${labels[LABEL_BARON_SITE]})` : ''}; use site operations.`);
  }
  return {
    level: 'isolated',
    blockers,
    effects: [`ALL DATA in volume "${vol.name}" will be permanently deleted. This cannot be undone.`],
    affectedGroups: [],
    requireTypedConfirmation: true,
  };
}
