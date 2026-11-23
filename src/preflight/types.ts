export type CheckStatus = 'pass' | 'warn' | 'fail' | 'info';

export interface Check {
  id: string;
  title: string;
  status: CheckStatus;
  detail: string;
  hint?: string;
}

export interface DiskInfo {
  filesystem: string;
  mount: string;
  sizeBytes: number;
  usedBytes: number;
  availBytes: number;
}

export interface Listener {
  address: string;
  port: number;
}

export interface DockerContainer {
  id: string;
  name: string;
  image: string;
  state: string;
  status: string;
  ports: string;
  labels: string;
  networks: string;
}

export interface DockerNetwork {
  id: string;
  name: string;
  driver: string;
  scope: string;
  internal: boolean;
}

export interface DockerVolume {
  name: string;
  driver: string;
  labels: string;
}

export interface DockerFacts {
  installed: boolean;
  path?: string;
  clientVersion?: string;
  serverVersion?: string;
  /** Daemon reachable by the SSH user (docker group or root). */
  accessible: boolean;
  accessError?: string;
  composeVersion?: string;
  composeV1Path?: string;
  rootDir?: string;
  storageDriver?: string;
  cgroupVersion?: string;
  rootless?: boolean;
  containersTotal?: number;
  containersRunning?: number;
  images?: number;
  containers: DockerContainer[];
  networks: DockerNetwork[];
  volumes: DockerVolume[];
}

export interface PreflightFacts {
  probeVersion?: number;
  os: { id?: string; versionId?: string; prettyName?: string; codename?: string };
  kernel?: string;
  arch?: string;
  virt?: string;
  hostname?: string;
  cpu: { cores?: number; model?: string };
  mem: { totalBytes?: number; availableBytes?: number; swapTotalBytes?: number; swapFreeBytes?: number };
  disks: DiskInfo[];
  load?: [number, number, number];
  uptimeSec?: number;
  user: { uid?: number; name?: string; groups: string[] };
  timesync: { ntpSynchronized?: boolean; timezone?: string };
  listeners: Listener[];
  services: Record<string, string>;
  docker: DockerFacts;
  baronStatePresent: boolean;
  benchConfigs: string[];
}

export interface PreflightReport {
  serverId: string;
  serverName: string;
  collectedAt: string;
  durationMs: number;
  facts: PreflightFacts;
  checks: Check[];
  summary: Record<CheckStatus, number>;
  /** No check failed (warnings allowed). */
  ready: boolean;
}

export interface PreflightThresholds {
  minRamGB: number;
  recommendedRamGB: number;
  minDiskGB: number;
  recommendedDiskGB: number;
  minCpuCores: number;
}
