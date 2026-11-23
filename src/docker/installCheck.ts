import { splitSections } from '../preflight/parse';
import { CONFLICTING_PACKAGES } from './installScripts';

/** Result of the read-only Docker installation requirements check. Pure parsing + evaluation. */
export interface InstallCheck {
  osId?: string;
  osVersion?: string;
  osPretty?: string;
  codename?: string;
  arch?: string;
  uid?: number;
  user?: string;
  groups: string[];
  dockerPath?: string;
  installedConflicts: string[];
  dockerCeInstalled: boolean;
  systemdRun: boolean;
  curl: boolean;
  gpg: boolean;
  reachable: boolean;
  freeBytes?: number;
  packageLocks: string[];
  blockers: string[];
  warnings: string[];
  /** Nothing to do: Docker already present. */
  alreadyInstalled: boolean;
}

export function parseInstallCheck(stdout: string): InstallCheck {
  const s = splitSections(stdout);
  const ok = (n: string) => (s.get(n)?.rc === 0 ? s.get(n)!.output.trim() : undefined);
  const kv: Record<string, string> = {};
  for (const line of (ok('os') ?? '').split('\n')) {
    const m = /^([A-Z_]+)=(.*)$/.exec(line.trim());
    if (m) {
      kv[m[1]] = m[2].replace(/^"(.*)"$/, '$1');
    }
  }
  const idOut = ok('id') ?? '';
  const uidM = /uid=(\d+)\(([^)]+)\)/.exec(idOut);
  const groups = [...(/groups=(.*)$/.exec(idOut)?.[1] ?? '').matchAll(/\d+\(([^)]+)\)/g)].map((m) => m[1]);
  const pkgLines = (s.get('pkgs')?.output ?? '').split('\n').map((l) => l.trim().split(/\s+/));
  const installed = pkgLines.filter((p) => p[1] === 'installed').map((p) => p[0]);
  const tools = (ok('tools') ?? '').split('\n');
  const df = (s.get('disk')?.output ?? '').split('\n').slice(1).map((l) => l.trim().split(/\s+/)).filter((p) => p.length >= 6);
  const free = df.length ? Math.min(...df.map((p) => Number(p[3])).filter(Number.isFinite)) : undefined;

  const c: InstallCheck = {
    osId: kv.ID,
    osVersion: kv.VERSION_ID,
    osPretty: kv.PRETTY_NAME,
    codename: kv.VERSION_CODENAME,
    arch: ok('arch'),
    uid: uidM ? Number(uidM[1]) : undefined,
    user: uidM?.[2],
    groups,
    dockerPath: ok('docker') || undefined,
    installedConflicts: installed.filter((p) => CONFLICTING_PACKAGES.includes(p)),
    dockerCeInstalled: installed.includes('docker-ce'),
    systemdRun: !!ok('systemd_run'),
    curl: tools.some((t) => t.endsWith('/curl')),
    gpg: tools.some((t) => t.endsWith('/gpg')),
    reachable: s.get('reach')?.rc === 0,
    freeBytes: free,
    packageLocks: (s.get('locks')?.output ?? '').split('\n').map((l) => l.trim()).filter(Boolean),
    blockers: [],
    warnings: [],
    alreadyInstalled: false,
  };

  if (c.dockerPath || c.dockerCeInstalled) {
    c.alreadyInstalled = true;
    c.blockers.push(`Docker is already installed${c.dockerPath ? ` (${c.dockerPath})` : ''}. Baron will not reinstall or reconfigure it.`);
  }
  if (c.osId !== 'ubuntu' || (c.osVersion !== '22.04' && c.osVersion !== '24.04')) {
    c.blockers.push(`Unsupported OS: ${c.osPretty ?? 'unknown'} (supported: Ubuntu 22.04 / 24.04).`);
  }
  if (c.arch && c.arch !== 'amd64' && c.arch !== 'arm64') {
    c.blockers.push(`Unsupported architecture: ${c.arch}.`);
  }
  if (c.installedConflicts.length) {
    c.blockers.push(`Conflicting packages installed: ${c.installedConflicts.join(', ')}. Baron never removes packages automatically; remove them yourself after review.`);
  }
  if (!c.reachable) {
    c.blockers.push('download.docker.com:443 is not reachable from the server.');
  }
  if (c.uid !== 0 && !c.groups.some((g) => g === 'sudo' || g === 'admin')) {
    c.blockers.push(`User ${c.user ?? '?'} is not root and not in the sudo group.`);
  }
  if (c.packageLocks.length) {
    c.warnings.push(`A package operation is running (${c.packageLocks.join('; ')}); the installer will wait up to 5 minutes.`);
  }
  if (!c.systemdRun) {
    c.warnings.push('systemd-run not found; the job will run with setsid/nohup instead.');
  }
  if (c.freeBytes !== undefined && c.freeBytes < 5 * 1024 ** 3) {
    c.warnings.push(`Low disk space: ${(c.freeBytes / 1024 ** 3).toFixed(1)} GB free.`);
  }
  return c;
}
