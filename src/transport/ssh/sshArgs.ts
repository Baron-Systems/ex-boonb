import { ServerRecord } from '../../core/model/server';
import { expandHome } from '../../core/config/settings';
import { HostKeyType, hostKeyAlgorithmsFor, hostKeyAlias } from './hostKeys';

/**
 * Builds OpenSSH argument vectors. Pure — no I/O. All security-relevant options are set on the command line,
 * which takes precedence over ~/.ssh/config (OpenSSH uses the first value obtained for each option).
 */
export interface SshPaths {
  /** Baron's own known_hosts (pinned keys only). */
  knownHostsFile: string;
  /** Directory for ControlMaster sockets; must be short (unix socket path limit) and mode 0700. */
  controlDir?: string;
}

export interface SshTuning {
  connectTimeoutSec: number;
  controlPersistSec: number;
}

export const DEFAULT_TUNING: SshTuning = { connectTimeoutSec: 10, controlPersistSec: 600 };

/** Unix socket paths are limited to ~104 bytes; %C expands to 40 hex chars. */
export const MAX_CONTROL_DIR_LENGTH = 104 - 1 - 40 - 1;

/** Destination + endpoint options common to every invocation. */
function endpointArgs(s: ServerRecord): { opts: string[]; destination: string } {
  if (s.sshConfigAlias) {
    // The alias resolves host/port/user/identity/proxy from ~/.ssh/config; explicit fields still override user/port.
    return { opts: ['-p', String(s.port), '-l', s.username], destination: s.sshConfigAlias };
  }
  return { opts: ['-p', String(s.port), '-l', s.username], destination: s.host };
}

function authArgs(s: ServerRecord): string[] {
  const args = ['-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no', '-o', 'BatchMode=yes'];
  if (s.identityFile) {
    args.push('-i', expandHome(s.identityFile));
    if (!s.useAgent) {
      args.push('-o', 'IdentitiesOnly=yes');
    }
  }
  if (!s.useAgent && !s.identityFile && !s.sshConfigAlias) {
    args.push('-o', 'IdentitiesOnly=yes');
  }
  return args;
}

const HARDENING = [
  '-o', 'ForwardAgent=no',
  '-o', 'ForwardX11=no',
  '-o', 'ClearAllForwardings=yes',
  '-o', 'PermitLocalCommand=no',
  '-o', 'UpdateHostKeys=no',
  '-o', 'LogLevel=ERROR',
];

/**
 * Args for a normal pinned connection. Requires a pinned key: only that key is trusted (no global/user known_hosts).
 */
export function connectionArgs(s: ServerRecord, paths: SshPaths, tuning: SshTuning = DEFAULT_TUNING): { args: string[]; destination: string } {
  if (!s.hostKey) {
    throw new Error('connectionArgs requires a pinned host key');
  }
  const { opts, destination } = endpointArgs(s);
  const args = [
    '-T',
    ...opts,
    ...authArgs(s),
    '-o', 'StrictHostKeyChecking=yes',
    '-o', `UserKnownHostsFile=${paths.knownHostsFile}`,
    '-o', 'GlobalKnownHostsFile=/dev/null',
    '-o', `HostKeyAlias=${hostKeyAlias(s.id)}`,
    '-o', `HostKeyAlgorithms=${hostKeyAlgorithmsFor(s.hostKey.algorithm as HostKeyType)}`,
    '-o', 'VerifyHostKeyDNS=no',
    '-o', 'CheckHostIP=no',
    '-o', `ConnectTimeout=${tuning.connectTimeoutSec}`,
    '-o', 'ServerAliveInterval=15',
    '-o', 'ServerAliveCountMax=3',
    ...HARDENING,
  ];
  if (paths.controlDir) {
    args.push('-o', `ControlPath=${paths.controlDir}/%C`, '-o', 'ControlMaster=auto', '-o', `ControlPersist=${tuning.controlPersistSec}`);
  } else {
    args.push('-o', 'ControlMaster=no', '-o', 'ControlPath=none');
  }
  return { args, destination };
}

/** Control commands for the multiplexed master: check | exit. */
export function controlArgs(s: ServerRecord, paths: SshPaths, op: 'check' | 'exit'): { args: string[]; destination: string } {
  const { opts, destination } = endpointArgs(s);
  if (!paths.controlDir) {
    throw new Error('connection sharing is disabled');
  }
  return {
    args: [...opts, '-o', `ControlPath=${paths.controlDir}/%C`, '-o', `HostKeyAlias=${hostKeyAlias(s.id)}`, '-o', 'LogLevel=ERROR', '-O', op],
    destination,
  };
}

/**
 * Args to CAPTURE the server's host key of one type without logging in:
 * accept-new into a throw-away known_hosts file, and request only the "none" auth method so authentication fails
 * immediately after key exchange. Nothing runs on the server. Honors ~/.ssh/config (ProxyJump etc.).
 */
export function captureArgs(s: ServerRecord, tempKnownHosts: string, type: HostKeyType, tuning: SshTuning = DEFAULT_TUNING): { args: string[]; destination: string } {
  const { opts, destination } = endpointArgs(s);
  return {
    args: [
      '-T',
      ...opts,
      '-o', 'BatchMode=yes',
      '-o', 'PreferredAuthentications=none',
      '-o', 'StrictHostKeyChecking=accept-new',
      '-o', `UserKnownHostsFile=${tempKnownHosts}`,
      '-o', 'GlobalKnownHostsFile=/dev/null',
      '-o', `HostKeyAlias=${hostKeyAlias(s.id)}`,
      '-o', `HostKeyAlgorithms=${hostKeyAlgorithmsFor(type)}`,
      '-o', 'VerifyHostKeyDNS=no',
      '-o', 'CheckHostIP=no',
      '-o', `ConnectTimeout=${tuning.connectTimeoutSec}`,
      '-o', 'ControlMaster=no',
      '-o', 'ControlPath=none',
      ...HARDENING,
    ],
    destination,
  };
}

/**
 * Args for SSHFP (DNSSEC) verification: ssh itself validates the host key against secure SSHFP records.
 * Empty known_hosts so DNS is the only trust source. Runs `true` on success (read-only).
 */
export function sshfpArgs(s: ServerRecord, tuning: SshTuning = DEFAULT_TUNING): { args: string[]; destination: string } {
  const { opts, destination } = endpointArgs(s);
  return {
    args: [
      '-T', '-v',
      ...opts,
      ...authArgs(s),
      '-o', 'StrictHostKeyChecking=yes',
      '-o', 'UserKnownHostsFile=/dev/null',
      '-o', 'GlobalKnownHostsFile=/dev/null',
      '-o', `HostKeyAlias=${hostKeyAlias(s.id)}`,
      '-o', 'VerifyHostKeyDNS=yes',
      '-o', `ConnectTimeout=${tuning.connectTimeoutSec}`,
      '-o', 'ControlMaster=no',
      '-o', 'ControlPath=none',
      '-o', 'ForwardAgent=no',
      '-o', 'ClearAllForwardings=yes',
      '-o', 'PermitLocalCommand=no',
      '-o', 'UpdateHostKeys=no',
    ],
    destination,
  };
}

/** `ssh -G` to resolve effective options (no connection is made). */
export function resolveArgs(alias: string): string[] {
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(alias)) {
    throw new Error('invalid alias');
  }
  return ['-G', alias];
}

/**
 * Phase 4e "Open Site": a dedicated ssh process forwarding ONE local port (bound to 127.0.0.1 on this computer) to
 * 127.0.0.1:<remotePort> on the server. Same pinned host key and authentication as every connection; no shell (-N),
 * no connection sharing, fails at once when the forward cannot be set up.
 */
export function tunnelArgs(s: ServerRecord, paths: SshPaths, tuning: SshTuning, localPort: number, remotePort: number): { args: string[]; destination: string } {
  const { args, destination } = connectionArgs(s, { knownHostsFile: paths.knownHostsFile }, tuning);
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '-o' && /^(ClearAllForwardings|ControlMaster|ControlPath)=/.test(args[i + 1] ?? '')) {
      i++;
      continue;
    }
    out.push(args[i]);
  }
  return {
    args: ['-N', ...out, '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'ClearAllForwardings=no', '-o', 'ExitOnForwardFailure=yes',
      '-L', `127.0.0.1:${localPort}:127.0.0.1:${remotePort}`],
    destination,
  };
}
