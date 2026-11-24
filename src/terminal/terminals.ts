import { ServerRecord } from '../core/model/server';
import { P } from '../ops/catalog';
import { connectionArgs, SshPaths, SshTuning } from '../transport/ssh/sshArgs';

/**
 * Interactive terminals. Pure argument builder: same pinned-host-key options as every other connection,
 * but with a TTY (-t). Commands typed into a terminal are NOT checked by Baron — the UI warns before opening.
 */
export interface TerminalSpec {
  name: string;
  shellArgs: string[];
  scope: string;
  /** What is written to the audit log instead of the raw remote command (never the one-time ticket). */
  auditCommand?: string;
}

export function serverTerminal(s: ServerRecord, paths: SshPaths, tuning: SshTuning): TerminalSpec {
  const { args, destination } = connectionArgs(s, paths, tuning);
  return {
    name: `Baron: ${s.name}${s.environment === 'production' ? ' [PROD]' : ''}`,
    shellArgs: [...args.map((a) => (a === '-T' ? '-t' : a)), '--', destination],
    scope: `an interactive shell on the server ${s.name} as ${s.username}`,
  };
}

/**
 * Container shell through baron-helper: `<helper> exec-shell <id>`. The helper checks the container (running, exact id)
 * and the exec policy (no privileged / host namespaces / host sockets / sensitive mounts) and runs a fixed shell.
 * Direct `docker exec` is never used.
 */
export function containerTerminal(s: ServerRecord, paths: SshPaths, tuning: SshTuning, containerId: string, containerName: string, helperCommand: string): TerminalSpec {
  if (!P.fullId.re.test(containerId)) {
    throw new Error('invalid container id');
  }
  const { args, destination } = connectionArgs(s, paths, tuning);
  return {
    name: `Baron: ${containerName} @ ${s.name}${s.environment === 'production' ? ' [PROD]' : ''}`,
    shellArgs: [...args.map((a) => (a === '-T' ? '-t' : a)), '--', destination, `${helperCommand} exec-shell ${containerId}`],
    scope: `an interactive shell inside container ${containerName} on ${s.name} (as the container's default user, via Baron Helper)`,
    auditCommand: `${helperCommand} exec-shell ${containerId.slice(0, 12)}`,
  };
}
