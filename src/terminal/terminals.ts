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
}

const CONTAINER_SHELL = `sh -c 'if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi'`;

export function serverTerminal(s: ServerRecord, paths: SshPaths, tuning: SshTuning): TerminalSpec {
  const { args, destination } = connectionArgs(s, paths, tuning);
  return {
    name: `Baron: ${s.name}${s.environment === 'production' ? ' [PROD]' : ''}`,
    shellArgs: [...args.map((a) => (a === '-T' ? '-t' : a)), '--', destination],
    scope: `an interactive shell on the server ${s.name} as ${s.username}`,
  };
}

export function containerTerminal(s: ServerRecord, paths: SshPaths, tuning: SshTuning, containerId: string, containerName: string): TerminalSpec {
  if (!P.containerId.re.test(containerId)) {
    throw new Error('invalid container id');
  }
  const { args, destination } = connectionArgs(s, paths, tuning);
  return {
    name: `Baron: ${containerName} @ ${s.name}${s.environment === 'production' ? ' [PROD]' : ''}`,
    shellArgs: [...args.map((a) => (a === '-T' ? '-t' : a)), '--', destination, `docker exec -it -- ${containerId} ${CONTAINER_SHELL}`],
    scope: `an interactive shell inside container ${containerName} on ${s.name} (as the container's default user)`,
  };
}
