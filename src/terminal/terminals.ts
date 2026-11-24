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
 * Container shell through baron-helper (Phase 4d.0): `<helper> exec-shell <id> <ticket>`. The ticket comes from a signed
 * exec-authorize (single use, 30 s, bound to this account, container, user flag and — 0.5.1 — the SSH connection).
 * Direct `docker exec` is never used.
 */
export function containerTerminal(
  s: ServerRecord,
  paths: SshPaths,
  tuning: SshTuning,
  containerId: string,
  containerName: string,
  helper: { command: string; ticket: string },
): TerminalSpec {
  if (!P.fullId.re.test(containerId) || !/^[0-9a-f]{32}$/.test(helper.ticket)) {
    throw new Error('invalid container id or ticket');
  }
  const { args, destination } = connectionArgs(s, paths, tuning);
  // The ticket is bound to the SSH connection that obtained it (0.5.1): the terminal MUST run as a channel of the same
  // multiplexed connection, never open a new one (ControlMaster=no + the same ControlPath → fails if the master is gone).
  const mux = args.map((a) => (a === '-T' ? '-t' : a === 'ControlMaster=auto' ? 'ControlMaster=no' : a));
  return {
    name: `Baron: ${containerName} @ ${s.name}${s.environment === 'production' ? ' [PROD]' : ''}`,
    shellArgs: [...mux, '--', destination, `${helper.command} exec-shell ${containerId} ${helper.ticket}`],
    scope: `an interactive shell inside container ${containerName} on ${s.name} (as the container's default user, via Baron Helper)`,
    auditCommand: `${helper.command} exec-shell ${containerId.slice(0, 12)} <one-time ticket>`,
  };
}
