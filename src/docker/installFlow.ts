import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { ServerRecord } from '../core/model/server';
import { JobMonitor, JobStatus, newJobId } from '../jobs/JobMonitor';
import { OP_INSTALL_CHECK, OP_INSTALL_RUN } from '../ops/catalog';
import { SafetyGate } from '../ops/safety';
import { ConnectionManager, SudoMode } from '../transport/ConnectionManager';
import { required } from '../core/required';
import type { Prompter } from '../ui/prompter';
import { InstallCheck, parseInstallCheck } from './installCheck';
import { DOCKER_GPG_FINGERPRINT, INSTALL_PACKAGES, INSTALLER_BODY } from './installScripts';

export interface InstallFlowDeps {
  prompter: Prompter;
  connections: ConnectionManager;
  gate: SafetyGate;
  jobs: JobMonitor;
  logger: Logger;
  /** Show the full plan (installer script) to the user, e.g. in a read-only editor. */
  showPlan: (title: string, text: string) => Promise<void>;
  /** Receives job output. */
  output: (text: string) => void;
}

export function renderPlan(server: ServerRecord, c: InstallCheck, addGroup: boolean | undefined): string {
  return [
    `# Docker Engine installation plan — ${server.name} (${server.environment})`,
    '',
    '## Requirements check (read-only, already performed)',
    `- OS: ${c.osPretty ?? '?'} (${c.arch ?? '?'})`,
    `- SSH user: ${c.user ?? '?'} (uid ${c.uid ?? '?'}), groups: ${c.groups.join(', ')}`,
    `- download.docker.com reachable: ${c.reachable ? 'yes' : 'NO'}`,
    `- Conflicting packages: ${c.installedConflicts.join(', ') || 'none'}`,
    `- Detached job runner: ${c.systemdRun ? 'systemd-run' : 'setsid/nohup'}`,
    ...c.blockers.map((b) => `- BLOCKER: ${b}`),
    ...c.warnings.map((w) => `- WARNING: ${w}`),
    '',
    '## What will change on the server',
    '- apt: install ca-certificates, curl, gnupg (if missing)',
    `- /etc/apt/keyrings/docker.asc — Docker signing key, only if its fingerprint is ${DOCKER_GPG_FINGERPRINT}`,
    '- /etc/apt/sources.list.d/docker.list — Docker apt repository',
    `- apt: install ${INSTALL_PACKAGES.join(', ')} (starts and enables the docker service)`,
    addGroup === undefined ? '' : addGroup ? `- usermod -aG docker ${c.user} (root-equivalent access to Docker)` : '- docker group: unchanged',
    '- /opt/baron/jobs/<job>/ — job script, status and output (root-owned, readable)',
    '',
    '## What will NOT happen',
    '- No existing Docker is reinstalled or reconfigured; no packages are removed; no other services are touched.',
    '- Nothing runs until you approve; the job continues on the server if SSH disconnects.',
    '',
    '## Exact installer script (runs as root)',
    '```bash',
    INSTALLER_BODY.trimEnd(),
    '```',
    '',
  ].join('\n');
}

/** Read-only requirements check. */
export async function checkDockerInstall(deps: Pick<InstallFlowDeps, 'connections'>, server: ServerRecord): Promise<InstallCheck> {
  const r = await deps.connections.run(server.id, OP_INSTALL_CHECK, []);
  return parseInstallCheck(r.stdout);
}

/**
 * Full flow. Nothing changes on the server unless the user: reads the plan, chooses options, approves through the
 * SafetyGate (typed confirmation of the server name), and provides a sudo method.
 */
export async function runInstallFlow(deps: InstallFlowDeps, server: ServerRecord): Promise<JobStatus | undefined> {
  const { prompter } = deps;
  const check = await prompter.progress(`Baron: checking Docker requirements on ${server.name} (read-only)…`, () => checkDockerInstall(deps, server));

  if (check.alreadyInstalled) {
    prompter.info(`Docker is already installed on "${server.name}". Nothing to do — Baron never reinstalls or reconfigures Docker.`);
    return undefined;
  }
  await deps.showPlan(`Docker installation plan — ${server.name}`, renderPlan(server, check, undefined));
  if (check.blockers.length) {
    throw new BaronError('Validation', `Docker cannot be installed on "${server.name}": ${check.blockers.join(' ')}`);
  }

  const isRoot = check.uid === 0;
  const addGroup = isRoot
    ? false
    : required(
        await prompter.pick<boolean>(
          [
            { label: `Add ${check.user} to the docker group`, detail: 'Lets Baron manage Docker without sudo. Note: docker group access is root-equivalent.', value: true },
            { label: 'Do not change groups', detail: 'Docker commands will need sudo / root later.', value: false },
          ],
          { title: `Docker installation — ${server.name}` },
        ),
      );

  let sudo: SudoMode = { mode: 'root' };
  if (!isRoot) {
    const method = required(
      await prompter.pick<'password' | 'nopasswd'>(
        [
          { label: 'sudo with password', detail: 'Asked now, used once via stdin, never stored or logged.', value: 'password' },
          { label: 'passwordless sudo (NOPASSWD)', value: 'nopasswd' },
        ],
        { title: `How should Baron become root on ${server.name}?` },
      ),
    );
    if (method === 'password') {
      const pw = required(await prompter.input({ title: `sudo password for ${check.user}@${server.name}`, prompt: 'Used once for this installation; not stored.', password: true }));
      sudo = { mode: 'password', password: pw };
    } else {
      sudo = { mode: 'nopasswd' };
    }
  }

  const jobId = newJobId('docker-install');
  const args = [jobId, check.user ?? server.username, addGroup ? '1' : '0'];
  const approval = await deps.gate.request({
    server,
    op: OP_INSTALL_RUN,
    args,
    target: `server ${server.name}`,
    confirmName: server.name,
    impact: {
      level: 'isolated',
      blockers: [],
      effects: [
        `Installs ${INSTALL_PACKAGES.join(', ')} from download.docker.com (key ${DOCKER_GPG_FINGERPRINT.slice(-16)}).`,
        'Adds the Docker apt repository and signing key; starts the docker service.',
        ...(addGroup ? [`Adds ${check.user} to the docker group.`] : []),
        ...check.warnings,
      ],
      affectedGroups: [],
      requireTypedConfirmation: true,
    },
    details: ['The full plan and installer script are open in the editor.'],
  });

  const r = await deps.connections.run(server.id, OP_INSTALL_RUN, args, { approval, sudo });
  if (r.code !== 0 || !r.stdout.includes(`@@BARON@@ started ${jobId}`)) {
    const err = (r.stderr || r.stdout).trim();
    await deps.gate.record({ server, op: OP_INSTALL_RUN, args, target: `server ${server.name}` }, 'failed', err);
    if (/incorrect password|a password is required|Sorry, try again|no password was provided/i.test(err)) {
      throw new BaronError('Auth', 'sudo refused the credentials. Nothing was changed.');
    }
    throw new BaronError('Remote', `Could not start the installation job: ${err.split('\n').slice(-2).join(' ') || `exit ${r.code}`}`);
  }
  await deps.jobs.remember({ serverId: server.id, jobId, kind: 'docker.install', title: `Install Docker on ${server.name}`, startedAt: new Date().toISOString() });
  deps.logger.info(`docker installation job ${jobId} started on "${server.name}"`);
  deps.output(`== Baron job ${jobId}: Docker installation on ${server.name}\n`);

  const st = await prompter.progress(`Baron: installing Docker on ${server.name} (job continues if you disconnect)…`, (token) =>
    deps.jobs.follow(server.id, jobId, deps.output, token),
  );
  await deps.jobs.remember({ serverId: server.id, jobId, kind: 'docker.install', title: `Install Docker on ${server.name}`, startedAt: new Date().toISOString(), finished: true, state: st.state });
  await deps.gate.record({ server, op: OP_INSTALL_RUN, args, target: `server ${server.name}` }, st.state === 'done' ? 'succeeded' : 'failed', `job ${jobId} exit ${st.exitCode ?? '?'}`);
  // New group membership only applies to new logins: drop the shared master connection.
  await deps.connections.disconnect(server.id);
  if (st.state === 'done') {
    prompter.info(`Docker installed on "${server.name}". Run Preflight again to verify.`);
  } else {
    prompter.warn(`Docker installation on "${server.name}" failed (exit ${st.exitCode ?? '?'}). See the "Baron Jobs" output.`);
  }
  return st;
}
