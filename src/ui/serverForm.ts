import { ServerEnvironment, ServerInput, ServerRecord } from '../core/model/server';
import {
  checkAlias,
  checkHost,
  checkIdentityFile,
  checkName,
  checkPort,
  checkUsername,
  parseTags,
} from '../core/validation';
import { Prompter, required } from './prompter';

type AuthMode = 'agent' | 'agentAndKey' | 'key' | 'alias';

/**
 * Multi-step form to add or edit a server. Validates each field as it is typed.
 * Does not connect anywhere. Returns undefined-free input or throws Cancelled.
 */
export async function runServerForm(
  prompter: Prompter,
  existingNames: readonly string[],
  current?: ServerRecord,
): Promise<ServerInput> {
  const verb = current ? 'Edit Server' : 'Add Server';
  const step = (n: number) => `${verb} (${n}/8)`;
  const otherNames = existingNames.filter((n) => n !== current?.name);

  const name = required(
    await prompter.input({
      title: step(1),
      prompt: 'Display name',
      placeHolder: 'e.g. Production VPS',
      value: current?.name,
      validate: (v) => checkName(v, otherNames),
    }),
  ).trim();

  const host = required(
    await prompter.input({
      title: step(2),
      prompt: 'IP address or hostname',
      placeHolder: 'e.g. 203.0.113.10 or vps1.example.com',
      value: current?.host,
      validate: checkHost,
    }),
  ).trim();

  const port = Number(
    required(
      await prompter.input({
        title: step(3),
        prompt: 'SSH port',
        value: String(current?.port ?? 22),
        validate: checkPort,
      }),
    ),
  );

  const username = required(
    await prompter.input({
      title: step(4),
      prompt: 'SSH username (a dedicated non-root user is recommended)',
      value: current?.username ?? 'baron',
      validate: checkUsername,
    }),
  ).trim();

  const currentMode: AuthMode | undefined = current
    ? current.sshConfigAlias
      ? 'alias'
      : current.useAgent && current.identityFile
        ? 'agentAndKey'
        : current.useAgent
          ? 'agent'
          : 'key'
    : undefined;

  const auth = required(
    await prompter.pick<AuthMode>(
      [
        { label: 'ssh-agent', description: 'Recommended', detail: 'Use keys loaded in your running ssh-agent.', value: 'agent' },
        { label: 'ssh-agent + identity file', detail: 'Prefer a specific key file, fall back to the agent.', value: 'agentAndKey' },
        { label: 'Identity file only', detail: 'Path to a private key file. Baron stores only the path.', value: 'key' },
        { label: 'ssh config alias', detail: 'Use a Host entry from ~/.ssh/config (its options apply).', value: 'alias' },
      ],
      { title: step(5), placeHolder: 'Authentication (SSH keys only — passwords are not supported)', activeValue: currentMode },
    ),
  );

  let identityFile: string | undefined;
  let sshConfigAlias: string | undefined;
  if (auth === 'key' || auth === 'agentAndKey') {
    identityFile = required(
      await prompter.input({
        title: `${step(5)} — key path`,
        prompt: 'Private key path (the key itself is never read or stored)',
        value: current?.identityFile ?? '~/.ssh/id_ed25519',
        validate: (v) => (v.trim() ? checkIdentityFile(v) : 'Key path is required for this option.'),
      }),
    ).trim();
  }
  if (auth === 'alias') {
    sshConfigAlias = required(
      await prompter.input({
        title: `${step(5)} — alias`,
        prompt: 'Host alias as written in ~/.ssh/config',
        value: current?.sshConfigAlias,
        validate: (v) => (v.trim() ? checkAlias(v) : 'Alias is required for this option.'),
      }),
    ).trim();
  }

  const environment = required(
    await prompter.pick<ServerEnvironment>(
      [
        { label: 'production', detail: 'Live sites. Destructive actions need extra confirmation; never used by tests.', value: 'production' },
        { label: 'staging', detail: 'Pre-production.', value: 'staging' },
        { label: 'test', detail: 'Disposable VM for testing.', value: 'test' },
      ],
      { title: step(6), placeHolder: 'Environment', activeValue: current?.environment ?? 'production' },
    ),
  );

  let testTarget = false;
  if (environment !== 'production') {
    testTarget = required(
      await prompter.pick<boolean>(
        [
          { label: 'No', detail: 'Integration tests will never touch this server.', value: false },
          { label: 'Yes', detail: 'Allow integration tests (Phase 2+) to run against this disposable server.', value: true },
        ],
        { title: step(7), placeHolder: 'Allow automated tests on this server?', activeValue: current?.testTarget ?? false },
      ),
    );
  }

  const tagsRaw = required(
    await prompter.input({
      title: step(8),
      prompt: 'Tags (optional, comma separated)',
      placeHolder: 'e.g. hetzner, eu',
      value: current?.tags.join(', ') ?? '',
      validate: (v) => parseTags(v).error,
    }),
  );

  return {
    name,
    host,
    port,
    username,
    identityFile,
    useAgent: auth === 'agent' || auth === 'agentAndKey',
    sshConfigAlias,
    environment,
    testTarget,
    tags: parseTags(tagsRaw).tags,
  };
}
