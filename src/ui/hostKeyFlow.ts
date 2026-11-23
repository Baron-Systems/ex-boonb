import * as net from 'node:net';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { ServerRecord } from '../core/model/server';
import { HostKeyService } from '../transport/HostKeyService';
import { CapturedHostKey } from '../transport/ssh/hostKeys';
import { Prompter, required } from './prompter';

type Method = 'manual' | 'sshfp' | 'tofu';

const CONSOLE_HINT =
  'On the server console (provider web console / VNC — not over this SSH connection) run:\n' +
  '  for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done';

function keyList(keys: CapturedHostKey[]): string {
  return keys.map((k) => `${k.type}  ${k.sha256}`).join('\n');
}

/**
 * Interactive host key verification. Returns the updated server record, or the unchanged record if the pinned key is
 * still what the server presents. Never pins anything without an explicit user decision.
 */
export async function runHostKeyFlow(
  prompter: Prompter,
  hostKeys: HostKeyService,
  logger: Logger,
  server: ServerRecord,
): Promise<ServerRecord> {
  const { keys, pinnedStillPresent } = await prompter.progress(`Baron: fetching host keys from ${server.name}…`, (token) =>
    hostKeys.capture(server.id, token),
  );

  if (server.hostKey && pinnedStillPresent) {
    prompter.info(`Host key of "${server.name}" is unchanged (${server.hostKey.algorithm} ${server.hostKey.sha256}, verified by ${server.hostKey.method}).`);
    return server;
  }

  const changed = !!server.hostKey && pinnedStillPresent === false;
  if (changed) {
    logger.warn(`HOST KEY CHANGED for "${server.name}": pinned ${server.hostKey!.sha256}, now offered ${keys.map((k) => k.sha256).join(', ')}`);
    const goOn = await prompter.confirm(
      `WARNING: the host key of "${server.name}" has CHANGED`,
      `Pinned: ${server.hostKey!.algorithm} ${server.hostKey!.sha256}\nNow offered:\n${keyList(keys)}\n\n` +
        'If the server was not reinstalled, this may be a man-in-the-middle attack. All operations stay blocked ' +
        'until you verify the new key against the provider console. Trust-on-first-use is not available.',
      'Verify new key',
    );
    if (!goOn) {
      throw new BaronError('Cancelled', 'Cancelled.');
    }
  }

  const isHostname = !server.sshConfigAlias && net.isIP(server.host) === 0;
  const methods: { label: string; description?: string; detail: string; value: Method }[] = [
    {
      label: 'Compare with fingerprint from the provider console',
      description: 'Recommended',
      detail: 'Paste the SHA256 fingerprint you read on the server console. Only a matching key is pinned.',
      value: 'manual',
    },
  ];
  if (isHostname) {
    methods.push({
      label: 'DNS SSHFP records (DNSSEC)',
      detail: 'OpenSSH validates the key against DNSSEC-signed SSHFP records of the hostname.',
      value: 'sshfp',
    });
  }
  if (!changed) {
    methods.push({
      label: 'Trust on first use',
      description: 'Weaker',
      detail: 'Accept the key shown now without independent verification. Detects later changes, but not an attack today.',
      value: 'tofu',
    });
  }

  const method = required(
    await prompter.pick(methods, { title: `Verify host key — ${server.name}`, placeHolder: `Server presents: ${keys.map((k) => `${k.type} ${k.sha256}`).join(' | ')}` }),
  );

  if (method === 'manual') {
    const fp = required(
      await prompter.input({
        title: `Verify host key — ${server.name}`,
        prompt: `Paste the SHA256 fingerprint from the server console. ${CONSOLE_HINT.replace(/\n/g, ' ')}`,
        placeHolder: 'SHA256:…',
        validate: (v) => (/^\s*(sha256:)?[A-Za-z0-9+/]{43}=?\s*$/i.test(v) ? undefined : 'Expected SHA256:<43 base64 characters>'),
      }),
    );
    const updated = await hostKeys.verifyManual(server.id, keys, fp);
    prompter.info(`Host key of "${server.name}" verified and pinned (${updated.hostKey!.algorithm}).`);
    return updated;
  }

  if (method === 'sshfp') {
    const updated = await prompter.progress(`Baron: checking SSHFP records for ${server.host}…`, (token) => hostKeys.verifySshfp(server.id, keys, token));
    prompter.info(`Host key of "${server.name}" verified via DNSSEC SSHFP and pinned.`);
    return updated;
  }

  // TOFU
  const key = keys[0];
  const ok = await prompter.confirm(
    `Trust this host key for "${server.name}" without independent verification?`,
    `${key.type}  ${key.sha256}\n\nAll keys offered:\n${keyList(keys)}\n\n${CONSOLE_HINT}\n\n` +
      'Prefer comparing the fingerprint. Trust-on-first-use cannot detect an attack happening right now.',
    'Trust this key',
  );
  if (!ok) {
    throw new BaronError('Cancelled', 'Cancelled.');
  }
  if (server.environment === 'production') {
    required(
      await prompter.input({
        title: 'Confirm trust-on-first-use for a production server',
        prompt: `Type the server name "${server.name}" to confirm.`,
        validate: (v) => (v === server.name ? undefined : 'Name does not match.'),
      }),
    );
  }
  const updated = await hostKeys.trustOnFirstUse(server.id, key);
  prompter.info(`Host key of "${server.name}" pinned (trust on first use).`);
  return updated;
}
