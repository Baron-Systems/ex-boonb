import { BaronError } from '../../core/errors';

/**
 * Map an ssh failure (exit code 255 + stderr) to a typed, user-readable BaronError.
 * Exit codes other than 255 come from the remote command, not from ssh.
 */
export function classifySshFailure(stderr: string, serverName: string): BaronError {
  const e = stderr.trim();
  const last = e.split('\n').filter(Boolean).slice(-3).join(' | ');
  const t = (kind: ConstructorParameters<typeof BaronError>[0], msg: string) => new BaronError(kind, msg, e);

  if (/REMOTE HOST IDENTIFICATION HAS CHANGED|Host key for .* has changed|host key .* has changed/i.test(e)) {
    return t('HostKey', `The host key of "${serverName}" has CHANGED since it was verified. All operations are blocked. ` +
      'This can mean a reinstalled server or a man-in-the-middle attack. Re-verify the key manually from the provider console.');
  }
  if (/No .* host key is known|Host key verification failed/i.test(e)) {
    return t('HostKey', `Host key of "${serverName}" could not be verified. Run "Baron: Verify Host Key".`);
  }
  if (/no matching host key type found/i.test(e)) {
    return t('HostKey', `"${serverName}" no longer offers the pinned host key type. Re-verify the host key.`);
  }
  if (/Permission denied \(/i.test(e)) {
    return t('Auth', `Authentication to "${serverName}" failed. Check the username and that your key is loaded in ssh-agent ` +
      '(ssh-add -l) or the identity file path is correct. Passphrase-protected keys must be added to ssh-agent.');
  }
  if (/Too many authentication failures/i.test(e)) {
    return t('Auth', `"${serverName}" rejected too many keys. Select a specific identity file (IdentitiesOnly).`);
  }
  if (/Could not resolve hostname|Name or service not known|Temporary failure in name resolution/i.test(e)) {
    return t('Connection', `Cannot resolve the hostname of "${serverName}".`);
  }
  if (/Connection refused/i.test(e)) {
    return t('Connection', `Connection to "${serverName}" was refused (is SSH listening on that port?).`);
  }
  if (/Connection timed out|Operation timed out|timed out/i.test(e)) {
    return t('Connection', `Connection to "${serverName}" timed out.`);
  }
  if (/No route to host|Network is unreachable/i.test(e)) {
    return t('Connection', `"${serverName}" is unreachable from this machine.`);
  }
  if (/Connection closed by|Connection reset by|kex_exchange_identification/i.test(e)) {
    return t('Connection', `"${serverName}" closed the connection during handshake (firewall, fail2ban or MaxStartups?).`);
  }
  if (/Load key .*: (invalid format|error in libcrypto)|no such identity|Load key .*: No such file/i.test(e)) {
    return t('Auth', `The identity file configured for "${serverName}" cannot be loaded.`);
  }
  return t('Connection', `SSH to "${serverName}" failed${last ? `: ${last}` : '.'}`);
}
