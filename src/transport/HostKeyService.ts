import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { ServerRecord } from '../core/model/server';
import { classifySshFailure } from './ssh/classify';
import { CapturedHostKey, HostKeyType, normaliseFingerprint, parseKnownHostsLines, parseSshfpDebug, SUPPORTED_KEY_TYPES } from './ssh/hostKeys';
import { CancelToken, ProcessRunner } from './ssh/process';
import { captureArgs, sshfpArgs, SshTuning } from './ssh/sshArgs';

/** Preference order when choosing which captured key to pin. */
const PREFERENCE: HostKeyType[] = ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa'];

export interface CaptureResult {
  keys: CapturedHostKey[];
  /** The currently pinned key is among the captured keys. */
  pinnedStillPresent?: boolean;
}

/**
 * Host key verification. Capture never logs in (auth method "none") and never trusts what it captured:
 * a key is only pinned after (a) the user confirms a fingerprint obtained out-of-band, (b) a DNSSEC-secure SSHFP match,
 * or (c) an explicit trust-on-first-use decision, which is refused when a different key was pinned before.
 */
export class HostKeyService {
  constructor(
    private readonly store: ServerStore,
    private readonly logger: Logger,
    private readonly runner: ProcessRunner,
    private readonly sshPath: () => string,
    private readonly tuning: () => SshTuning,
    private readonly testMode = false,
  ) {}

  private guard(serverId: string): ServerRecord {
    const s = this.store.require(serverId);
    if (this.testMode && !s.testTarget) {
      throw new BaronError('Validation', `Test mode: refusing to contact "${s.name}" because it is not marked as a test target.`);
    }
    return s;
  }

  async capture(serverId: string, token?: CancelToken): Promise<CaptureResult> {
    const s = this.guard(serverId);
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-hk-'));
    const keys: CapturedHostKey[] = [];
    try {
      for (const type of SUPPORTED_KEY_TYPES) {
        const file = path.join(dir, `kh-${type}`);
        const { args, destination } = captureArgs(s, file, type, this.tuning());
        const r = await this.runner(this.sshPath(), [...args, '--', destination, 'true'], { timeoutMs: (this.tuning().connectTimeoutSec + 10) * 1000, token });
        const text = await fs.readFile(file, 'utf8').catch(() => '');
        const found = parseKnownHostsLines(text).filter((k) => k.type === type);
        if (found.length) {
          keys.push(...found.filter((k) => !keys.some((x) => x.publicKey === k.publicKey)));
          continue;
        }
        if (/no matching host key type|no hostkey alg/i.test(r.stderr)) {
          continue;
        }
        // Any other failure before key exchange (DNS, refused, timeout) is fatal for all types.
        if (!keys.length) {
          throw classifySshFailure(r.stderr, s.name);
        }
      }
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
    if (!keys.length) {
      throw new BaronError('HostKey', `"${s.name}" did not present any supported host key.`);
    }
    keys.sort((a, b) => PREFERENCE.indexOf(a.type) - PREFERENCE.indexOf(b.type));
    this.logger.info(`captured ${keys.length} host key(s) from "${s.name}": ${keys.map((k) => `${k.type} ${k.sha256}`).join(', ')}`);
    return {
      keys,
      ...(s.hostKey ? { pinnedStillPresent: keys.some((k) => k.publicKey === s.hostKey!.publicKey) } : {}),
    };
  }

  /** (a) Out-of-band fingerprint. Pins the captured key whose fingerprint matches; refuses otherwise. */
  async verifyManual(serverId: string, captured: CapturedHostKey[], userFingerprint: string): Promise<ServerRecord> {
    const s = this.store.require(serverId);
    const fp = normaliseFingerprint(userFingerprint);
    if (!fp) {
      throw new BaronError('Validation', 'That is not a SHA256 fingerprint (expected SHA256:<43 base64 chars>).');
    }
    const match = captured.find((k) => k.sha256 === fp);
    if (!match) {
      this.logger.warn(`host key fingerprint MISMATCH for "${s.name}": expected ${fp}, server offered ${captured.map((k) => k.sha256).join(', ')}`);
      throw new BaronError('HostKey',
        `Fingerprint does not match any key presented by "${s.name}". Nothing was pinned. ` +
          'Double-check the value from the provider console — a mismatch can indicate a man-in-the-middle.');
    }
    return this.pin(s, match, 'manual');
  }

  /** (b) DNSSEC-validated SSHFP records, checked by OpenSSH itself. */
  async verifySshfp(serverId: string, captured: CapturedHostKey[], token?: CancelToken): Promise<ServerRecord> {
    const s = this.guard(serverId);
    const { args, destination } = sshfpArgs(s, this.tuning());
    const r = await this.runner(this.sshPath(), [...args, '--', destination, 'true'], { timeoutMs: (this.tuning().connectTimeoutSec + 15) * 1000, token });
    const parsed = parseSshfpDebug(r.stderr);
    if (r.code !== 0 || !parsed.secureMatch || !parsed.serverKey) {
      throw new BaronError('HostKey',
        `No DNSSEC-secure SSHFP match for "${s.name}". SSHFP requires a hostname with signed SSHFP records and a validating resolver ` +
          '(trust-ad). Use the manual fingerprint method instead.', r.stderr.split('\n').slice(-5).join('\n'));
    }
    const match = captured.find((k) => k.sha256 === parsed.serverKey!.sha256);
    if (!match) {
      throw new BaronError('HostKey', 'The DNS-verified key differs from the key captured a moment ago. Nothing was pinned.');
    }
    return this.pin(s, match, 'sshfp');
  }

  /** (c) Explicit trust-on-first-use. Refused when another key was pinned before (that is exactly the attack TOFU cannot detect). */
  async trustOnFirstUse(serverId: string, key: CapturedHostKey): Promise<ServerRecord> {
    const s = this.store.require(serverId);
    if (s.hostKey && s.hostKey.publicKey !== key.publicKey) {
      throw new BaronError('HostKey', `"${s.name}" previously had a different pinned key. Trust-on-first-use is not allowed for a changed key; verify the fingerprint manually.`);
    }
    return this.pin(s, key, 'tofu');
  }

  private async pin(s: ServerRecord, key: CapturedHostKey, method: 'manual' | 'sshfp' | 'tofu'): Promise<ServerRecord> {
    const updated = await this.store.pinHostKey(s.id, { algorithm: key.type, publicKey: key.publicKey, sha256: key.sha256, method });
    this.logger.info(`pinned host key for "${s.name}": ${key.type} ${key.sha256} (method: ${method})`);
    return updated;
  }
}
