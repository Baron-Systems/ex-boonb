import { execFileSync, spawnSync } from 'node:child_process';
import { promises as fs, readFileSync, rmSync } from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';

/**
 * Disposable, unprivileged OpenSSH server on 127.0.0.1 for integration tests.
 * Runs as the current user from a temp directory, accepts only a freshly generated client key, and is killed afterwards.
 * It touches nothing outside its temp directory — this is the "test VM" for Phase 2 tests on a developer machine.
 */
export class TestSshd {
  readonly user = os.userInfo().username;
  dir = '';
  port = 0;
  clientKey = '';
  /** Directory with the fake docker state (when started with a fake docker). */
  fakeDockerDir = '';
  private pidFile = '';
  private exitHook: (() => void) | undefined;

  constructor(private readonly opts: { fakeDocker?: boolean } = {}) {}

  static available(): boolean {
    return spawnSync('/usr/sbin/sshd', ['-V']).error === undefined;
  }

  async start(): Promise<void> {
    this.dir = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-sshd-'));
    this.pidFile = path.join(this.dir, 'sshd.pid');
    this.clientKey = path.join(this.dir, 'client_ed25519');
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'baron-test-client', '-f', this.clientKey]);
    await fs.copyFile(`${this.clientKey}.pub`, path.join(this.dir, 'authorized_keys'));
    await fs.chmod(path.join(this.dir, 'authorized_keys'), 0o600);
    await this.newHostKey();
    if (this.opts.fakeDocker) {
      await this.installFakeDocker();
    }
    this.port = await freePort();
    await this.launch();
  }

  /** Put a stateful fake `docker` first on PATH for sessions of this sshd only. */
  private async installFakeDocker(): Promise<void> {
    const bin = path.join(this.dir, 'bin');
    this.fakeDockerDir = path.join(this.dir, 'docker-state');
    await fs.mkdir(bin, { recursive: true });
    await fs.mkdir(this.fakeDockerDir, { recursive: true });
    const script = path.resolve(__dirname, '../../../test/integration/fixtures/fake-docker.cjs');
    await fs.writeFile(
      path.join(bin, 'docker'),
      `#!/bin/sh\nFAKE_DOCKER_DIR='${this.fakeDockerDir}' ELECTRON_RUN_AS_NODE=1 exec '${process.execPath}' '${script}' "$@"\n`,
      { mode: 0o755 },
    );
  }

  /**
   * Phase 4d.0: install the REAL baron-helper into an unprivileged test root (it honours BARON_HELPER_TEST_ROOT only when
   * not root) with a fresh approval verifier. Returns the command line the extension uses instead of
   * `sudo -n /opt/baron/bin/baron-helper` (BARON_TEST_HELPER_COMMAND) and the approval key for SecretStorage.
   */
  async installHelperRoot(): Promise<{ command: string; key: { kid: string; key: string }; serverId: string; root: string }> {
    const { keyVerifier } = await import('../../src/helper/protocol');
    const { randomBytes, randomUUID } = await import('node:crypto');
    const root = path.join(this.dir, 'helper-root');
    for (const d of ['opt/baron/bin', 'etc/baron', 'run']) {
      await fs.mkdir(path.join(root, d), { recursive: true });
    }
    await fs.mkdir(path.join(root, 'etc/baron/docker-config'), { mode: 0o700 });
    await fs.chmod(path.join(root, 'etc/baron/docker-config'), 0o700);
    for (const d of [root, 'opt', 'opt/baron', 'opt/baron/bin', 'etc', 'etc/baron', 'run']) {
      await fs.chmod(d === root ? root : path.join(root, d), 0o755);
    }
    const helper = path.join(root, 'opt/baron/bin/baron-helper');
    await fs.copyFile(path.resolve(__dirname, '../../../helper/baron-helper.py'), helper);
    await fs.chmod(helper, 0o755);
    const serverId = randomUUID();
    const key = { kid: randomBytes(4).toString('hex'), key: randomBytes(32).toString('base64') };
    await fs.writeFile(path.join(root, 'etc/baron/helper.json'), JSON.stringify({ schema: 1, serverId, user: this.user, uid: os.userInfo().uid, gid: os.userInfo().gid }));
    await fs.chmod(path.join(root, 'etc/baron/helper.json'), 0o644);
    await fs.writeFile(path.join(root, 'etc/baron/approval.json'), JSON.stringify({ kid: key.kid, verifier: keyVerifier(serverId, key.key) }), { mode: 0o600 });
    await fs.chmod(path.join(root, 'etc/baron/approval.json'), 0o600);
    const command = `env BARON_HELPER_TEST_ROOT='${root}' BARON_HELPER_TEST_DOCKER='${path.join(this.dir, 'bin', 'docker')}' '${helper}'`;
    return { command, key, serverId, root };
  }

  async fakeDockerState(): Promise<{ containers: { name: string; state: string }[]; volumes: { name: string }[]; images: { id: string }[]; networks: { name: string }[] }> {
    return JSON.parse(await fs.readFile(path.join(this.fakeDockerDir, 'state.json'), 'utf8'));
  }

  /** Replace the host key (simulates a reinstalled server or a man-in-the-middle) and restart. */
  async rotateHostKey(): Promise<void> {
    await this.stop();
    await this.newHostKey();
    await this.launch();
  }

  hostKeyFingerprint(): string {
    const out = execFileSync('ssh-keygen', ['-lf', path.join(this.dir, 'host_ed25519.pub')]).toString();
    return out.split(/\s+/)[1];
  }

  private async newHostKey(): Promise<void> {
    await fs.rm(path.join(this.dir, 'host_ed25519'), { force: true });
    await fs.rm(path.join(this.dir, 'host_ed25519.pub'), { force: true });
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', path.join(this.dir, 'host_ed25519')]);
  }

  private async launch(): Promise<void> {
    const cfg = path.join(this.dir, 'sshd_config');
    await fs.writeFile(
      cfg,
      [
        `Port ${this.port}`,
        'ListenAddress 127.0.0.1',
        `HostKey ${path.join(this.dir, 'host_ed25519')}`,
        `PidFile ${this.pidFile}`,
        `AuthorizedKeysFile ${path.join(this.dir, 'authorized_keys')}`,
        'StrictModes no',
        'UsePAM no',
        'PasswordAuthentication no',
        'KbdInteractiveAuthentication no',
        'PubkeyAuthentication yes',
        'AllowTcpForwarding no',
        'X11Forwarding no',
        'LogLevel ERROR',
        ...(this.opts.fakeDocker ? [`SetEnv PATH=${path.join(this.dir, 'bin')}:/usr/local/bin:/usr/bin:/bin`] : []),
        '',
      ].join('\n'),
    );
    execFileSync('/usr/sbin/sshd', ['-f', cfg, '-E', path.join(this.dir, 'sshd.log')]);
    if (!this.exitHook) {
      // Safety net: never leave a test sshd behind, even if the test host exits before suiteTeardown completes.
      this.exitHook = () => {
        try {
          process.kill(Number(readFileSync(this.pidFile, 'utf8')), 'SIGTERM');
        } catch {
          /* gone */
        }
        rmSync(this.dir, { recursive: true, force: true });
      };
      process.once('exit', this.exitHook);
    }
    for (let i = 0; i < 50; i++) {
      if (await canConnect(this.port)) {
        return;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error('test sshd did not start');
  }

  async stop(): Promise<void> {
    const pid = Number(await fs.readFile(this.pidFile, 'utf8').catch(() => ''));
    if (pid > 0) {
      try {
        process.kill(pid, 'SIGTERM');
      } catch {
        /* already gone */
      }
      for (let i = 0; i < 50 && (await canConnect(this.port)); i++) {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    await fs.rm(this.pidFile, { force: true });
  }

  async dispose(): Promise<void> {
    if (this.exitHook) {
      process.removeListener('exit', this.exitHook);
      this.exitHook = undefined;
    }
    await this.stop();
    await fs.rm(this.dir, { recursive: true, force: true });
  }
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
    s.on('error', reject);
  });
}

function canConnect(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const c = net.connect(port, '127.0.0.1');
    c.once('connect', () => {
      c.destroy();
      resolve(true);
    });
    c.once('error', () => resolve(false));
  });
}
