import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { runTests } from '@vscode/test-electron';

/**
 * Launches an isolated VS Code instance:
 *  - temporary user-data and extensions dirs (never touches your real profile or server registry)
 *  - --password-store=basic so SecretStorage tests never write to the OS keychain
 *  - all other extensions disabled
 * Set BARON_VSCODE_PATH to use an installed VS Code binary instead of downloading one.
 */
async function main(): Promise<void> {
  // When launched from a VS Code terminal this is set and would make Electron run as plain Node.
  delete process.env.ELECTRON_RUN_AS_NODE;
  const root = path.resolve(__dirname, '../../..');
  const sandbox = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-it-'));
  const workspace = path.join(sandbox, 'workspace');
  await fs.mkdir(workspace, { recursive: true });

  try {
    await runTests({
      extensionDevelopmentPath: root,
      extensionTestsPath: path.resolve(__dirname, 'index'),
      // Test mode: the extension refuses every server not marked as a test target.
      extensionTestsEnv: {
        BARON_TEST_MODE: '1',
        // VM tests (opt-in) and file filter are forwarded explicitly.
        ...Object.fromEntries(Object.entries(process.env).filter(([k]) => k.startsWith('BARON_VM_') || k.startsWith('BARON_REAL') || k === 'BARON_TEST_ONLY' || k === 'BARON_TEST_GREP')),
      },
      vscodeExecutablePath: process.env.BARON_VSCODE_PATH || undefined,
      version: process.env.BARON_VSCODE_PATH ? undefined : '1.95.3',
      launchArgs: [
        workspace,
        '--user-data-dir', path.join(sandbox, 'user-data'),
        '--extensions-dir', path.join(sandbox, 'extensions'),
        '--disable-extensions',
        '--disable-workspace-trust',
        '--skip-welcome',
        '--skip-release-notes',
        '--password-store=basic',
      ],
    });
  } finally {
    await fs.rm(sandbox, { recursive: true, force: true });
  }
}

main().catch((err) => {
  process.stderr.write(`Integration tests failed: ${String(err)}\n`);
  process.exit(1);
});
