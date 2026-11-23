import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as vscode from 'vscode';
import { AppAccessService, CheckRecord } from '../apps/AppAccessService';
import { AppStore } from '../apps/AppStore';
import { AppDefinition } from '../apps/model';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { required } from '../core/required';
import { runAppForm } from '../ui/appForm';
import { DocProvider } from '../ui/docs';
import type { Prompter } from '../ui/prompter';

export interface AppCommandDeps {
  apps: AppStore;
  servers: ServerStore;
  access: AppAccessService;
  docs: DocProvider;
  logger: Logger;
  prompter: () => Prompter;
  syncKnownHosts: () => Promise<void>;
}

function appIdOf(arg: unknown): string | undefined {
  const a = arg as { app?: { id?: string }; appId?: string } | undefined;
  return typeof a?.appId === 'string' ? a.appId : typeof a?.app?.id === 'string' ? a.app.id : typeof arg === 'string' ? arg : undefined;
}

async function pickApp(d: AppCommandDeps, arg: unknown, title: string): Promise<AppDefinition> {
  const id = appIdOf(arg);
  if (id) {
    return d.apps.require(id);
  }
  const list = d.apps.list();
  if (!list.length) {
    throw new BaronError('NotFound', 'No applications registered. Use "Baron: Add Application".');
  }
  return d.apps.require(required(await d.prompter().pick(list.map((a) => ({ label: a.name, description: a.repoUrl, value: a.id })), { title })));
}

async function pickServer(d: AppCommandDeps, arg: unknown, title: string): Promise<string> {
  const sid = (arg as { serverId?: string } | undefined)?.serverId;
  if (sid) {
    d.servers.require(sid);
    return sid;
  }
  const list = d.servers.list().filter((s) => s.status === 'verified');
  if (!list.length) {
    throw new BaronError('NotFound', 'No server with a verified host key.');
  }
  return required(await d.prompter().pick(list.map((s) => ({ label: s.name, description: `${s.username}@${s.host}`, value: s.id })), { title }));
}

export async function addApp(d: AppCommandDeps, preset?: unknown): Promise<AppDefinition> {
  void preset;
  const input = await runAppForm(d.prompter(), d.apps.list().map((a) => a.name));
  const rec = await d.apps.add(input);
  d.logger.info(`application registered: ${rec.name} (${rec.repoUrl} ${rec.defaultBranch})`);
  d.prompter().info(`Application "${rec.name}" added.${rec.auth === 'deployKey' ? ' Set up a deploy key on each server that will build it.' : ''}`);
  return rec;
}

export async function editApp(d: AppCommandDeps, arg: unknown): Promise<AppDefinition> {
  const cur = await pickApp(d, arg, 'Edit Application');
  const input = await runAppForm(d.prompter(), d.apps.list().map((a) => a.name), cur);
  const rec = await d.apps.update(cur.id, input);
  d.prompter().info(`"${rec.name}" updated. Existing Framework Profiles are not changed; updating a profile is an explicit action.`);
  return rec;
}

export async function removeApp(d: AppCommandDeps, arg: unknown): Promise<boolean> {
  const a = await pickApp(d, arg, 'Remove Application');
  const ok = await d.prompter().confirm(
    `Remove "${a.name}" from the Applications registry?`,
    'Only the local registry entry is removed. Framework Profiles and sites on servers keep their own copy and are not affected. ' +
      'Deploy keys already on servers stay there until you delete them (Applications → server → Delete Deploy Key).',
    'Remove',
  );
  if (!ok) {
    return false;
  }
  await d.apps.remove(a.id);
  return true;
}

export async function exportApps(d: AppCommandDeps, dest?: vscode.Uri): Promise<vscode.Uri | undefined> {
  const target = dest ?? (await vscode.window.showSaveDialog({ title: 'Export applications', defaultUri: vscode.Uri.file(path.join(os.homedir(), 'baron-applications.json')), filters: { JSON: ['json'] } }));
  if (!target) {
    return undefined;
  }
  await fs.writeFile(target.fsPath, d.apps.exportJson(), { mode: 0o600 });
  d.prompter().info(`Exported ${d.apps.list().length} application(s) to ${target.fsPath} (no secrets included).`);
  return target;
}

export async function importApps(d: AppCommandDeps, src?: vscode.Uri) {
  const file = src ?? (await vscode.window.showOpenDialog({ title: 'Import applications', canSelectMany: false, filters: { JSON: ['json'] } }))?.[0];
  if (!file) {
    return undefined;
  }
  const report = await d.apps.importJson(await fs.readFile(file.fsPath, 'utf8'));
  d.prompter().info(`Imported ${report.added.length} application(s)${report.skipped.length ? `; skipped ${report.skipped.length}: ${report.skipped.map((s) => `${s.name} (${s.reason})`).join('; ')}` : ''}.`);
  return report;
}

function renderCheck(serverName: string, a: AppDefinition, c: CheckRecord): string {
  const m = c.metadata;
  return [
    `# ${a.name} on ${serverName} — ${c.ok ? 'OK' : 'FAILED'}`,
    '',
    `- Repository: ${a.repoUrl}`,
    `- Branch: ${c.branch}${c.branchHead ? ` (head ${c.branchHead})` : ''}`,
    `- Target commit: ${c.target ?? '—'}${c.pinnedCommit ? ' (pinned)' : ''}`,
    `- Checked: ${c.at}`,
    ...(c.errors.length ? ['', '## Errors', ...c.errors.map((e) => `- **${e.code}** — ${e.message}`)] : []),
    ...(c.availableBranches.length ? ['', `Available branches: ${c.availableBranches.join(', ')}`] : []),
    ...(c.diagnostic ? ['', '## Diagnostic (unexpected output)', '```', c.diagnostic, '```'] : []),
    ...(c.warnings.length ? ['', '## Warnings', ...c.warnings.map((w) => `- ${w}`)] : []),
    ...(m
      ? [
          '',
          '## Metadata (for compatibility checks in Framework Profiles)',
          `- requires-python: ${m.requiresPython ?? '—'}`,
          `- frappe-dependencies: ${Object.entries(m.frappeDependencies).map(([k, v]) => `${k} ${v}`).join(', ') || '—'}`,
          `- required_apps: ${m.requiredApps.join(', ') || '—'}`,
          `- pyproject name: ${m.projectName ?? '—'}; hooks app_name: ${m.hooksAppName ?? '—'}`,
          '',
          'Note: successful Git access is not proof of compatibility with the Framework; that is checked per Framework Profile.',
        ]
      : []),
    '',
  ].join('\n');
}

export async function checkApp(d: AppCommandDeps, arg: unknown, override?: { branch?: string; commit?: string }): Promise<CheckRecord> {
  const a = await pickApp(d, arg, 'Check Application');
  const sid = await pickServer(d, arg, `Check ${a.name} on which server?`);
  const server = d.servers.require(sid);
  await d.syncKnownHosts();
  const rec = await d.prompter().progress(`Baron: checking ${a.name} from ${server.name} (read-only)…`, () => d.access.check(sid, a, override));
  await d.docs.show(`${a.name} check — ${server.name}`, renderCheck(server.name, a, rec));
  return rec;
}

export async function setupKey(d: AppCommandDeps, arg: unknown): Promise<{ publicKey: string; fingerprint: string } | undefined> {
  const a = await pickApp(d, arg, 'Set Up Deploy Key');
  if (a.auth !== 'deployKey') {
    throw new BaronError('Validation', `"${a.name}" is a public https repository; it does not need a deploy key.`);
  }
  const sid = await pickServer(d, arg, `Deploy key for ${a.name} on which server?`);
  const server = d.servers.require(sid);
  await d.syncKnownHosts();
  await d.access.ensureHostKey(d.prompter(), sid, a);
  const st = await d.access.refresh(sid);
  if (st.keys.has(a.id)) {
    d.prompter().info(`A deploy key for "${a.name}" already exists on ${server.name} (${st.keys.get(a.id)!.fingerprint}).`);
    return undefined;
  }
  const k = await d.access.createKey(sid, a);
  await d.docs.show(`Deploy key — ${a.name} @ ${server.name}`, [
    `# Deploy key for ${a.name} on ${server.name}`,
    '',
    'Add this PUBLIC key to the repository as a **read-only** deploy key',
    '(GitHub: Repository → Settings → Deploy keys → Add deploy key; leave "Allow write access" unchecked).',
    '',
    '```',
    k.publicKey,
    '```',
    '',
    `Fingerprint: ${k.fingerprint}`,
    '',
    'The private key was generated on the server and never leaves it. Then run "Check Access".',
    '',
  ].join('\n'));
  return k;
}

export async function rotateKey(d: AppCommandDeps, arg: unknown) {
  const a = await pickApp(d, arg, 'Rotate Deploy Key');
  const sid = await pickServer(d, arg, `Rotate the deploy key of ${a.name} on which server?`);
  const k = await d.access.rotateKey(sid, a);
  await d.docs.show(`New deploy key — ${a.name}`, `# New deploy key for ${a.name}\n\nReplace the old key (${k.retired ?? '?'}) in the repository Deploy Keys with:\n\n\`\`\`\n${k.publicKey}\n\`\`\`\n\nFingerprint: ${k.fingerprint}\n`);
  return k;
}

export async function deleteKey(d: AppCommandDeps, arg: unknown): Promise<number> {
  const a = await pickApp(d, arg, 'Delete Deploy Key');
  const sid = await pickServer(d, arg, `Delete the deploy key of ${a.name} on which server?`);
  return d.access.deleteKey(sid, a);
}

export async function copyPublicKey(d: AppCommandDeps, arg: unknown): Promise<string> {
  const a = await pickApp(d, arg, 'Copy Public Key');
  const sid = await pickServer(d, arg, 'From which server?');
  const st = await d.access.refresh(sid);
  const key = st.keys.get(a.id);
  if (!key?.publicKey) {
    throw new BaronError('NotFound', 'No deploy key for this application on that server.');
  }
  await vscode.env.clipboard.writeText(key.publicKey);
  d.prompter().info(`Public key copied (${key.fingerprint}).`);
  return key.publicKey;
}
