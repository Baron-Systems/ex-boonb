import { randomBytes } from 'node:crypto';
import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { bytes, offsiteProblem, OffsiteStatus, parseVaultKey, VaultBackup, vaultKeyText } from '../backup/model';
import { VaultService } from '../backup/VaultService';
import { ServerStore } from '../core/config/serverStore';
import { BaronError } from '../core/errors';
import type { ServerRecord } from '../core/model/server';
import { required } from '../core/required';
import { OP_H_BACKUP_COPY, OP_H_BACKUP_IMPORT, OP_H_SITE_CREATE, OP_H_SITE_REMOVE, OP_H_SITE_RESTORE } from '../ops/catalog';
import { SafetyGate } from '../ops/safety';
import { ProfileService } from '../profiles/ProfileService';
import { ProfileRevision, validateRevision } from '../profiles/model';
import type { SiteRecord } from '../sites/model';
import { SiteService } from '../sites/SiteService';
import { DocProvider } from '../ui/docs';
import type { Prompter } from '../ui/prompter';

export interface BackupCommandDeps {
  servers: ServerStore;
  vault: VaultService;
  sites: SiteService;
  profiles: ProfileService;
  gate: SafetyGate;
  docs: DocProvider;
  prompter: () => Prompter;
  output: { append(s: string): void; show(preserveFocus?: boolean): void };
  /** the image registry for new sites (drill sites) */
  registry: () => string;
  /** where offsite downloads are staged / saved */
  localBackupDir: () => string;
  /** tests: short polling */
  pollMs?: number;
}

interface A {
  serverId?: string;
  vaultId?: string;
  site?: string;
  backupId?: string;
  /** offsite source: the site server's helper id on the vault */
  sourceId?: string;
  targetServerId?: string;
  targetSite?: string;
  host?: string;
  port?: number;
  key?: string;
  daily?: number;
  monthly?: number;
  scope?: string;
  /** tests: skip "I saved the key" */
  keySaved?: boolean;
}

function A(a: unknown): A {
  const o = (a && typeof a === 'object' ? a : {}) as A & { s?: SiteRecord; b?: { id: string }; server?: ServerRecord };
  return { ...o, ...(o.s?.site ? { site: o.s.site } : {}), ...(o.b?.id ? { backupId: o.b.id } : {}), ...(o.server?.id && !o.serverId ? { serverId: o.server.id } : {}) };
}

async function pickServer(d: BackupCommandDeps, id: string | undefined, title: string, role: 'backup' | 'sites'): Promise<ServerRecord> {
  if (id) {
    return d.servers.require(id);
  }
  const list = d.servers.list().filter((s) => s.status === 'verified' && (role === 'backup' ? s.role === 'backup' : s.role !== 'backup'));
  if (!list.length) {
    throw new BaronError('NotFound', role === 'backup' ? 'No backup server yet: add a server, then "Prepare Backup Server…".' : 'No server with a verified host key.');
  }
  return d.servers.require(required(await d.prompter().pick(list.map((s) => ({ label: s.name, description: s.host, value: s.id })), { title })));
}

async function pickSite(d: BackupCommandDeps, serverId: string, site: string | undefined, title: string, filter: (s: SiteRecord) => boolean = () => true): Promise<SiteRecord> {
  const list = (await d.sites.list(serverId)).filter(filter);
  const name = site ?? required(await d.prompter().pick(list.map((s) => ({ label: s.site, description: `${s.state} · ${s.mode} · ${s.tier}`, value: s.site })), { title }));
  const s = list.find((x) => x.site === name);
  if (!s) {
    throw new BaronError('NotFound', `Site ${name} not found (or not usable here).`);
  }
  return s;
}

const when = (id: string) => {
  const m = /^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})/.exec(id);
  return m ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]} UTC` : id;
};

// ---------------------------------------------------------------- backup server

/** Prepare Backup Server…: vault-init, role "backup", and (first time) the encryption key the user must save. */
export async function prepareVault(d: BackupCommandDeps, arg: unknown): Promise<{ prepared: boolean; newKey: boolean }> {
  const a = A(arg);
  const s = await pickServer(d, a.serverId, 'Prepare Backup Server — which server keeps the offsite copies?', 'sites');
  const p = d.prompter();
  if (!(await p.confirm(`Use "${s.name}" as a backup server?`, [
    'It will keep ENCRYPTED copies of the backups of your other servers. Use a server in ANOTHER place (provider / building) than the site servers.',
    'Baron Helper must be installed on it (Docker is not needed). Sites, Docker and profiles are not shown for a backup server.',
  ].join('\n'), 'Continue'))) {
    throw new BaronError('Cancelled', 'Declined.');
  }
  const r = await d.vault.prepareVault(s.id);
  if (r.newKey) {
    await showKeyDoc(d, s, r.newKey, true);
    if (!a.keySaved) {
      required(await p.input({
        title: 'Did you save the backup key?',
        prompt: 'Without it, offsite backups CANNOT be restored (e.g. on a new computer). Type "saved" once it is in your password manager.',
        validate: (v) => (v.trim().toLowerCase() === 'saved' ? undefined : 'Type: saved'),
      }));
    }
  }
  p.info(`"${s.name}" is ready as a backup server${r.status.free !== undefined ? ` (${bytes(r.status.free)} free)` : ''}. Next: "Enable Offsite Backups…" on each server with sites.`);
  return { prepared: !!r.status.prepared, newKey: !!r.newKey };
}

async function showKeyDoc(d: BackupCommandDeps, s: ServerRecord, key: string, isNew: boolean): Promise<void> {
  await d.docs.show(`Backup key — ${s.name}`, [
    `# Backup key of ${s.name}`,
    '',
    isNew ? '**Save this key now** (password manager, or printed and locked away).' : 'Keep this key secret.',
    '',
    '```',
    vaultKeyText(s, key),
    '```',
    '',
    '- Every offsite backup on this backup server is encrypted with it (gpg, AES-256). The backup server never has it.',
    '- It is kept on this computer (OS keychain) and on the site servers that send backups (root-only file).',
    '- To restore on ANOTHER computer: add the backup server there, then "Enter Backup Key…" and paste this line.',
    '- **If it is lost, the offsite backups cannot be restored by anyone.**',
    '',
    'Close this tab without saving it as a file in a shared folder.',
    '',
  ].join('\n'));
}

export async function showVaultKey(d: BackupCommandDeps, arg: unknown): Promise<void> {
  const s = await pickServer(d, A(arg).serverId, 'Show Backup Key — backup server', 'backup');
  const key = await d.vault.vaultKey(s.id);
  if (!key) {
    throw new BaronError('NotFound', `The backup key of "${s.name}" is not on this computer. Use "Enter Backup Key…".`);
  }
  if (!(await d.prompter().confirm('Show the backup key?', 'Anyone who sees it and can read the backup server could decrypt the offsite backups.', 'Show'))) {
    throw new BaronError('Cancelled', 'Declined.');
  }
  await showKeyDoc(d, s, key, false);
}

export async function enterVaultKey(d: BackupCommandDeps, arg: unknown): Promise<void> {
  const a = A(arg);
  const s = await pickServer(d, a.serverId ?? a.vaultId, 'Enter Backup Key — backup server', 'backup');
  const text = a.key ?? required(await d.prompter().input({
    title: `Backup key of ${s.name}`,
    prompt: 'Paste the line BARON-BACKUP-KEY-1:… you saved when the backup server was prepared.',
    password: true,
    validate: (v) => (parseVaultKey(v) ? undefined : 'That is not a Baron backup key.'),
  }));
  const key = parseVaultKey(text);
  if (!key) {
    throw new BaronError('Validation', 'That is not a Baron backup key.');
  }
  const old = await d.vault.vaultKey(s.id);
  if (old && old !== key && !(await d.prompter().confirm('Replace the stored backup key?', 'Backups encrypted with the old key can only be restored with the old key.', 'Replace'))) {
    throw new BaronError('Cancelled', 'Declined.');
  }
  await d.vault.setVaultKey(s.id, key);
  if (s.role !== 'backup') {
    await d.servers.setRole(s.id, 'backup');
  }
  d.prompter().info(`Backup key of "${s.name}" stored on this computer.`);
}

export async function refreshVault(d: BackupCommandDeps, arg: unknown): Promise<void> {
  const a = A(arg);
  const s = await pickServer(d, a.serverId ?? a.vaultId, 'Backup server', 'backup');
  await d.vault.vaultStatus(s.id);
}

export async function vaultRetention(d: BackupCommandDeps, arg: unknown): Promise<number> {
  const a = A(arg);
  const s = await pickServer(d, a.serverId, 'Offsite Retention — backup server', 'backup');
  const cur = d.vault.vaultCached(s.id)?.retention ?? (await d.vault.vaultStatus(s.id)).retention ?? { daily: 30, monthly: 12 };
  const num = (title: string, v: number) => d.prompter().input({ title, prompt: 'A whole number.', value: String(v), validate: (x) => (/^[1-9]\d{0,2}$/.test(x) ? undefined : '1 – 999') });
  const daily = a.daily ?? Number(required(await num('Keep one backup per day for how many days?', cur.daily)));
  const monthly = a.monthly ?? Number(required(await num('…and one per month for how many months?', cur.monthly)));
  const gone = await d.vault.setRetention(s.id, daily, monthly);
  d.prompter().info(`Offsite retention: ${daily} days + ${monthly} months${gone ? ` — ${gone} older cop${gone === 1 ? 'y' : 'ies'} deleted` : ''}.`);
  return gone;
}

// ---------------------------------------------------------------- site servers

export async function enableOffsite(d: BackupCommandDeps, arg: unknown): Promise<{ ok: boolean; message?: string }> {
  const a = A(arg);
  const site = await pickServer(d, a.serverId, 'Enable Offsite Backups — server with sites', 'sites');
  const vault = await pickServer(d, a.vaultId, `Enable Offsite Backups — backup server for ${site.name}`, 'backup');
  if (vault.id === site.id) {
    throw new BaronError('Validation', 'A server cannot keep its own offsite backups.');
  }
  const host = a.host ?? required(await d.prompter().input({
    title: `Address of ${vault.name} as seen FROM ${site.name}`,
    prompt: 'Host name or IP the site server uses to reach the backup server over SSH (often the same as here).',
    value: vault.host,
    validate: (v) => (/^(?!-)[A-Za-z0-9.-]{1,253}$/.test(v) ? undefined : 'A host name or IP address.'),
  }));
  const port = a.port ?? Number(required(await d.prompter().input({ title: 'SSH port of the backup server', prompt: 'Usually 22.', value: String(vault.port), validate: (v) => (/^\d{1,5}$/.test(v) && +v > 0 && +v < 65536 ? undefined : '1 – 65535') })));
  const ping = await d.vault.enable(site.id, vault.id, host, port);
  if (ping.ok) {
    d.prompter().info(`Offsite backups enabled: ${site.name} → ${vault.name}${ping.free !== undefined ? ` (${bytes(ping.free)} free there)` : ''}. Every new backup is sent after it is made; "Send Backups Offsite Now" sends the existing ones.`);
  } else {
    d.prompter().warn(`Offsite backups are set up on ${site.name}, but the test connection failed: ${ping.message}. Fix it, then use "Test Offsite Connection".`);
  }
  return ping;
}

export async function testOffsite(d: BackupCommandDeps, arg: unknown): Promise<{ ok: boolean; message?: string }> {
  const s = await pickServer(d, A(arg).serverId, 'Test Offsite Connection — server', 'sites');
  const r = await d.vault.testOffsite(s.id);
  if (r.ok) {
    d.prompter().info(`${s.name} reaches its backup server${r.name ? ` (registered as ${r.name})` : ''}${r.free !== undefined ? `, ${bytes(r.free)} free` : ''}.`);
  } else {
    d.prompter().warn(`${s.name} cannot reach its backup server: ${r.message}`);
  }
  return r;
}

export async function pushOffsite(d: BackupCommandDeps, arg: unknown): Promise<void> {
  const a = A(arg);
  const s = await pickServer(d, a.serverId, 'Send Backups Offsite — server', 'sites');
  const scope = a.scope ?? a.site ?? 'all';
  await d.vault.push(s.id, scope, a.backupId ?? '');
  d.prompter().info(`Sending ${a.backupId ? `backup ${a.backupId}` : scope === 'all' ? 'all pending backups' : `the pending backups of ${scope}`} from ${s.name} in the background.`);
}

export async function disableOffsite(d: BackupCommandDeps, arg: unknown): Promise<void> {
  const s = await pickServer(d, A(arg).serverId, 'Disable Offsite Backups — server', 'sites');
  const st = await d.vault.offsiteStatus(s.id);
  if (!st.configured) {
    d.prompter().info(`${s.name} does not send offsite backups.`);
    return;
  }
  const v = d.vault.vaultFor(st);
  await d.vault.disable(s.id, v?.id);
  d.prompter().info(`${s.name} no longer sends offsite backups. The copies already on the backup server are kept.`);
}

export function renderOffsite(s: ServerRecord, st: OffsiteStatus): string {
  return [
    `# Offsite backups — ${s.name}`,
    '',
    st.configured ? `Backup server: **${st.vault ?? '?'}** (${st.host}:${st.port}) · since ${st.configuredAt}` : 'Not enabled ("Enable Offsite Backups…").',
    st.running ? '\nAn upload is running now.' : '',
    st.lastRun ? `\nLast manual/bulk run: ${st.lastRun.at} — sent ${st.lastRun.sent.length}${st.lastRun.errors.length ? `, ${st.lastRun.errors.length} error(s)` : ''}` : '',
    '',
    '| Site | Last offsite copy | Pending | Problem |',
    '|---|---|---|---|',
    ...st.sites.map((x) => `| ${x.site} | ${x.lastSent ? `${when(x.lastSent.id)} (sent ${x.lastSent.at})` : '—'} | ${x.pending.length} | ${offsiteProblem(x) ?? ''} |`),
    '',
  ].join('\n');
}

export async function showOffsite(d: BackupCommandDeps, arg: unknown): Promise<OffsiteStatus> {
  const s = await pickServer(d, A(arg).serverId, 'Offsite Status — server', 'sites');
  const st = await d.vault.offsiteStatus(s.id);
  await d.docs.show(`Offsite backups — ${s.name}`, renderOffsite(s, st));
  return st;
}

// ---------------------------------------------------------------- offsite copies

async function pickOffsite(d: BackupCommandDeps, a: A, title: string): Promise<{ vault: ServerRecord; sourceId: string; b: VaultBackup }> {
  const vault = await pickServer(d, a.vaultId, `${title} — backup server`, 'backup');
  const st = await d.vault.vaultStatus(vault.id);
  const known = new Map(d.servers.list().map((s) => [s.name, s]));
  const sourceId = a.sourceId ?? required(await d.prompter().pick((st.servers ?? []).filter((x) => x.backups).map((x) => ({
    label: x.name ?? x.serverId, description: `${x.backups} backup(s) · ${x.sites.join(', ')}${x.authorized ? '' : ' · revoked'}${x.name && known.has(x.name) ? '' : ' · server not in this extension'}`, value: x.serverId,
  })), { title: `${title} — copies of which server?` }));
  const list = await d.vault.list(vault.id, sourceId);
  const site = a.site ?? required(await d.prompter().pick([...new Set(list.map((x) => x.site))].map((x) => ({ label: x, value: x })), { title: `${title} — site` }));
  const mine = list.filter((x) => x.site === site);
  const id = a.backupId ?? required(await d.prompter().pick(mine.map((x) => ({ label: when(x.backup), description: `${x.kind} · ${bytes(x.size)}${x.versions ? ` · ${Object.entries(x.versions).map(([k, v]) => `${k} ${v}`).join(', ')}` : ''}`, value: x.backup })), { title: `${title} — backup` }));
  const b = mine.find((x) => x.backup === id);
  if (!b) {
    throw new BaronError('NotFound', `Offsite backup ${id} of ${site} not found.`);
  }
  return { vault, sourceId, b };
}

export async function verifyOffsite(d: BackupCommandDeps, arg: unknown): Promise<{ intact: boolean; problems: string[] }> {
  const { vault, sourceId, b } = await pickOffsite(d, A(arg), 'Verify Offsite Backup');
  const r = await d.vault.verify(vault.id, sourceId, b.site, b.backup);
  if (r.intact) {
    d.prompter().info(`Offsite copy ${b.backup} of ${b.site} is intact (every file matches its sha256 on ${vault.name}). "Restore Drill" proves it also restores.`);
  } else {
    d.prompter().warn(`Offsite copy ${b.backup} of ${b.site} is DAMAGED: ${r.problems.join('; ')}`);
  }
  return r;
}

export async function deleteOffsite(d: BackupCommandDeps, arg: unknown): Promise<void> {
  const { vault, sourceId, b } = await pickOffsite(d, A(arg), 'Delete Offsite Backup');
  await d.vault.deleteOffsite(vault.id, sourceId, b.site, b.backup);
  d.prompter().info(`Offsite copy ${b.backup} of ${b.site} deleted from ${vault.name}.`);
}

/** Download an offsite backup (ENCRYPTED, as stored) into the local backup folder. */
export async function downloadOffsite(d: BackupCommandDeps, arg: unknown): Promise<string> {
  const { vault, sourceId, b } = await pickOffsite(d, A(arg), 'Download Offsite Backup');
  const dest = path.join(d.localBackupDir(), 'offsite', b.site, b.backup);
  await d.prompter().progress(`Baron: downloading ${b.backup} (encrypted)`, () => d.vault.fetch(vault.id, sourceId, b.site, b.backup, dest));
  d.prompter().info(`Downloaded (still encrypted) to ${dest}. Restore it with "Restore from Offsite Backup…" or decrypt it with gpg and the backup key.`);
  return dest;
}

/**
 * Restore from Offsite Backup…: the encrypted copy goes backup server → this computer → the target server, is decrypted
 * there with the backup key (stdin) and restored with the normal safe restore (pre-restore backup, version checks).
 * Works for another server too (e.g. after the original server was lost) — the target site must exist with the same apps.
 */
export async function restoreFromOffsite(d: BackupCommandDeps, arg: unknown): Promise<SiteRecord> {
  const a = A(arg);
  const { vault, sourceId, b } = await pickOffsite(d, a, 'Restore from Offsite Backup');
  const key = await d.vault.vaultKey(vault.id);
  if (!key) {
    throw new BaronError('Validation', `The backup key of "${vault.name}" is not on this computer ("Enter Backup Key…").`);
  }
  const target = await pickServer(d, a.targetServerId, `Restore ${b.site} (${when(b.backup)}) — onto which server?`, 'sites');
  const sites = await d.sites.list(target.id);
  if (!sites.length) {
    throw new BaronError('Validation', `${target.name} has no site yet. Create one first with the same applications (${(b.installedApps ?? ['frappe']).join(', ')})${b.hasProfile ? ' — "Recreate Profile from Offsite Backup…" gives you the exact code' : ''}.`);
  }
  const s = await pickSite(d, target.id, a.targetSite, `Restore ${b.site} — into which site on ${target.name}?`, (x) => x.state === 'ready' || x.state === 'update-failed');
  const missing = (b.installedApps ?? []).filter((x) => x !== 'frappe' && !s.apps.includes(x));
  if (missing.length) {
    throw new BaronError('Validation', `${s.site} lacks applications the backup has: ${missing.join(', ')}. Install them first (Install App…) or use a site that has them.`);
  }
  const plan = await d.gate.requestPlan({
    title: `Restore ${s.site} from the offsite copy ${when(b.backup)}`,
    summary: [
      `Source: ${vault.name}, copy of ${b.site} (${b.kind}, ${bytes(b.size)} encrypted)${b.versions ? ` — ${Object.entries(b.versions).map(([k, v]) => `${k} ${v}`).join(', ')}` : ''}.`,
      `The encrypted files pass through this computer to ${target.name}; they are decrypted there with the backup key (stdin only).`,
      `Then ${s.site} is RESTORED: a pre-restore backup of its current state is taken first, the site is stopped, database and files are replaced, migrate runs.`,
      'Everything written to the site since that backup is lost (it remains in the pre-restore backup).',
    ],
    steps: [
      { server: target, op: OP_H_BACKUP_IMPORT, target: `offsite copy for ${s.site}` },
      { server: target, op: OP_H_SITE_RESTORE, target: `site ${s.site}` },
    ],
    confirmName: s.site,
  });
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-offsite-'));
  try {
    let imported = '';
    await d.prompter().progress(`Baron: restoring ${s.site} from ${vault.name}`, async () => {
      d.output.show(true);
      d.output.append(`\n===== restore ${s.site} from offsite ${b.site}/${b.backup} (${vault.name}) =====\n`);
      const names = await d.vault.fetch(vault.id, sourceId, b.site, b.backup, tmp, (m) => d.output.append(`download ${m}\n`));
      const up = await d.sites.uploadFiles(target.id, s.site, tmp, names, (m) => d.output.append(`upload ${m}\n`));
      imported = await d.sites.importEncrypted(target.id, s.site, up, key, plan.approve(OP_H_BACKUP_IMPORT, target.id, [s.site, up]));
      d.output.append(`decrypted and verified on ${target.name}: ${imported}\n`);
    });
    const args = [s.site, imported, '0'];
    await d.sites.runApproved(target.id, OP_H_SITE_RESTORE, args, plan.approve(OP_H_SITE_RESTORE, target.id, args));
    await d.gate.record({ server: target, op: OP_H_SITE_RESTORE, args, target: `site ${s.site}` }, 'succeeded', `from offsite ${b.backup}`);
    const st = await d.prompter().progress(`Baron: restoring ${s.site}`, () => d.sites.waitIdle(target.id, s.site, 3 * 3600_000, d.pollMs ?? 5000, (x) => d.output.append(`${x}\n`)));
    await d.sites.list(target.id).catch(() => undefined);
    if (st.state === 'ready') {
      d.prompter().info(`${s.site} restored from the offsite copy ${when(b.backup)}. ${st.message ?? ''}`);
    } else {
      d.prompter().warn(`${s.site}: ${st.state} — ${st.message ?? ''}`);
    }
    return st;
  } finally {
    await fs.rm(tmp, { recursive: true, force: true });
  }
}

/** Recreate Profile from Offsite Backup…: the exact profile revision (commits) the backed-up site ran, on another server. */
export async function recreateProfile(d: BackupCommandDeps, arg: unknown): Promise<{ profileId: string; revision: number; hash12: string }> {
  const a = A(arg);
  const { vault, sourceId, b } = await pickOffsite(d, a, 'Recreate Profile from Offsite Backup');
  if (!b.hasProfile) {
    throw new BaronError('Validation', 'This backup was made before Baron 0.12 and does not carry its profile.');
  }
  const target = await pickServer(d, a.targetServerId, 'Recreate the profile on which server?', 'sites');
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-meta-'));
  let rev: ProfileRevision;
  try {
    await d.vault.fetchMeta(vault.id, sourceId, b.site, b.backup, tmp);
    rev = (JSON.parse(await fs.readFile(path.join(tmp, 'meta.json'), 'utf8')) as { meta: { profileRevision: ProfileRevision } }).meta.profileRevision;
  } finally {
    await fs.rm(tmp, { recursive: true, force: true });
  }
  const existing = await d.profiles.list(target.id);
  const same = existing.find((p) => p.id === rev.profileId);
  if (same?.latest?.hash === rev.hash) {
    d.prompter().info(`${target.name} already has this exact profile (${rev.profileId} rev ${same.latest.revision}). Build its image, then create the site.`);
    return { profileId: rev.profileId, revision: same.latest.revision, hash12: rev.hash.slice(0, 12) };
  }
  const draft: ProfileRevision = { ...rev, revision: same ? Math.max(...same.revisions) + 1 : 1, createdAt: new Date().toISOString() };
  const problems = validateRevision(draft);
  if (problems.length) {
    throw new BaronError('Validation', `The profile in the backup is not valid: ${problems.join('; ')}`);
  }
  await d.docs.show(`Profile ${draft.name} from ${b.site}`, ['```json', JSON.stringify(draft, null, 2), '```'].join('\n'), 'markdown');
  await d.profiles.approveAndSave(target.id, draft, [
    `Saves profile ${draft.profileId} revision ${draft.revision} on ${target.name}: the exact commits ${b.site} ran (image id ${draft.hash.slice(0, 12)}).`,
    ...(draft.apps.some((x) => x.auth === 'deployKey') ? [`Private repositories need their deploy keys on ${target.name} (Applications → Set Up Deploy Key) before the build.`] : []),
  ]);
  d.prompter().info(`Profile saved on ${target.name}. Next: Build Image, New Site (apps: ${(b.installedApps ?? []).filter((x) => x !== 'frappe').join(', ') || 'none'}), then "Restore from Offsite Backup…".`);
  return { profileId: draft.profileId, revision: draft.revision, hash12: draft.hash.slice(0, 12) };
}

// ---------------------------------------------------------------- restore drill

export interface DrillReport {
  site: string;
  backup: string;
  drillSite: string;
  ok: boolean;
  steps: Array<{ step: string; ok: boolean; detail: string; seconds: number }>;
  check?: { ping: boolean; users: number; doctypes: number; tables: number; installedApps: string[] };
}

/**
 * Restore Drill…: proves a backup really restores — a temporary site (drill-….baron-drill.local) on the same server gets
 * the backup restored into it, is checked (login page, users, DocTypes, tables, apps), then deleted completely.
 * The real site is never touched. One confirmation for all steps.
 */
export async function restoreDrill(d: BackupCommandDeps, arg: unknown): Promise<DrillReport> {
  const a = A(arg);
  const server = await pickServer(d, a.serverId, 'Restore Drill — server', 'sites');
  const s = await pickSite(d, server.id, a.site, 'Restore Drill — site', (x) => !x.site.endsWith('.baron-drill.local') && x.state !== 'removed');
  const { backups } = await d.sites.backups(server.id, s.site);
  const id = a.backupId ?? required(await d.prompter().pick(backups.filter((x) => x.manifest).map((x) => ({ label: when(x.id), description: `${x.kind} · ${bytes(x.size)}`, value: x.id })), { title: `Restore Drill — which backup of ${s.site}?` }));
  const drill = `drill-${Date.now().toString(36)}.baron-drill.local`;
  const apps = s.apps.length ? s.apps.join(',') : 'none';
  const createArgs = [drill, s.hash12, s.mode, 'small', apps, d.registry()];
  const plan = await d.gate.requestPlan({
    title: `Restore drill of ${s.site} (${when(id)})`,
    summary: [
      `A temporary site ${drill} is created on ${server.name} (${s.mode}, small, image ${s.hash12}, apps: ${apps}) — about 1–1.5 GiB of memory for a few minutes.`,
      `Backup ${id} is copied to it and RESTORED there, then checked (login page, users, DocTypes, tables, applications).`,
      `Finally the temporary site is DELETED completely (containers, database, volumes, its backups). ${s.site} itself is never touched.`,
    ],
    steps: [
      { server, op: OP_H_SITE_CREATE, args: createArgs, target: `temporary site ${drill}` },
      { server, op: OP_H_BACKUP_COPY, target: `backup ${id} → ${drill}` },
      { server, op: OP_H_SITE_RESTORE, target: `temporary site ${drill}` },
      { server, op: OP_H_SITE_REMOVE, args: [drill, '1'], target: `temporary site ${drill}` },
    ],
    confirmName: s.site,
  });
  const report: DrillReport = { site: s.site, backup: id, drillSite: drill, ok: false, steps: [] };
  const out = d.output;
  out.show(true);
  out.append(`\n===== restore drill: ${s.site} ${id} on ${server.name} → ${drill} =====\n`);
  const step = async <T>(name: string, run: () => Promise<T>, detail: (r: T) => string = () => ''): Promise<T> => {
    const t0 = Date.now();
    out.append(`▶ ${name}\n`);
    try {
      const r = await run();
      report.steps.push({ step: name, ok: true, detail: detail(r), seconds: Math.round((Date.now() - t0) / 1000) });
      out.append(`  ✔ ${detail(r)}\n`);
      return r;
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      report.steps.push({ step: name, ok: false, detail: msg, seconds: Math.round((Date.now() - t0) / 1000) });
      out.append(`  ✖ ${msg}\n`);
      throw e;
    }
  };
  const poll = d.pollMs ?? 5000;
  let created = false;
  try {
    await d.prompter().progress(`Baron: restore drill of ${s.site}`, async () => {
      await step('create the temporary site', async () => {
        await d.sites.runApproved(server.id, OP_H_SITE_CREATE, createArgs, plan.approve(OP_H_SITE_CREATE, server.id, createArgs), JSON.stringify({ adminPassword: randomBytes(24).toString('base64url') }));
        created = true;
        const st = await d.sites.waitIdle(server.id, drill, 3600_000, poll);
        if (st.state !== 'ready') {
          throw new BaronError('Remote', `the temporary site is ${st.state}: ${st.message ?? ''}`);
        }
      }, () => drill);
      const copy = await step('copy the backup to it', async () => {
        const args = [s.site, id, drill];
        return String((await d.sites.runApproved(server.id, OP_H_BACKUP_COPY, args, plan.approve(OP_H_BACKUP_COPY, server.id, args))).backup);
      }, (x) => x);
      await step('restore it', async () => {
        const args = [drill, copy, '0'];
        await d.sites.runApproved(server.id, OP_H_SITE_RESTORE, args, plan.approve(OP_H_SITE_RESTORE, server.id, args));
        const st = await d.sites.waitIdle(server.id, drill, 3 * 3600_000, poll, (x) => out.append(`  … ${x}\n`));
        if (st.state !== 'ready') {
          throw new BaronError('Remote', `restore failed: ${st.message ?? st.state}`);
        }
      }, () => 'restored, migrate done, site answers');
      report.check = await step('check the restored site', () => d.sites.check(server.id, drill),
        (c) => `ping ok · ${c.users} users · ${c.doctypes} DocTypes · ${c.tables} tables · apps ${c.installedApps.join(', ')}`);
      const want = ['frappe', ...s.apps];
      const lacking = want.filter((x) => !report.check!.installedApps.includes(x));
      if (lacking.length) {
        throw new BaronError('Remote', `the restored site lacks applications: ${lacking.join(', ')}`);
      }
      report.ok = report.check.ping && report.check.users > 0 && report.check.doctypes > 0;
    });
  } catch (e) {
    if (!(e instanceof BaronError) || e.kind !== 'Cancelled') {
      out.append(`drill failed: ${e instanceof Error ? e.message : String(e)}\n`);
    }
  } finally {
    if (created) {
      await step('delete the temporary site', async () => {
        await d.sites.runApproved(server.id, OP_H_SITE_REMOVE, [drill, '1'], plan.approve(OP_H_SITE_REMOVE, server.id, [drill, '1']));
      }, () => 'containers, database, volumes and its backups removed').catch(() => undefined);
      await d.sites.list(server.id).catch(() => undefined);
    }
  }
  await d.docs.show(`Restore drill — ${s.site}`, renderDrill(server, report));
  if (report.ok) {
    d.prompter().info(`Restore drill PASSED: backup ${id} of ${s.site} restores and works.`);
  } else {
    d.prompter().warn(`Restore drill FAILED for backup ${id} of ${s.site} — see the report.`);
  }
  return report;
}

export function renderDrill(server: ServerRecord, r: DrillReport): string {
  return [
    `# Restore drill — ${r.site}`,
    '',
    `Result: **${r.ok ? 'PASSED' : 'FAILED'}** · server ${server.name} · backup \`${r.backup}\` · temporary site \`${r.drillSite}\``,
    '',
    '| Step | Result | Time | Detail |',
    '|---|---|---|---|',
    ...r.steps.map((x) => `| ${x.step} | ${x.ok ? '✔' : '✖'} | ${x.seconds} s | ${x.detail.replace(/\|/g, '/')} |`),
    '',
    r.check ? `Restored site: ${r.check.users} users, ${r.check.doctypes} DocTypes, ${r.check.tables} tables; applications ${r.check.installedApps.join(', ')}.` : '',
    '',
    'The real site was not touched. The temporary site and everything it created were deleted.',
    '',
  ].join('\n');
}
