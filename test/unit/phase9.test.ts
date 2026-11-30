import * as assert from 'node:assert/strict';
import { knownHostsLine, newVaultKey, offsiteProblem, parseVaultKey, VAULT_KEY_RE, vaultKeyText, vaultLabel } from '../../src/backup/model';
import { VaultService } from '../../src/backup/VaultService';
import { bulkUpdate } from '../../src/commands/maintCommands';
import { restoreDrill } from '../../src/commands/backupCommands';
import { BaronError } from '../../src/core/errors';
import { DEFAULT_ALERTS, evaluateAlerts, MonitorSnapshot, vaultAlerts } from '../../src/monitor/model';
import { Approval } from '../../src/ops/approval';
import {
  CATALOG, checkArgs, helperArgv, OP_H_BACKUP_COPY, OP_H_OFFSITE_CONFIG, OP_H_OFFSITE_KEY, OP_H_OFFSITE_PUSH, OP_H_SITE_APP_UNINSTALL, OP_H_SITE_CREATE,
  OP_H_SITE_MAINT, OP_H_SITE_REMOVE, OP_H_SITE_RESTORE, OP_H_VAULT_AUTHORIZE, OP_H_VAULT_DELETE, OP_H_VAULT_READ,
} from '../../src/ops/catalog';
import { PlanApproval, SafetyGate } from '../../src/ops/safety';
import { CENTER_COMMANDS, renderCenterBody } from '../../src/ui/webview/backupCenterHtml';
import type { ServerRecord } from '../../src/core/model/server';
import type { SiteRecord } from '../../src/sites/model';

const NOW = Date.parse('2026-11-26T12:00:00Z');
const PUB = 'AAAAC3NzaC1lZDI1NTE5AAAAI' + 'A'.repeat(43);
const SID = '6f1c2c0e-3d7a-4b4e-9a51-0d6c1e2f3a4b';

function server(id: string, over: Partial<ServerRecord> = {}): ServerRecord {
  return {
    id, name: id, host: `${id}.example.net`, port: 22, username: 'baron', useAgent: true, environment: 'test', testTarget: true, tags: [], status: 'verified',
    hostKey: { algorithm: 'ssh-ed25519', publicKey: 'AAAAC3NzaC1lZDI1NTE5AAAAIKey', sha256: 'SHA256:x', method: 'manual', verifiedAt: '2026-11-26T00:00:00Z' },
    createdAt: '', updatedAt: '', ...over,
  };
}

function site(name: string, over: Partial<SiteRecord> = {}): SiteRecord {
  return { site: name, slug: name.replace(/\./g, '-'), project: 'p', image: 'baron/frappe:aaaaaaaaaaaa', hash12: 'aaaaaaaaaaaa', mode: 'economy', tier: 'small', apps: ['erpnext'], subnet: '', port: 1, state: 'ready', ...over };
}

/** A prompter that accepts everything (confirm → yes, typed confirmation → the expected name, picks → first item). */
function prompter(log: string[] = []) {
  return {
    confirm: async (m: string, detail: string) => (log.push(`confirm ${m}\n${detail}`), true),
    input: async (o: { validate?: (v: string) => string | undefined; prompt: string }) => {
      log.push(`input ${o.prompt}`);
      const m = /Type "([^"]+)"/.exec(o.prompt);
      return m ? m[1] : 'x';
    },
    pick: async <T>(items: Array<{ value: T }>) => items[0]?.value,
    pickMany: async <T>(items: Array<{ value: T }>) => items.map((i) => i.value),
    info: (m: string) => log.push(`info ${m}`),
    warn: (m: string) => log.push(`warn ${m}`),
    progress: async <T>(_t: string, task: (tok: { isCancellationRequested: boolean; onCancellationRequested: () => void }) => Promise<T>) => task({ isCancellationRequested: false, onCancellationRequested: () => undefined }),
  };
}

function gate(log: string[] = []) {
  const audit: Array<{ op: string; outcome: string }> = [];
  const g = new SafetyGate(() => prompter(log) as never, { append: async (e: { op: string; outcome: string }) => void audit.push(e) } as never, { info: () => undefined } as never);
  return { g, audit };
}

suite('9: backup model', () => {
  test('backup key: 32 random bytes base64url, saved form round-trips, anything else is refused', () => {
    const k = newVaultKey();
    assert.match(k, VAULT_KEY_RE);
    assert.notEqual(k, newVaultKey());
    const text = vaultKeyText(server('home vault'), k);
    assert.match(text, /^BARON-BACKUP-KEY-1:home_vault:/);
    assert.equal(parseVaultKey(text), k);
    assert.equal(parseVaultKey(`  ${k} `), k);
    for (const bad of ['', 'x'.repeat(42), `${k}=`, 'BARON-BACKUP-KEY-1:v:short', `${k};id`]) {
      assert.equal(parseVaultKey(bad), undefined, bad);
    }
  });

  test('labels follow the helper grammar; known_hosts comes from the VERIFIED host key only', () => {
    assert.equal(vaultLabel('Home Vault (Berlin)'), 'Home-Vault-Berlin-');
    assert.equal(vaultLabel('___'), 'server');
    assert.match(vaultLabel('x'.repeat(100)), /^x{64}$/);
    const v = server('vault');
    assert.equal(knownHostsLine(v, 'backup.example.net', 22), 'backup.example.net ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey');
    assert.equal(knownHostsLine(v, '10.0.0.5', 2222), '[10.0.0.5]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey');
    assert.equal(knownHostsLine(server('v', { hostKey: undefined }), 'h', 22), undefined);
  });

  test('offsite problems: a failure newer than the last copy, or a stale copy with pending backups', () => {
    const base = { site: 's.example.com', sent: [], pending: [] as string[], lastError: null, lastSent: { id: 'b', at: '2026-11-26T02:00:00Z' } };
    assert.equal(offsiteProblem(base, NOW), undefined);
    assert.match(offsiteProblem({ ...base, lastError: { at: '2026-11-26T03:00:00Z', message: 'refused' } }, NOW)!, /FAILED: refused/);
    assert.equal(offsiteProblem({ ...base, lastError: { at: '2026-11-25T03:00:00Z', message: 'old' } }, NOW), undefined, 'an older failure was resolved');
    assert.match(offsiteProblem({ ...base, pending: ['x'], lastSent: { id: 'b', at: '2026-11-23T00:00:00Z' } }, NOW)!, /84 h old \(1 not sent\)/);
    assert.match(offsiteProblem({ ...base, pending: ['x'], lastSent: null }, NOW)!, /no offsite copy yet \(1 waiting/, '1.1.3: nothing ever sent is not "protected"');
  });
});

suite('9: catalog', () => {
  test('new operations: validated arguments, risk levels, secrets only on stdin', () => {
    for (const id of ['helper.vault-receive', 'helper.offsite-run']) {
      assert.equal(CATALOG.has(id), false, `${id} is internal (not callable from the extension)`);
    }
    assert.equal(OP_H_VAULT_DELETE.risk, 'destructive');
    assert.equal(OP_H_SITE_APP_UNINSTALL.risk, 'destructive');
    assert.equal(OP_H_SITE_MAINT.risk, 'change');
    assert.equal(OP_H_OFFSITE_CONFIG.helper!.secretStdin, true);
    assert.equal(checkArgs(OP_H_VAULT_AUTHORIZE, [SID, 'erp-server', PUB]), undefined);
    assert.ok(checkArgs(OP_H_VAULT_AUTHORIZE, [SID, 'erp server', PUB]));
    assert.ok(checkArgs(OP_H_VAULT_AUTHORIZE, [SID, 'erp', `${PUB} root@x`]));
    assert.ok(checkArgs(OP_H_VAULT_READ, [SID, 'erp.example.com', '20261126-020000-scheduled', 'manifest.json']), 'plain files are never on the vault');
    assert.equal(checkArgs(OP_H_VAULT_READ, [SID, 'erp.example.com', '20261126-020000-scheduled', 'manifest.json.gpg']), undefined);
    assert.ok(checkArgs(OP_H_VAULT_READ, [SID, 'erp.example.com', '20261126-020000-scheduled', '../meta.json']));
    assert.ok(checkArgs(OP_H_SITE_MAINT, ['erp.example.com', 'drop-database']));
    assert.ok(checkArgs(OP_H_OFFSITE_CONFIG, ['h;id', '22', 'v']));
    assert.deepEqual(helperArgv(OP_H_OFFSITE_PUSH.helper!, ['all', '']), ['all']);
    assert.deepEqual(helperArgv(OP_H_OFFSITE_PUSH.helper!, ['erp.example.com', '20261126-020000-pre-maint']), ['erp.example.com', '--backup', '20261126-020000-pre-maint']);
    assert.ok(checkArgs(OP_H_OFFSITE_PUSH, ['allx', '']));
    assert.equal(checkArgs(OP_H_BACKUP_COPY, ['erp.example.com', '20261126-020000-manual', 'drill-abc.baron-drill.local']), undefined);
    assert.doesNotMatch(OP_H_OFFSITE_CONFIG.display(['h', '22', 'v']), /passphrase":|BARON-BACKUP/);
  });
});

suite('9: plan approval', () => {
  const vm = server('vm');
  test('one confirmation; each declared step once, with its exact arguments; nothing else', async () => {
    const log: string[] = [];
    const { g, audit } = gate(log);
    const plan = await g.requestPlan({
      title: 'Drill', summary: ['s'], confirmName: 'erp.example.com',
      steps: [
        { server: vm, op: OP_H_SITE_CREATE, args: ['a.example.com', 'aaaaaaaaaaaa', 'economy', 'small', 'none', 'docker.io/library'], target: 't' },
        { server: vm, op: OP_H_BACKUP_COPY, target: 'copy' },
        { server: vm, op: OP_H_SITE_REMOVE, args: ['a.example.com', '1'], target: 'remove' },
      ],
    });
    assert.equal(log.filter((l) => l.startsWith('confirm')).length, 1);
    assert.ok(log.some((l) => l.startsWith('input') && /Type "erp\.example\.com"/.test(l)), 'a destructive step needs the typed name');
    assert.deepEqual(audit.map((e) => `${e.op}:${e.outcome}`), ['helper.site-create:approved', 'helper.backup-copy:approved', 'helper.site-remove:approved']);
    assert.ok(plan.approve(OP_H_BACKUP_COPY, 'vm', ['erp.example.com', '20261126-020000-manual', 'a.example.com']) instanceof Approval, 'open arguments accepted');
    assert.throws(() => plan.approve(OP_H_BACKUP_COPY, 'vm', ['erp.example.com', '20261126-020000-manual', 'a.example.com']), /not a step/, 'single use');
    assert.throws(() => plan.approve(OP_H_SITE_REMOVE, 'vm', ['erp.example.com', '1']), /not a step/, 'fixed arguments must match');
    assert.throws(() => plan.approve(OP_H_SITE_REMOVE, 'other', ['a.example.com', '1']), /not a step/, 'other server');
    assert.throws(() => plan.approve(OP_H_SITE_RESTORE, 'vm', ['a.example.com', 'x', '0']), /not a step/, 'undeclared operation');
    assert.ok(plan.approve(OP_H_SITE_REMOVE, 'vm', ['a.example.com', '1']));
  });

  test('read steps, an empty plan and an expired plan are refused; declining stops before anything runs', async () => {
    const { g } = gate();
    await assert.rejects(g.requestPlan({ title: 't', summary: [], confirmName: 'x', steps: [] }), /empty plan/);
    const expired = new PlanApproval('t', [{ server: vm, op: OP_H_OFFSITE_KEY, args: [], target: 'k' }], Date.now() - 1);
    assert.throws(() => expired.approve(OP_H_OFFSITE_KEY, 'vm', []), /expired/);
    const no = new SafetyGate(() => ({ ...prompter(), confirm: async () => false }) as never, { append: async () => undefined } as never, { info: () => undefined } as never);
    await assert.rejects(no.requestPlan({ title: 't', summary: [], confirmName: 'x', steps: [{ server: vm, op: OP_H_OFFSITE_KEY, args: [], target: 'k' }] }), (e: BaronError) => e.kind === 'Cancelled');
  });
});

suite('9: VaultService.enable', () => {
  function fixture(over: { role?: 'backup'; key?: string | null } = {}) {
    const site = server('site1');
    const vault = server('vault1', { role: over.role === undefined ? 'backup' : over.role });
    const calls: Array<{ server: string; op: string; args: readonly string[]; stdin?: string }> = [];
    const { g } = gate();
    const store = { require: (id: string) => (id === 'site1' ? site : vault), list: () => [site, vault] };
    const replies: Record<string, object> = {
      'helper.offsite-key': { ok: true, serverId: SID, pub: PUB },
      'helper.vault-authorize': { ok: true, authorized: true },
      'helper.offsite-config': { ok: true, configured: true, ping: { ok: true, free: 5e10 } },
      'helper.offsite-status': { ok: true, serverId: SID, configured: true, sites: [] },
      'helper.vault-status': { ok: true, prepared: true, servers: [] },
    };
    const connections = { run: async (_id: string, op: { id: string }) => ({ code: 0, stdout: JSON.stringify(replies[op.id] ?? { ok: true }), stderr: '' }) };
    const helper = {
      assertCanManage: async () => undefined,
      runChange: async (id: string, op: { id: string }, args: readonly string[], a: Approval, opts: { secretStdin?: string }) => {
        assert.ok(a instanceof Approval);
        calls.push({ server: id, op: op.id, args, ...(opts.secretStdin ? { stdin: opts.secretStdin } : {}) });
        return { code: 0, stdout: JSON.stringify(replies[op.id] ?? { ok: true }), stderr: '' };
      },
    };
    const key = over.key === undefined ? 'k'.repeat(43) : over.key;
    const secrets = { get: async () => key ?? undefined, set: async () => undefined };
    const v = new VaultService(store as never, connections as never, g, helper as never, secrets as never, { info: () => undefined } as never);
    return { v, calls };
  }

  test('key on the site server → authorized (receive only) on the vault → pinned host key + encryption key on stdin', async () => {
    const { v, calls } = fixture();
    const ping = await v.enable('site1', 'vault1', 'backup.lan', 2222);
    assert.equal(ping.ok, true);
    assert.deepEqual(calls.map((c) => `${c.server}:${c.op}`), ['site1:helper.offsite-key', 'vault1:helper.vault-authorize', 'site1:helper.offsite-config']);
    assert.deepEqual(calls[1].args, [SID, 'site1', PUB]);
    assert.deepEqual(calls[2].args, ['backup.lan', '2222', 'vault1']);
    assert.deepEqual(JSON.parse(calls[2].stdin!), { knownHosts: '[backup.lan]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey', passphrase: 'k'.repeat(43) });
    assert.ok(!calls.some((c) => c.server === 'vault1' && JSON.stringify(c).includes('k'.repeat(43))), 'the backup server never receives the key');
  });

  test('refused without a prepared backup server or without the key on this computer', async () => {
    const noRole = fixture();
    (noRole.v as unknown as { store: { require: (id: string) => ServerRecord } }).store.require = (id) => server(id);
    await assert.rejects(noRole.v.enable('site1', 'vault1', 'h', 22), /not prepared as a backup server/);
    await assert.rejects(fixture({ key: null }).v.enable('site1', 'vault1', 'h', 22), /backup key .* is not on this computer/);
  });
});

/** A fake SiteService for the drill and the bulk update: records the order of operations. */
function fakeSites(o: { failRestore?: boolean; failUpdateOf?: string } = {}) {
  const order: string[] = [];
  const states = new Map<string, string>();
  const sites = {
    list: async () => [site('erp.example.com'), site('shop.example.com', { hash12: 'aaaaaaaaaaaa' })],
    backups: async () => ({ schedule: null, last: null, lastError: null, backups: [{ id: '20261126-020000-scheduled', kind: 'scheduled', createdAt: null, image: null, versions: null, size: 10, files: [], manifest: true }] }),
    runApproved: async (_s: string, op: { id: string }, args: string[], a: Approval) => {
      assert.ok(a instanceof Approval);
      order.push(`${op.id} ${args.join(' ')}`);
      if (op.id === 'helper.site-restore') {
        states.set(args[0], o.failRestore ? 'update-failed' : 'ready');
      }
      if (op.id === 'helper.site-update') {
        states.set(args[0], o.failUpdateOf === args[0] ? 'update-failed' : 'ready');
      }
      return op.id === 'helper.backup-copy' ? { ok: true, backup: '20261126-120000-uploaded' } : { ok: true, state: 'queued' };
    },
    waitIdle: async (_s: string, name: string) => site(name, { state: (states.get(name) ?? 'ready') as never, message: 'm' }),
    check: async () => (order.push('check'), { ping: true, users: 3, doctypes: 900, tables: 950, installedApps: ['frappe', 'erpnext'], maintenance: false, scheduler: true }),
  };
  return { sites, order };
}

suite('9: restore drill', () => {
  const deps = (sites: object) => {
    const { g } = gate();
    return {
      servers: { list: () => [server('vm')], require: () => server('vm') }, sites, vault: {}, profiles: {}, gate: g,
      docs: { show: async () => undefined }, prompter: () => prompter(), output: { append: () => undefined, show: () => undefined }, registry: () => 'docker.io/library',
      localBackupDir: () => '/tmp', pollMs: 1,
    } as never;
  };

  test('create → copy → restore → check → delete; the real site is never an argument of a change', async () => {
    const { sites, order } = fakeSites();
    const r = await restoreDrill(deps(sites), { serverId: 'vm', site: 'erp.example.com', backupId: '20261126-020000-scheduled' });
    assert.equal(r.ok, true);
    assert.match(r.drillSite, /^drill-[a-z0-9]+\.baron-drill\.local$/);
    assert.deepEqual(order.map((x) => x.split(' ')[0]), ['helper.site-create', 'helper.backup-copy', 'helper.site-restore', 'check', 'helper.site-remove']);
    assert.ok(order[0].includes(`${r.drillSite} aaaaaaaaaaaa economy small erpnext`));
    assert.equal(order[4], `helper.site-remove ${r.drillSite} 1`);
    assert.ok(order.filter((x) => x.startsWith('helper.site-restore') || x.startsWith('helper.site-remove')).every((x) => !x.includes(' erp.example.com ')));
  });

  test('a failed restore still deletes the temporary site and reports FAILED', async () => {
    const { sites, order } = fakeSites({ failRestore: true });
    const r = await restoreDrill(deps(sites), { serverId: 'vm', site: 'erp.example.com', backupId: '20261126-020000-scheduled' });
    assert.equal(r.ok, false);
    assert.equal(order.at(-1)?.split(' ')[0], 'helper.site-remove');
    assert.ok(!order.includes('check'));
    assert.match(r.steps.find((s) => !s.ok)!.detail, /restore failed/);
  });
});

suite('9: bulk update', () => {
  test('one site after another; the first failure stops the run and the rest is not started', async () => {
    const { sites, order } = fakeSites({ failUpdateOf: 'erp.example.com' });
    const latest = { revision: 2, name: 'erp', hash: 'b'.repeat(64) };
    const { g } = gate();
    const d = {
      servers: { list: () => [server('vm')], require: () => server('vm') }, sites, gate: g, docs: { show: async () => undefined }, prompter: () => prompter(),
      output: { append: () => undefined, show: () => undefined }, pollMs: 1, buildImage: async () => undefined,
      profiles: { list: async () => [{ id: 'p-erp', revisions: [1, 2], latest }], read: async () => ({ revision: 1, name: 'erp', hash: 'a'.repeat(64) }) },
      build: { status: async () => ({ state: 'done' }) },
    };
    const r = await bulkUpdate(d as never, { serverIds: ['vm'], profileId: 'p-erp' });
    assert.deepEqual(r.results.map((x) => `${x.site}:${x.result}`), ['erp.example.com:failed', 'shop.example.com:not started']);
    assert.deepEqual(order, [`helper.site-update erp.example.com bbbbbbbbbbbb 0`]);
  });
});

suite('9: alerts and Backup Center', () => {
  const snap = (offsite: MonitorSnapshot['sites'][number]['offsite']): MonitorSnapshot => ({
    at: '2026-11-26T12:00:00Z',
    host: { cpuPercent: 1, cpus: 1, load: [0, 0, 0], uptime: 1, memTotal: 100, memAvailable: 90, swapTotal: 0, swapFree: 0, disks: [] },
    containers: [],
    sites: [{ site: 'erp.example.com', state: 'ready', mode: 'economy', tier: 'small', domain: null, lastBackup: null, lastBackupError: null, backupSchedule: null, newestBackup: null, createdAt: '2026-11-20T00:00:00Z', offsite }],
  });
  test('offsite failure / stale copy alerts; backup server disk', () => {
    assert.deepEqual(evaluateAlerts(snap({ lastSent: { id: 'b', at: '2026-11-26T02:00:00Z' }, lastError: null, pending: 0 }), DEFAULT_ALERTS, NOW), []);
    assert.match(evaluateAlerts(snap({ lastSent: null, lastError: { at: '2026-11-26T02:00:00Z', message: 'refused' }, pending: 1 }), DEFAULT_ALERTS, NOW)[0].message, /offsite upload FAILED — refused/);
    assert.match(evaluateAlerts(snap({ lastSent: { id: 'b', at: '2026-11-23T00:00:00Z' }, lastError: null, pending: 2 }), DEFAULT_ALERTS, NOW)[0].key, /^offsite-old:/);
    assert.deepEqual(vaultAlerts({ free: 50, total: 100 }, DEFAULT_ALERTS), []);
    assert.equal(vaultAlerts({ free: 4, total: 100 }, DEFAULT_ALERTS)[0].level, 'error');
  });

  test('the Backup Center escapes names, offers only whitelisted commands and flags unprotected sites', () => {
    const html = renderCenterBody({
      generatedAt: '2026-11-26T12:00:00Z',
      servers: [{ id: 's1', name: '<img src=x onerror=alert(1)>', sites: [{ s: site('erp.example.com'), backups: { schedule: null, last: null, lastError: null, backups: [] } }], offsite: { serverId: SID, configured: false, sites: [] } }],
      vaults: [{ id: 'v1', name: 'vault', hasKey: false, status: { prepared: true, free: 10, total: 100, retention: { daily: 30, monthly: 12 }, servers: [] }, copies: [] }],
    }, NOW);
    assert.doesNotMatch(html, /<img src=x/);
    assert.match(html, /&lt;img/);
    for (const m of html.matchAll(/data-cmd="([^"]+)"/g)) {
      assert.ok((CENTER_COMMANDS as readonly string[]).includes(m[1]), m[1]);
    }
    assert.match(html, /no daily schedule/);
    assert.match(html, /no offsite copy/);
    assert.match(html, /backup key is not on this computer/);
    assert.match(html, /90% used/);
  });
});
