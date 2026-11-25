import * as assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { promises as fs, mkdtempSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { renderBackups } from '../../src/commands/siteCommands';
import { HELPER_SOURCE } from '../../src/helper/helperSource.generated';
import { CATALOG, checkArgs, helperArgv, OP_H_BACKUP_READ, OP_H_BACKUP_SCHEDULE, OP_H_BACKUP_UPLOAD, OP_H_SITE_RESTORE, OP_H_SITE_UPDATE } from '../../src/ops/catalog';
import { BackupInfo } from '../../src/sites/model';
import { SiteService } from '../../src/sites/SiteService';

const SITE = 'erp.example.com';
const BID = '20261126-020000-scheduled';
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');

suite('7: backup operations', () => {
  test('validation; only backup-upload takes data on stdin; restore/update carry the version-label flag', () => {
    assert.equal(checkArgs(OP_H_SITE_RESTORE, [SITE, BID, '0']), undefined);
    for (const bad of ['20261126-020000-other', '../x', '2026-11-26', '20261126-020000-manual;id']) {
      assert.ok(checkArgs(OP_H_SITE_RESTORE, [SITE, bad, '0']), bad);
    }
    assert.ok(checkArgs(OP_H_BACKUP_READ, [SITE, BID, '../../etc/passwd']));
    assert.equal(checkArgs(OP_H_BACKUP_READ, [SITE, BID, '20261126_020000-erp_example_com-database.sql.gz']), undefined);
    assert.equal(checkArgs(OP_H_BACKUP_SCHEDULE, [SITE, '02', '7', '4']), undefined);
    assert.ok(checkArgs(OP_H_BACKUP_SCHEDULE, [SITE, '24', '7', '4']));
    assert.deepEqual([...CATALOG.values()].filter((o) => o.helper?.dataStdin).map((o) => o.id), ['helper.backup-upload']);
    assert.equal(OP_H_SITE_RESTORE.risk, 'destructive');
    assert.deepEqual(helperArgv(OP_H_SITE_RESTORE.helper!, [SITE, BID, '1']), [SITE, BID, '--allow-version-label']);
    assert.deepEqual(helperArgv(OP_H_SITE_UPDATE.helper!, [SITE, 'ab12cd34ef56', '0']), [SITE, 'ab12cd34ef56']);
    assert.equal(OP_H_BACKUP_UPLOAD.risk, 'read', 'staging only; the approved step is backup-upload-finish');
  });

  test('helper: retention deletes scheduled backups only; restore imports as the site; label override is frappe-only', () => {
    assert.match(HELPER_SOURCE, /sched = \[b for b in _list_backups\(doc\) if b\["kind"\] == "scheduled"\]/);
    assert.match(HELPER_SOURCE, /if allow_label and all\(a == "frappe" for a, _, _ in newer\)/);
    const ri = /def _restore_into[\s\S]*?\ndef _version_problem/.exec(HELPER_SOURCE)![0];
    assert.match(ri, /"mariadb", "-u" \+ db_user, db_name\]/);
    assert.match(ri, /--transform/, 'files of another site name land in this site');
    assert.match(HELPER_SOURCE, /OnCalendar=\*-\*-\* \{hour\}:00:00/);
    assert.match(HELPER_SOURCE, /Persistent=true/);
  });

  test('backup list rendering', () => {
    const b: BackupInfo = { id: BID, kind: 'scheduled', createdAt: 'x', image: 'ab', versions: { frappe: '16.23.0' }, size: 5 * 1024 ** 2, files: [], manifest: true };
    const md = renderBackups(SITE, { schedule: { hour: '02', keepDaily: 7, keepWeekly: 4 }, backups: [b] });
    assert.match(md, /daily at 02:00/);
    assert.match(md, /\| `20261126-020000-scheduled` \| scheduled \| 5 MiB \| frappe 16\.23\.0 \|/);
  });
});

suite('7: SiteService download / upload', () => {
  const db = Buffer.from('gzip-bytes-'.repeat(5000));
  const manifest = { schema: 1, site: SITE, kind: 'manual', createdAt: 'x', image: 'ab', versions: {}, files: [{ name: '20261126_020000-erp_example_com-database.sql.gz', size: db.length, sha256: sha(db) }] };
  const b: BackupInfo = { id: BID, kind: 'scheduled', createdAt: 'x', image: 'ab', versions: {}, size: db.length, files: [manifest.files[0].name], manifest: true };
  const svc = (content: Record<string, Buffer>, calls: Array<{ op: string; args: readonly string[]; stdinData?: string }> = []) => new SiteService(
    { require: () => ({ id: 's1', name: 'vm' }) } as never,
    {
      run: async (_s: string, op: { id: string }, args: string[], opts: { onStdout?: (c: string) => void; stdinData?: string }) => {
        calls.push({ op: op.id, args, stdinData: opts.stdinData });
        if (op.id === 'helper.backup-read') {
          const b64 = content[args[2]].toString('base64').replace(/(.{76})/g, '$1\n') + '\n';
          for (let i = 0; i < b64.length; i += 37) {
            opts.onStdout!(b64.slice(i, i + 37)); // split in the middle of lines
          }
        }
        return { code: 0, stdout: '{"ok":true}', stderr: '' };
      },
    } as never,
    { request: async () => ({ id: 'a' }), record: async () => undefined } as never,
    { assertCanManage: async () => undefined, runChange: async (_s: string, op: { id: string }, args: string[]) => (calls.push({ op: op.id, args }), { code: 0, stdout: '{"ok":true,"backup":"20261126-030000-uploaded"}', stderr: '' }) } as never,
    { info: () => undefined } as never,
  );

  test('download decodes a base64 stream split anywhere and checks every file against the manifest', async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'baron-dl-'));
    await svc({ 'manifest.json': Buffer.from(JSON.stringify(manifest)), [manifest.files[0].name]: db }).download('s1', SITE, b, dir);
    assert.deepEqual(await fs.readFile(path.join(dir, manifest.files[0].name)), db);
    const dir2 = mkdtempSync(path.join(os.tmpdir(), 'baron-dl-'));
    const bad = Buffer.from(db);
    bad[3] = 0x58;
    await assert.rejects(svc({ 'manifest.json': Buffer.from(JSON.stringify(manifest)), [manifest.files[0].name]: bad }).download('s1', SITE, b, dir2), /does not match its checksum/);
  });

  test('upload sends the manifest and files in ordered chunks (stdin data), then one approved finish', async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'baron-ul-'));
    await fs.writeFile(path.join(dir, 'manifest.json'), JSON.stringify(manifest));
    await fs.writeFile(path.join(dir, manifest.files[0].name), db);
    const calls: Array<{ op: string; args: readonly string[]; stdinData?: string }> = [];
    const id = await svc({}, calls).upload('s1', SITE, dir);
    assert.equal(id, '20261126-030000-uploaded');
    const ups = calls.filter((c) => c.op === 'helper.backup-upload');
    assert.deepEqual(ups.map((c) => [c.args[2], c.args[3]]), [['manifest.json', '0'], [manifest.files[0].name, '0']]);
    assert.deepEqual(Buffer.from(ups[1].stdinData!, 'base64'), db);
    assert.equal(new Set(ups.map((c) => c.args[1])).size, 1, 'one upload id');
    assert.equal(calls.at(-1)?.op, 'helper.backup-upload-finish');
  });
});
