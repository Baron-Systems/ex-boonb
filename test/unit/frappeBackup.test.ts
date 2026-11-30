import * as assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { gzipSync } from 'node:zlib';
import { BaronError } from '../../src/core/errors';
import { backupFolderProblem, frappeManifest, isBaronBackup, parseSqlRows } from '../../src/sites/frappeBackup';

const DUMP = [
  '-- MariaDB dump',
  'CREATE TABLE `tabInstalled Application` (',
  '  `name` varchar(140) NOT NULL,',
  '  `creation` datetime(6) DEFAULT NULL,',
  '  `idx` int(8) NOT NULL DEFAULT 0,',
  '  `app_name` varchar(140) DEFAULT NULL,',
  '  `app_version` varchar(140) DEFAULT NULL,',
  '  `git_branch` varchar(140) DEFAULT NULL,',
  '  PRIMARY KEY (`name`),',
  '  KEY `modified` (`modified`)',
  ') ENGINE=InnoDB;',
  'LOCK TABLES `tabInstalled Application` WRITE;',
  "INSERT INTO `tabInstalled Application` VALUES ('a1','2026-06-05 08:41:42.695987',2,'erpnext','16.20.1','version-16'),('a2',NULL,1,'frappe','16.19.0','version-16');",
  "INSERT INTO `tabInstalled Application` VALUES ('a3','2026-06-05',3,'pos_next','2.0.0','it''s \\'v16\\'');",
  'UNLOCK TABLES;',
  'CREATE TABLE `tabUser` (',
  '  `name` varchar(140) NOT NULL',
  ') ENGINE=InnoDB;',
].join('\n');

function folder(files: Record<string, Buffer | string>): string {
  const d = mkdtempSync(path.join(tmpdir(), 'baron-fb-'));
  for (const [n, c] of Object.entries(files)) {
    writeFileSync(path.join(d, n), c);
  }
  return d;
}

suite('1.1.2: Upload Backup accepts a plain Frappe backup', () => {
  const S = 'brothersmall_example_com';
  let dirs: string[] = [];
  teardown(() => {
    dirs.forEach((d) => rmSync(d, { recursive: true, force: true }));
    dirs = [];
  });

  test('SQL tuples: quotes, doubled quotes, backslash escapes, NULL, numbers', () => {
    assert.deepEqual(parseSqlRows("('a','it''s',NULL,3),('b\\'c','x,y)',0)"), [['a', "it's", '', '3'], ["b'c", 'x,y)', '0']]);
  });

  test('the manifest: newest set of files, checksums, applications and versions from the dump; the folder is not changed', async () => {
    const db = gzipSync(DUMP);
    const d = folder({
      [`20260711_000042-${S}-database.sql.gz`]: db,
      [`20260711_000042-${S}-files.tar`]: 'public',
      [`20260711_000042-${S}-private-files.tar`]: 'private',
      [`20260711_000042-${S}-site_config_backup.json`]: '{"encryption_key": "k"}',
      [`20260601_000000-${S}-database.sql.gz`]: gzipSync('old'),
      'notes.txt': 'ignored',
    });
    dirs.push(d);
    const before = readdirSync(d).sort();
    assert.equal(isBaronBackup(d), false);
    assert.equal(backupFolderProblem(d), undefined);
    const m = await frappeManifest(d);
    assert.equal(m.site, S);
    assert.equal(m.kind, 'uploaded');
    assert.equal(m.createdAt, '2026-07-11T00:00:42Z');
    assert.deepEqual(m.versions, { erpnext: '16.20.1', frappe: '16.19.0', pos_next: '2.0.0' });
    assert.deepEqual(m.installedApps, ['frappe', 'erpnext', 'pos_next']);
    assert.deepEqual(m.files.map((f) => f.name), [
      `20260711_000042-${S}-database.sql.gz`, `20260711_000042-${S}-files.tar`,
      `20260711_000042-${S}-private-files.tar`, `20260711_000042-${S}-site_config_backup.json`,
    ], 'only the newest backup; other files ignored');
    assert.equal(m.files[0].size, db.length);
    assert.equal(m.files[0].sha256, createHash('sha256').update(db).digest('hex'));
    assert.deepEqual(readdirSync(d).sort(), before, 'no manifest.json (or anything else) written into the folder');
  });

  test('newer mariadb-dump: INSERT INTO … VALUES, then one row per line', async () => {
    const dump = DUMP.replace(
      /INSERT INTO `tabInstalled Application` VALUES \('a1'.*\n.*\n/,
      "INSERT INTO `tabInstalled Application` VALUES\n('a2',NULL,1,'frappe','16.23.0','HEAD'),\n('a1','2026-11-30',2,'erpnext','16.20.1','v16;x)');\n",
    );
    assert.match(dump, /VALUES\n\('a2'/);
    const d = folder({ [`20261130_174220-${S}-database.sql.gz`]: gzipSync(dump) });
    dirs.push(d);
    assert.deepEqual((await frappeManifest(d)).versions, { frappe: '16.23.0', erpnext: '16.20.1' });
  });

  test('refused with a clear reason: empty folder, no dump, a dump without the applications table', async () => {
    const empty = folder({ 'x.txt': '' });
    const noTable = folder({ [`20260711_000042-${S}-database.sql.gz`]: gzipSync('CREATE TABLE `tabUser` (\n  `name` varchar(1)\n);\n') });
    const notGz = folder({ [`20260711_000042-${S}-database.sql.gz`]: 'plain text' });
    dirs.push(empty, noTable, notGz);
    assert.match(backupFolderProblem(empty)!, /Neither a Baron backup/);
    assert.match(backupFolderProblem(path.join(empty, 'nope'))!, /not found/);
    await assert.rejects(frappeManifest(empty), BaronError);
    await assert.rejects(frappeManifest(noTable), /no list of installed applications/);
    await assert.rejects(frappeManifest(notGz), /could not be read/);
  });

  test('a Baron backup (manifest.json) is used as it is', () => {
    const d = folder({ 'manifest.json': '{}' });
    dirs.push(d);
    assert.equal(isBaronBackup(d), true);
    assert.equal(backupFolderProblem(d), undefined);
    assert.equal(readFileSync(path.join(d, 'manifest.json'), 'utf8'), '{}');
  });
});
