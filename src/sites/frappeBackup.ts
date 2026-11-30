import { createHash } from 'node:crypto';
import { createReadStream, existsSync, readdirSync } from 'node:fs';
import { promises as fs } from 'node:fs';
import * as path from 'node:path';
import { createInterface } from 'node:readline';
import { createGunzip } from 'node:zlib';
import { BaronError } from '../core/errors';
import type { BackupManifest } from './model';

/**
 * 1.1.2: a plain Frappe backup (`bench backup --with-files`, or a download from another server) is the same set of files
 * Baron keeps, without Baron's manifest.json. The manifest is built here, in memory — the folder is only read.
 */
const FRAPPE_FILE = /^(\d{8}_\d{6})-[a-z0-9_-]{1,80}-(database\.sql\.gz|files\.tar|private-files\.tar|site_config_backup\.json)$/;

export function isBaronBackup(dir: string): boolean {
  return existsSync(path.join(dir, 'manifest.json'));
}

/** Undefined when the folder holds a Baron or a Frappe backup; otherwise why not. */
export function backupFolderProblem(dir: string): string | undefined {
  if (!dir.trim() || !existsSync(dir)) {
    return 'Folder not found.';
  }
  if (isBaronBackup(dir)) {
    return undefined;
  }
  try {
    return readdirSync(dir).some((f) => /-database\.sql\.gz$/.test(f) && FRAPPE_FILE.test(f))
      ? undefined
      : 'Neither a Baron backup (manifest.json) nor a Frappe backup (…-database.sql.gz) in this folder.';
  } catch {
    return 'This is not a readable folder.';
  }
}

async function sha256(file: string): Promise<string> {
  const h = createHash('sha256');
  for await (const chunk of createReadStream(file)) {
    h.update(chunk as Buffer);
  }
  return h.digest('hex');
}

/** The values of one SQL tuple list `('a','b',0),(…)` → rows of strings (NULL → ''). Handles '' and backslash escapes. */
export function parseSqlRows(values: string): string[][] {
  const rows: string[][] = [];
  let row: string[] | undefined;
  let i = 0;
  while (i < values.length) {
    const c = values[i];
    if (c === '(' && !row) {
      row = [];
      i++;
    } else if (c === ')' && row) {
      rows.push(row);
      row = undefined;
      i++;
    } else if (c === "'" && row) {
      let v = '';
      i++;
      while (i < values.length) {
        const d = values[i];
        if (d === '\\' && i + 1 < values.length) {
          v += values[i + 1];
          i += 2;
        } else if (d === "'" && values[i + 1] === "'") {
          v += "'";
          i += 2;
        } else if (d === "'") {
          i++;
          break;
        } else {
          v += d;
          i++;
        }
      }
      row.push(v);
    } else if (row && /[^,\s]/.test(c)) {
      let v = '';
      while (i < values.length && values[i] !== ',' && values[i] !== ')') {
        v += values[i++];
      }
      row.push(v.trim() === 'NULL' ? '' : v.trim());
    } else {
      i++;
    }
  }
  return rows;
}

/** frappe and every installed application with its version, read from `tabInstalled Application` in the dump. */
export async function installedAppsOf(dumpGz: string): Promise<Record<string, string>> {
  const raw = createReadStream(dumpGz);
  const input = raw.pipe(createGunzip());
  const rl = createInterface({ input, crlfDelay: Infinity });
  let columns: string[] = [];
  let inCreate = false;
  let stmt: string | undefined; // an INSERT of the table, collected until its ';' (one line, or one row per line)
  let seen = false;
  const out: Record<string, string> = {};
  const take = (sql: string) => {
    const cols = /^INSERT INTO `[^`]+` \(([^)]*)\) VALUES/.exec(sql)?.[1]?.split(',').map((x) => x.trim().replace(/`/g, '')) ?? columns;
    const ai = cols.indexOf('app_name');
    const vi = cols.indexOf('app_version');
    if (ai < 0 || vi < 0) {
      return;
    }
    for (const r of parseSqlRows(sql.slice(sql.indexOf('VALUES') + 6))) {
      if (r[ai]) {
        out[r[ai]] = r[vi];
      }
    }
  };
  for await (const line of rl) {
    if (stmt === undefined && line.startsWith('INSERT INTO `tabInstalled Application`')) {
      stmt = '';
    }
    if (stmt !== undefined) {
      stmt += line + '\n';
      if (/\);\s*$/.test(line)) {
        take(stmt);
        stmt = undefined;
        seen = true;
      }
      continue;
    }
    if (seen) {
      break; // the table's rows are together; the rest of the dump is not needed
    }
    if (line.startsWith('CREATE TABLE `tabInstalled Application`')) {
      inCreate = true;
      columns = [];
      continue;
    }
    if (inCreate) {
      const m = /^\s+`([^`]+)`/.exec(line);
      if (m) {
        columns.push(m[1]);
      } else if (/^\)/.test(line)) {
        inCreate = false;
      }
    }
  }
  rl.close();
  raw.destroy();
  input.destroy();
  return out;
}

/** The manifest Baron would have written for this Frappe backup (newest set of files in the folder). */
export async function frappeManifest(dir: string): Promise<BackupManifest & { installedApps: string[] }> {
  const all = (await fs.readdir(dir)).filter((f) => FRAPPE_FILE.test(f));
  const stamps = [...new Set(all.filter((f) => f.endsWith('-database.sql.gz')).map((f) => FRAPPE_FILE.exec(f)![1]))].sort();
  if (!stamps.length) {
    throw new BaronError('Validation', `No Frappe database backup (…-database.sql.gz) in ${dir}.`);
  }
  const stamp = stamps[stamps.length - 1];
  const names = all.filter((f) => f.startsWith(stamp + '-')).sort();
  const db = names.find((f) => f.endsWith('-database.sql.gz'))!;
  const versions = await installedAppsOf(path.join(dir, db)).catch((e: Error) => {
    throw new BaronError('Validation', `${db} could not be read (${e.message}). Is it a complete gzip file?`);
  });
  if (!versions.frappe) {
    throw new BaronError('Validation', `${db} has no list of installed applications (tabInstalled Application); it is not a Frappe site backup Baron can check.`);
  }
  const files: BackupManifest['files'] = [];
  for (const name of names) {
    const p = path.join(dir, name);
    files.push({ name, size: (await fs.stat(p)).size, sha256: await sha256(p) });
  }
  const s = stamp;
  return {
    schema: 1,
    site: db.slice(stamp.length + 1, -'-database.sql.gz'.length),
    kind: 'uploaded',
    createdAt: `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}T${s.slice(9, 11)}:${s.slice(11, 13)}:${s.slice(13, 15)}Z`,
    image: '',
    versions,
    installedApps: ['frappe', ...Object.keys(versions).filter((a) => a !== 'frappe')],
    files,
  };
}
