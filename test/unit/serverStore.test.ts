import * as assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { sanitizeRecord, SERVERS_FILE, ServerStore } from '../../src/core/config/serverStore';
import { BaronError } from '../../src/core/errors';
import { validInput } from './fixtures';
import { ED25519, ED25519_FP } from './hostKeys.test';

async function tmpDir(): Promise<string> {
  return fs.mkdtemp(path.join(os.tmpdir(), 'baron-store-'));
}

function fixedStore(dir: string): ServerStore {
  let n = 0;
  return new ServerStore(dir, () => new Date('2026-11-23T10:00:00.000Z'), () => `id-${++n}`);
}

suite('ServerStore', () => {
  let dir: string;
  setup(async () => {
    dir = await tmpDir();
  });
  teardown(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  test('starts empty when no file exists', async () => {
    const s = fixedStore(dir);
    const report = await s.load();
    assert.deepEqual(s.list(), []);
    assert.equal(report.recoveredFrom, undefined);
  });

  test('add / update / remove persist across reloads, file is 0600 and versioned', async () => {
    const s = fixedStore(dir);
    await s.load();
    const a = await s.add(validInput());
    assert.equal(a.id, 'id-1');
    assert.equal(a.status, 'unverified');

    const s2 = fixedStore(dir);
    await s2.load();
    assert.equal(s2.list().length, 1);
    assert.equal(s2.get('id-1')?.name, 'Production VPS');

    await s2.update('id-1', validInput({ name: 'Renamed', tags: [] }));
    const raw = JSON.parse(await fs.readFile(path.join(dir, SERVERS_FILE), 'utf8'));
    assert.equal(raw.schemaVersion, 2);
    assert.equal(raw.servers[0].name, 'Renamed');
    const mode = (await fs.stat(path.join(dir, SERVERS_FILE))).mode & 0o777;
    assert.equal(mode, 0o600);

    await s2.remove('id-1');
    const s3 = fixedStore(dir);
    await s3.load();
    assert.deepEqual(s3.list(), []);
  });

  test('rejects duplicate names and invalid input without writing', async () => {
    const s = fixedStore(dir);
    await s.load();
    await s.add(validInput());
    await assert.rejects(s.add(validInput({ name: 'production vps' })), (e: unknown) => e instanceof BaronError && e.kind === 'Validation');
    await assert.rejects(s.add(validInput({ name: 'X', host: 'bad host' })), /hostname/);
    assert.equal(s.list().length, 1);
  });

  test('update keeps its own name and clears pinned host key when endpoint changes', async () => {
    await fs.writeFile(
      path.join(dir, SERVERS_FILE),
      JSON.stringify({
        schemaVersion: 2,
        servers: [
          {
            id: 'srv1',
            ...validInput(),
            hostKey: { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ED25519_FP, method: 'manual', verifiedAt: '2026-01-01T00:00:00Z' },
            status: 'verified',
            createdAt: 'x',
            updatedAt: 'x',
          },
        ],
      }),
    );
    const s = fixedStore(dir);
    await s.load();
    assert.equal(s.get('srv1')?.status, 'verified');

    const sameEndpoint = await s.update('srv1', validInput({ tags: ['changed'] }));
    assert.ok(sameEndpoint.hostKey);
    assert.equal(sameEndpoint.status, 'verified');

    const moved = await s.update('srv1', validInput({ host: '203.0.113.99' }));
    assert.equal(moved.hostKey, undefined);
    assert.equal(moved.status, 'unverified');
  });

  test('corrupt file is moved aside, never deleted, and store starts empty', async () => {
    await fs.writeFile(path.join(dir, SERVERS_FILE), '{ not json');
    const s = fixedStore(dir);
    const report = await s.load();
    assert.ok(report.recoveredFrom);
    assert.equal(await fs.readFile(report.recoveredFrom!, 'utf8'), '{ not json');
    assert.deepEqual(s.list(), []);
  });

  test('unknown schema shape is treated as corrupt', async () => {
    await fs.writeFile(path.join(dir, SERVERS_FILE), JSON.stringify({ schemaVersion: 99, servers: [] }));
    const report = await fixedStore(dir).load();
    assert.ok(report.recoveredFrom);
  });

  test('migrates schema v0 (bare array) to v1 and drops invalid entries', async () => {
    await fs.writeFile(
      path.join(dir, SERVERS_FILE),
      JSON.stringify([{ id: 'a', ...validInput() }, { id: 'b', name: 'broken', host: 'bad host', port: 22, username: 'x' }, 'junk']),
    );
    const s = fixedStore(dir);
    const report = await s.load();
    assert.equal(report.migratedFrom, 0);
    assert.equal(report.droppedEntries, 2);
    assert.deepEqual(s.list().map((x) => x.id), ['a']);
    const raw = JSON.parse(await fs.readFile(path.join(dir, SERVERS_FILE), 'utf8'));
    assert.equal(raw.schemaVersion, 2);
  });

  test('migrates v1: pins without a public key are dropped and need re-verification', async () => {
    await fs.writeFile(
      path.join(dir, SERVERS_FILE),
      JSON.stringify({
        schemaVersion: 1,
        servers: [{ id: 'a', ...validInput(), status: 'verified', hostKey: { algorithm: 'ssh-ed25519', sha256: ED25519_FP, method: 'tofu', verifiedAt: 'x' } }],
      }),
    );
    const s = fixedStore(dir);
    const report = await s.load();
    assert.equal(report.migratedFrom, 1);
    assert.equal(s.get('a')?.status, 'unverified');
    assert.equal(s.get('a')?.hostKey, undefined);
  });

  test('pin / clear host key', async () => {
    const s = fixedStore(dir);
    await s.load();
    const a = await s.add(validInput());
    const p = await s.pinHostKey(a.id, { algorithm: 'ssh-ed25519', publicKey: ED25519, sha256: ED25519_FP, method: 'manual' });
    assert.equal(p.status, 'verified');
    const c = await s.clearHostKey(a.id);
    assert.equal(c.status, 'unverified');
    assert.equal(c.hostKey, undefined);
  });

  test('unknown fields (e.g. a smuggled password) are stripped on load', () => {
    const rec = sanitizeRecord({ id: 'z', ...validInput(), password: 'hunter2', privateKey: '-----BEGIN' });
    assert.ok(rec);
    assert.equal('password' in rec!, false);
    assert.equal('privateKey' in rec!, false);
  });

  test('verified status without a valid pinned key is downgraded', () => {
    const rec = sanitizeRecord({ id: 'z', ...validInput(), status: 'verified', hostKey: { sha256: 'nope' } });
    assert.equal(rec?.status, 'unverified');
    assert.equal(rec?.hostKey, undefined);
  });

  test('concurrent writes are serialised and all land', async () => {
    const s = fixedStore(dir);
    await s.load();
    await Promise.all(Array.from({ length: 10 }, (_, i) => s.add(validInput({ name: `srv-${i}` }))));
    const s2 = fixedStore(dir);
    await s2.load();
    assert.equal(s2.list().length, 10);
  });

  test('change events fire on commit', async () => {
    const s = fixedStore(dir);
    await s.load();
    let fired = 0;
    s.onDidChange(() => fired++);
    await s.add(validInput());
    await s.remove('id-1');
    assert.equal(fired, 2);
  });

  test('using the store before load() is an internal error', () => {
    assert.throws(() => fixedStore(dir).list(), /before load/);
  });
});
