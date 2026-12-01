import * as assert from 'node:assert/strict';
import { collectCenter } from '../../src/backup/center';

const never = <T>() => new Promise<T>(() => undefined);
const tick = (ms = 20) => new Promise((r) => setTimeout(r, ms));

function world(slow: string[]) {
  const servers = [
    { id: 'a', name: 'server-a', status: 'verified', role: undefined },
    { id: 'b', name: 'server-b', status: 'verified', role: undefined },
    { id: 'v', name: 'vault', status: 'verified', role: 'backup' },
  ];
  const order: string[] = [];
  const d = {
    servers: { list: () => servers },
    connected: () => true,
    sites: {
      list: async (id: string) => (slow.includes(id) ? never() : (await tick(), order.push(`list ${id}`), [{ site: `${id}.example.com`, state: 'ready' }])),
      backups: async (id: string) => (await tick(), { schedule: null, backups: [{ id: '20261201-020000-scheduled' }], last: null, lastError: null, server: id }),
    },
    vault: {
      offsiteStatus: async (id: string) => (slow.includes(id) ? never() : { serverId: `h-${id}`, configured: true, sites: [] }),
      vaultKey: async () => 'k',
      vaultStatus: async () => (order.push('vault status'), { prepared: true, servers: [{ serverId: 'h-a', name: 'old name', backups: 1 }] }),
      list: async () => [{ site: 'a.example.com', backup: '20261201-020000-scheduled' }],
    },
  };
  return { d, order };
}

suite('1.1.8: Backup Center reading', () => {
  test('a server that does not answer is reported after the deadline; the others and the backup server are shown', async () => {
    const { d } = world(['b']);
    const t0 = Date.now();
    const m = await collectCenter(d as never, 200);
    assert.ok(Date.now() - t0 < 2000, 'not held up by the silent server');
    const a = m.servers.find((x) => x.id === 'a')!;
    const b = m.servers.find((x) => x.id === 'b')!;
    assert.equal(a.sites.length, 1);
    assert.equal(a.error, undefined);
    assert.match(b.error!, /no answer within/);
    assert.equal(m.vaults[0].copies.length, 1);
    assert.equal(m.vaults[0].copies[0].name, 'server-a', 'the name Baron knows for the sending server');
  });

  test('the backup server is read at the same time as the site servers, not after them', async () => {
    const { d, order } = world([]);
    await collectCenter(d as never);
    assert.equal(order[0], 'vault status', order.join(', '));
  });
});
