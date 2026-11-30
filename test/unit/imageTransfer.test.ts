import * as assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { ImageTransfer } from '../../src/build/ImageTransfer';
import { OP_H_IMAGE_EXPORT, OP_H_IMAGE_EXPORT_DROP, OP_H_IMAGE_IMPORT, OP_H_IMAGE_READ, OP_H_IMAGE_UPLOAD } from '../../src/ops/catalog';
import type { PlanApproval } from '../../src/ops/safety';

const H = 'e0ed1d35063f';
const DATA = Buffer.from('image-bytes');
const SHA = createHash('sha256').update(DATA).digest('hex');
const tick = () => new Promise((r) => setTimeout(r, 5));

function world(failFirstImport = false) {
  const calls: string[] = [];
  let imports = 0;
  const connections = {
    run: async (serverId: string, op: { id: string }, args: readonly string[], o?: { onStdout?: (c: string) => void }) => {
      await tick();
      if (op.id === OP_H_IMAGE_READ.id) {
        o?.onStdout?.((args[1] === 'image' ? DATA : Buffer.from('{}')).toString('base64') + '\n');
      } else if (op.id === OP_H_IMAGE_UPLOAD.id) {
        calls.push(`upload ${serverId} ${args[1]} ${args[2]}`);
      }
      return { code: 0, stdout: '', stderr: '' };
    },
  };
  const helper = {
    runChange: async (serverId: string, op: never) => {
      await tick();
      const id = (op as { id: string }).id;
      calls.push(`${id === OP_H_IMAGE_EXPORT.id ? 'export' : id === OP_H_IMAGE_IMPORT.id ? 'import' : id === OP_H_IMAGE_EXPORT_DROP.id ? 'drop' : id} ${serverId}`);
      if (id === OP_H_IMAGE_IMPORT.id && failFirstImport && imports++ === 0) {
        return { code: 65, stdout: JSON.stringify({ ok: false, message: 'boom' }) };
      }
      return { code: 0, stdout: JSON.stringify(id === OP_H_IMAGE_EXPORT.id ? { ok: true, sha256: SHA, size: DATA.length } : { ok: true }) };
    },
  };
  const plan = { approve: () => ({}) } as unknown as PlanApproval;
  return { calls, t: new ImageTransfer(connections as never, helper), plan };
}

suite('1.1.4: ImageTransfer — one copy of an image at a time', () => {
  test('two New Site clicks for the same image and server: ONE transfer, the second waits and uses it', async () => {
    const { calls, t, plan } = world();
    const seen: string[] = [];
    const [a, b] = await Promise.all([t.transfer('bs', 'prod', H, plan), t.transfer('bs', 'prod', H, plan, (m) => seen.push(m))]);
    assert.deepEqual(a, { size: DATA.length, sha256: SHA });
    assert.deepEqual(b, a);
    assert.equal(calls.filter((c) => c.startsWith('export')).length, 1, calls.join('\n'));
    assert.equal(calls.filter((c) => c.startsWith('import')).length, 1);
    assert.ok(seen.some((m) => /already being copied to this server/.test(m)), seen.join('\n'));
  });

  test('another target waits for the first (the export is not dropped under it), then copies on its own', async () => {
    const { calls, t, plan } = world();
    await Promise.all([t.transfer('bs', 'prod', H, plan), t.transfer('bs', 'stg', H, plan)]);
    const order = calls.filter((c) => /^(export|import|drop)/.test(c));
    assert.deepEqual(order, ['export bs', 'import prod', 'drop bs', 'export bs', 'import stg', 'drop bs']);
  });

  test('when the first fails, the waiting one tries itself', async () => {
    const { calls, t, plan } = world(true);
    const [a, b] = await Promise.allSettled([t.transfer('bs', 'prod', H, plan), t.transfer('bs', 'prod', H, plan)]);
    assert.equal(a.status, 'rejected');
    assert.equal(b.status, 'fulfilled');
    assert.equal(calls.filter((c) => c.startsWith('import')).length, 2);
  });
});
