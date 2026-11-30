import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream, promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { BaronError } from '../core/errors';
import { helperReply } from '../helper/protocol';
import { OP_H_IMAGE_EXPORT, OP_H_IMAGE_EXPORT_DROP, OP_H_IMAGE_IMPORT, OP_H_IMAGE_READ, OP_H_IMAGE_UPLOAD } from '../ops/catalog';
import type { PlanApproval } from '../ops/safety';
import type { ConnectionManager } from '../transport/ConnectionManager';

/**
 * Phase 10 (Promote): the SAME image on another server — exported there, downloaded to this computer (sha256 checked),
 * uploaded in 8 MiB chunks to the target's root-only staging area and loaded only after the target re-checked everything.
 * Every change runs with an approval of the caller's plan (export, import, drop).
 */
export class ImageTransfer {
  constructor(
    private readonly connections: Pick<ConnectionManager, 'run'>,
    private readonly helper: { runChange: (id: string, op: never, args: readonly string[], a: never, o?: object) => Promise<{ code: number | null; stdout: string }> },
    private readonly tmpDir: () => string = () => os.tmpdir(),
  ) {}

  private async change(serverId: string, op: typeof OP_H_IMAGE_EXPORT, args: string[], plan: PlanApproval): Promise<Record<string, unknown>> {
    const r = await this.helper.runChange(serverId, op as never, args, plan.approve(op, serverId, args) as never);
    const reply = helperReply(r.stdout);
    if (r.code !== 0 || !reply?.ok) {
      throw new BaronError('Remote', `${op.title} failed: ${reply?.message ?? r.stdout.trim().split('\n').pop()}`);
    }
    return reply;
  }

  private download(serverId: string, h: string, kind: 'image' | 'manifest', file: string): Promise<void> {
    return new Promise((resolve, reject) => {
      const out = createWriteStream(file, { mode: 0o600 });
      let rest = '';
      this.connections.run(serverId, OP_H_IMAGE_READ, [h, kind], {
        onStdout: (chunk) => {
          const lines = (rest + chunk).split('\n');
          rest = lines.pop() ?? '';
          for (const l of lines) {
            if (l) {
              out.write(Buffer.from(l, 'base64'));
            }
          }
        },
      }).then((r) => {
        if (rest) {
          out.write(Buffer.from(rest, 'base64'));
        }
        out.end(() => (r.code === 0 ? resolve() : reject(new BaronError('Remote', `Download of the ${kind} failed (exit ${r.code}).`))));
      }, (e) => out.end(() => reject(e)));
    });
  }

  private async upload(serverId: string, h: string, kind: 'image' | 'manifest', file: string, progress?: (m: string) => void): Promise<void> {
    const CHUNK = 8 * 1024 * 1024;
    const fh = await fs.open(file, 'r');
    try {
      const size = (await fh.stat()).size;
      const buf = Buffer.alloc(CHUNK);
      for (let i = 0; ; i++) {
        const { bytesRead } = await fh.read(buf, 0, CHUNK, null);
        if (!bytesRead && i > 0) {
          break;
        }
        if (kind === 'image' && i % 8 === 0) {
          progress?.(`upload ${Math.min(100, Math.round((100 * i * CHUNK) / Math.max(size, 1)))}%`);
        }
        const r = await this.connections.run(serverId, OP_H_IMAGE_UPLOAD, [h, kind, String(i)], { stdinData: buf.subarray(0, bytesRead).toString('base64') });
        if (r.code !== 0) {
          throw new BaronError('Remote', `Upload of the ${kind} failed: ${helperReply(r.stdout)?.message ?? `exit ${r.code}`}`);
        }
        if (bytesRead < CHUNK) {
          break;
        }
      }
    } finally {
      await fh.close();
    }
  }

  /** The plan must declare: export (source, [h]), import (target), drop (source, [h]). */
  /** 1.1.4: one transfer per image at a time (two New Site clicks must not send the same image twice, nor drop the export of the other). */
  private readonly inflight = new Map<string, { targetId: string; run: Promise<{ size: number; sha256: string }> }>();

  async transfer(sourceId: string, targetId: string, h: string, plan: PlanApproval, progress?: (m: string) => void): Promise<{ size: number; sha256: string }> {
    for (let other = this.inflight.get(h); other; other = this.inflight.get(h)) {
      progress?.(`waiting: baron/frappe:${h} is already being copied${other.targetId === targetId ? ' to this server' : ''}`);
      const r = await other.run.then((x) => x, () => undefined);
      if (r && other.targetId === targetId) {
        progress?.('copied by the other operation');
        return r;
      }
    }
    const run = this.transferOnce(sourceId, targetId, h, plan, progress);
    const entry = { targetId, run };
    this.inflight.set(h, entry);
    try {
      return await run;
    } finally {
      if (this.inflight.get(h) === entry) {
        this.inflight.delete(h);
      }
    }
  }

  private async transferOnce(sourceId: string, targetId: string, h: string, plan: PlanApproval, progress?: (m: string) => void): Promise<{ size: number; sha256: string }> {
    const tmp = await fs.mkdtemp(path.join(this.tmpDir(), 'baron-image-'));
    try {
      progress?.('exporting the image on the source server');
      const exp = await this.change(sourceId, OP_H_IMAGE_EXPORT, [h], plan);
      const sha = String(exp.sha256);
      const tgz = path.join(tmp, `${h}.tar.gz`);
      const mj = path.join(tmp, `${h}.json`);
      progress?.(`downloading ${Math.round(Number(exp.size) / 1024 / 1024)} MiB`);
      await this.download(sourceId, h, 'manifest', mj);
      await this.download(sourceId, h, 'image', tgz);
      const local = await new Promise<string>((res, rej) => {
        const x = createHash('sha256');
        createReadStream(tgz).on('data', (c) => x.update(c)).on('end', () => res(x.digest('hex'))).on('error', rej);
      });
      if (local !== sha) {
        throw new BaronError('Remote', 'The downloaded image does not match the checksum of the export.');
      }
      await this.upload(targetId, h, 'manifest', mj);
      await this.upload(targetId, h, 'image', tgz, progress);
      progress?.('loading and checking it on the target server');
      await this.change(targetId, OP_H_IMAGE_IMPORT, [h, sha], plan);
      return { size: Number(exp.size), sha256: sha };
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
      await this.change(sourceId, OP_H_IMAGE_EXPORT_DROP, [h], plan).catch(() => undefined);
    }
  }
}
