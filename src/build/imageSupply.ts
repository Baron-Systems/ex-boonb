import type { ServerRecord } from '../core/model/server';
import { OP_H_IMAGE_EXPORT, OP_H_IMAGE_EXPORT_DROP, OP_H_IMAGE_IMPORT } from '../ops/catalog';
import type { PlanApproval, PlanStep, SafetyGate } from '../ops/safety';
import type { ProfileService } from '../profiles/ProfileService';
import type { BuildServer } from './BuildServer';
import { BuildService, hash12Of } from './BuildService';
import type { ImageTransfer } from './ImageTransfer';

/** An image a site can use; `from` = the Build Server holds it and it is copied to the site's server when used. */
export interface ImageChoice {
  hash12: string;
  label: string;
  apps: string[];
  from?: string;
}

export interface SupplyDeps {
  servers: { require(id: string): ServerRecord };
  profiles: Pick<ProfileService, 'list' | 'read'>;
  build: Pick<BuildService, 'status'>;
  sites: { images(serverId: string): Promise<Array<{ tag: string }>> };
  buildServer?: Pick<BuildServer, 'id'>;
  images?: Pick<ImageTransfer, 'transfer'>;
  gate?: Pick<SafetyGate, 'requestPlan'>;
  output: { append(s: string): void; show(preserveFocus?: boolean): void };
}

const H12 = /^[0-9a-f]{12}$/;

/** Built images on ONE server: the newest finished build of each profile there, then images copied from elsewhere. */
export async function localImages(d: SupplyDeps, serverId: string): Promise<ImageChoice[]> {
  const out: ImageChoice[] = [];
  for (const p of await d.profiles.list(serverId)) {
    for (const rev of [...p.revisions].reverse()) {
      const r = await d.profiles.read(serverId, p.id, rev).catch(() => undefined);
      if (!r) {
        continue;
      }
      const st = await d.build.status(serverId, hash12Of(r)).catch(() => undefined);
      if (st?.state === 'done' && st.manifest) {
        out.push({ hash12: hash12Of(r), label: `${r.name} rev ${r.revision}`, apps: Object.keys(st.manifest.verify.apps) });
        break;
      }
    }
  }
  // Phase 10: images copied from another server (Copy Image / Promote) have no profile here but are fully usable
  for (const i of await d.sites.images(serverId).catch(() => [])) {
    if (out.some((x) => x.hash12 === i.tag) || !H12.test(i.tag)) {
      continue;
    }
    const st = await d.build.status(serverId, i.tag).catch(() => undefined);
    if (st?.state === 'done' && st.manifest) {
      const p = st.manifest.profile;
      out.push({ hash12: i.tag, label: `${p?.id ?? 'image'} rev ${p?.revision ?? '?'} (copied from another server)`, apps: Object.keys(st.manifest.verify.apps) });
    }
  }
  return out;
}

/** Phase 11: the server's own images, then the Build Server's that it does not have yet (copied when chosen). */
export async function availableImages(d: SupplyDeps, serverId: string): Promise<ImageChoice[]> {
  const out = await localImages(d, serverId);
  const bs = d.buildServer?.id;
  if (!bs || bs === serverId || !d.images) {
    return out;
  }
  const name = d.servers.require(bs).name;
  for (const i of await localImages(d, bs).catch(() => [])) {
    if (!out.some((x) => x.hash12 === i.hash12)) {
      out.push({ ...i, label: `${i.label.replace(/ \(copied from another server\)$/, '')} — on Build Server ${name} (copied when used)`, from: bs });
    }
  }
  return out;
}

/** The plan steps that bring `h` from the Build Server to `target` (empty when it is there already). */
export function transferSteps(d: SupplyDeps, img: ImageChoice, target: string): PlanStep[] {
  if (!img.from) {
    return [];
  }
  const src = d.servers.require(img.from);
  const dst = d.servers.require(target);
  return [
    { server: src, op: OP_H_IMAGE_EXPORT, args: [img.hash12], target: `image ${img.hash12}` },
    { server: dst, op: OP_H_IMAGE_IMPORT, target: `image ${img.hash12} (checked before it is loaded)` },
    { server: src, op: OP_H_IMAGE_EXPORT_DROP, args: [img.hash12], target: 'the exported file' },
  ];
}

/**
 * Makes sure the chosen image is on `target`: nothing when it is local; otherwise the byte-identical transfer of Phase 10
 * (sha256 on both sides; loaded only after the target checked the archive). With `plan`, its approval is used (one
 * confirmation for the whole operation); without, the copy is approved on its own.
 */
export async function supplyImage(d: SupplyDeps, img: ImageChoice, target: string, plan?: PlanApproval): Promise<void> {
  if (!img.from) {
    return;
  }
  if ((await d.build.status(target, img.hash12).catch(() => undefined))?.state === 'done') {
    return;
  }
  const src = d.servers.require(img.from);
  const dst = d.servers.require(target);
  const approval = plan ?? (await d.gate!.requestPlan({
    title: `Copy baron/frappe:${img.hash12} from the Build Server ${src.name} to ${dst.name}`,
    summary: [
      `${img.label.replace(/ — on Build Server.*$/, '')} is built on ${src.name}; ${dst.name} receives the same image (no build there).`,
      'It passes through this computer (sha256 checked) and is loaded only after the target checked the archive again. Needs free disk of about twice the image size for a moment.',
    ],
    steps: transferSteps(d, img, target),
    confirmName: dst.name,
  }));
  d.output.show(true);
  d.output.append(`\n===== image ${img.hash12}: ${src.name} → ${dst.name} =====\n`);
  const r = await d.images!.transfer(src.id, dst.id, img.hash12, approval, (m) => d.output.append(`  ${m}\n`));
  d.output.append(`✔ baron/frappe:${img.hash12} on ${dst.name} (${Math.round(r.size / 1024 / 1024)} MiB)\n`);
}
