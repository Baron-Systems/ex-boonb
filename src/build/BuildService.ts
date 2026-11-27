import { ServerStore } from '../core/config/serverStore';
import { BuildSources } from '../core/config/sources';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import type { HelperService } from '../helper/HelperService';
import { helperReply } from '../helper/protocol';
import { OP_H_BUILD_CANCEL, OP_H_BUILD_LOG, OP_H_BUILD_START, OP_H_BUILD_STATUS, OP_H_BUILDER_PRUNE } from '../ops/catalog';
import type { Approval } from '../ops/approval';
import { SafetyGate } from '../ops/safety';
import { ProfileRevision } from '../profiles/model';
import { ConnectionManager } from '../transport/ConnectionManager';
import { CancelToken } from '../transport/ssh/process';

export type BuildState = 'queued' | 'fetching' | 'building' | 'verifying' | 'done' | 'exists' | 'failed' | 'cancelled';
export const FINAL_BUILD_STATES: readonly BuildState[] = ['done', 'exists', 'failed', 'cancelled'];

export interface BuildManifest {
  image: string;
  imageId: string;
  sizeBytes: number;
  builder: string;
  helper: string;
  profile: { id: string; revision: number; hash: string };
  sources: Record<string, string>;
  base: { image: string; digest: string };
  node: { file: string; sha256: string };
  yarn: string;
  commits: Record<string, string>;
  verify: {
    python: string;
    apps: Record<string, string>;
    uid: number;
    chromium: string;
    node?: string;
    mariadbDump?: string;
    wkhtmltopdf: string | null;
    arabicFonts?: string[];
    pip?: string[];
    dpkg?: string[];
    compilers: string[];
    assets?: number;
  };
  buildkit: Record<string, string>;
  network: { subnet: string; policy: string };
  lockfiles: Record<string, string>;
  reproducible: false;
  note: string;
  timings: Record<string, number>;
  builtAt: string;
}

export interface BuildStatus {
  state: BuildState;
  step?: string;
  message?: string;
  hash12: string;
  hash?: string;
  profile?: string;
  rev?: number;
  startedAt?: string;
  finishedAt?: string;
  image?: string;
  unitActive?: boolean;
  manifest?: BuildManifest | null;
}

export function hash12Of(rev: Pick<ProfileRevision, 'hash'>): string {
  return rev.hash.slice(0, 12);
}

/** The build arguments in the helper's positional order (validated again by the catalog and by the helper). */
export function buildArgs(rev: Pick<ProfileRevision, 'profileId' | 'revision'>, s: BuildSources): string[] {
  return [rev.profileId, String(rev.revision), s.imageRegistry, s.nodeDistUrl, s.pypiIndexUrl, s.npmRegistry, s.debianMirror, s.buildkitImage];
}

/**
 * Phase 4d: builds baron/frappe:<hash12> on a server from a SAVED profile revision, through baron-helper. The helper
 * verifies the revision, renders the Dockerfile from its own template, fetches the pinned sources itself and runs the
 * build in a systemd unit (survives disconnects). This service only starts, observes, cancels and reports.
 */
export class BuildService {
  constructor(
    private readonly store: ServerStore,
    private readonly connections: ConnectionManager,
    private readonly gate: SafetyGate,
    private readonly helper: Pick<HelperService, 'assertCanManage' | 'runChange'>,
    private readonly logger: Logger,
    private readonly sources: () => { sources: BuildSources; errors: string[] },
  ) {}

  /** Effective sources, or an error naming every invalid setting (never a silent fallback). */
  effectiveSources(): BuildSources {
    const { sources, errors } = this.sources();
    if (errors.length) {
      throw new BaronError('Validation', `Invalid build sources: ${errors.join(' ')}`);
    }
    return sources;
  }

  planText(serverName: string, rev: ProfileRevision, s: BuildSources): string {
    return [
      `# Build image for "${rev.name}" (rev ${rev.revision}) on ${serverName}`,
      '',
      `Image: \`baron/frappe:${hash12Of(rev)}\` (profile hash \`${rev.hash}\`). If it already exists, it is reused and nothing is built.`,
      '',
      '## What the server does (through Baron Helper)',
      '1. Re-verifies the saved revision (hash and every field) — the build uses the copy on the server, not this computer.',
      `2. Fetches exactly these commits into a root-only temporary directory (private apps with their deploy key; key copies are deleted right after):`,
      `   - frappe — ${rev.framework.repoUrl} @ \`${rev.framework.commit}\``,
      ...rev.apps.map((a) => `   - ${a.name} — ${a.repoUrl} @ \`${a.commit}\`${a.auth === 'deployKey' ? ' (deploy key)' : ''}`),
      `3. Renders the Dockerfile from Baron Helper's own template (\`${rev.builder.version}\`): Python ${rev.runtime.python} from \`${s.imageRegistry}/${rev.builder.baseImage}@${rev.builder.baseImageDigest}\`, Node \`${rev.builder.nodeTarball.file}\` (sha256 checked), no \`bench\` CLI.`,
      `4. Builds on the dedicated BuildKit builder \`baron-builder\` (\`${s.buildkitImage}\`, digest pinned) on the network \`baron-build\`: public internet only — private, loopback, link-local (cloud metadata), CGNAT and multicast addresses and the server itself are blocked and logged.`,
      '5. Verifies the image without network, read-only, as a non-root user (Python 3.14, apps importable, Chromium, no wkhtmltopdf, no compilers) and writes a build manifest.',
      '6. Removes all temporary files (also after a failure or cancellation). The build cache is kept (clear it only explicitly).',
      '',
      '## Sources',
      `- Images: \`${s.imageRegistry}\` · Node: \`${s.nodeDistUrl}\` · PyPI: \`${s.pypiIndexUrl}\` · npm: \`${s.npmRegistry}\` · Debian: \`${s.debianMirror}\``,
      '- Frappe also installs three libraries straight from GitHub (frappe/pypika, frappe/gunicorn, frappe/air-datepicker), as declared by Frappe itself.',
      '',
      'Python dependencies are resolved at build time (not locked): the build is not claimed to be reproducible; the manifest records what was installed.',
      'Requirements on the server: ≥ 15 GiB free disk and ≥ 1.5 GiB available memory (checked before starting). Typical duration: 10–20 minutes.',
      '',
    ].join('\n');
  }

  /** Ask (SafetyGate) and start. Returns the helper's answer: started | exists. */
  /** `planned`: an approval from a plan the user already confirmed (Phase 10 Deploy) — no second confirmation. */
  async start(serverId: string, rev: ProfileRevision, s: BuildSources, planned?: Approval): Promise<{ hash12: string; state: 'started' | 'exists' }> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const args = buildArgs(rev, s);
    const approval = planned ?? await this.gate.request({
      server,
      op: OP_H_BUILD_START,
      args,
      target: `image baron/frappe:${hash12Of(rev)} from profile ${rev.name} rev ${rev.revision}`,
      confirmName: server.name,
      impact: {
        level: 'isolated',
        blockers: [],
        effects: [
          `Builds baron/frappe:${hash12Of(rev)} on ${server.name} (CPU-, memory- and disk-intensive for 10–20 minutes). Running sites are not touched.`,
          'Creates (once) the build network baron-build, its firewall rules and the BuildKit builder baron-builder.',
        ],
        affectedGroups: [],
        requireTypedConfirmation: false,
      },
      details: ['The full build plan is open in the editor.'],
    });
    const r = await this.helper.runChange(serverId, OP_H_BUILD_START, args, approval);
    const reply = helperReply(r.stdout);
    const state = reply?.state;
    await this.gate.record({ server, op: OP_H_BUILD_START, args, target: `baron/frappe:${hash12Of(rev)}` }, r.code === 0 && reply?.ok ? 'succeeded' : 'failed', `state ${String(state)}`);
    if (r.code !== 0 || !reply?.ok || (state !== 'started' && state !== 'exists')) {
      throw new BaronError('Remote', `The build could not be started: ${reply?.message ?? (r.stdout + r.stderr).trim().split('\n').pop() ?? `exit ${r.code}`}`);
    }
    this.logger.info(`build ${hash12Of(rev)} on "${server.name}": ${state}`);
    return { hash12: hash12Of(rev), state };
  }

  async status(serverId: string, hash12: string): Promise<BuildStatus | undefined> {
    const r = await this.connections.run(serverId, OP_H_BUILD_STATUS, [hash12]);
    const reply = helperReply(r.stdout) as (BuildStatus & { ok: boolean; code?: string }) | undefined;
    if (!reply || reply.ok === false) {
      if (reply?.code === 'not-found') {
        return undefined;
      }
      throw new BaronError('Remote', `Build status unavailable: ${reply?.message ?? `exit ${r.code}`}`);
    }
    return reply;
  }

  /** Stream the build log (follows until the build ends or the token is cancelled). */
  follow(serverId: string, hash12: string, onChunk: (s: string) => void, token?: CancelToken): Promise<unknown> {
    return this.connections.run(serverId, OP_H_BUILD_LOG, [hash12, '1'], { onStdout: onChunk, ...(token ? { token } : {}) });
  }

  async log(serverId: string, hash12: string): Promise<string> {
    let text = '';
    await this.connections.run(serverId, OP_H_BUILD_LOG, [hash12, '0'], { onStdout: (c) => (text += c) });
    return text;
  }

  async cancel(serverId: string, hash12: string): Promise<BuildState> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const req = { server, op: OP_H_BUILD_CANCEL, args: [hash12], target: `build ${hash12}`, confirmName: server.name };
    const approval = await this.gate.request(req);
    const r = await this.helper.runChange(serverId, OP_H_BUILD_CANCEL, [hash12], approval);
    const state = (helperReply(r.stdout)?.state as BuildState | undefined) ?? 'failed';
    await this.gate.record(req, r.code === 0 ? 'succeeded' : 'failed', `state ${state}`);
    return state;
  }

  async prune(serverId: string): Promise<string> {
    const server = this.store.require(serverId);
    await this.helper.assertCanManage(serverId);
    const req = { server, op: OP_H_BUILDER_PRUNE, args: [] as string[], target: `build cache of ${server.name}`, confirmName: server.name };
    const approval = await this.gate.request({
      ...req,
      impact: {
        level: 'isolated',
        blockers: [],
        effects: ['Deletes the BuildKit cache of baron-builder. Built images and manifests are kept; the next build downloads and compiles everything again.'],
        affectedGroups: [],
        requireTypedConfirmation: true,
      },
    });
    const r = await this.helper.runChange(serverId, OP_H_BUILDER_PRUNE, [], approval);
    await this.gate.record(req, r.code === 0 ? 'succeeded' : 'failed', r.stdout.trim().split('\n').pop() ?? '');
    return r.stdout;
  }
}

export function renderManifest(st: BuildStatus): string {
  const m = st.manifest;
  if (!m) {
    return [`# Build ${st.hash12}`, '', `State: **${st.state}**${st.step ? ` (${st.step})` : ''}${st.message ? ` — ${st.message}` : ''}`, ''].join('\n');
  }
  const gb = (n: number) => `${(n / 1024 ** 3).toFixed(2)} GiB`;
  return [
    `# Image ${m.image}`,
    '',
    `State: **${st.state}** · built ${m.builtAt} · ${gb(m.sizeBytes)} · ${m.builder} · helper ${m.helper}`,
    `Profile \`${m.profile.id}\` rev ${m.profile.revision} · hash \`${m.profile.hash}\``,
    '',
    '## Contents (verified inside the image: no network, read-only, non-root)',
    `- Python ${m.verify.python} · ${Object.entries(m.verify.apps).map(([a, v]) => `${a} ${v}`).join(' · ')}`,
    `- ${m.verify.chromium} · wkhtmltopdf: ${m.verify.wkhtmltopdf ?? 'none'} · Node ${m.verify.node ?? '?'} · ${m.verify.mariadbDump ?? ''}`,
    `- Arabic fonts: ${(m.verify.arabicFonts ?? []).join(', ') || 'none'} · runs as uid ${m.verify.uid} · compilers: ${m.verify.compilers.length ? m.verify.compilers.join(', ') : 'none'}`,
    '',
    '## Pins and sources',
    ...Object.entries(m.commits).map(([a, c]) => `- ${a} @ \`${c}\``),
    `- Base ${m.base.image}@${m.base.digest}`,
    `- ${m.node.file} sha256 ${m.node.sha256} · Yarn ${m.yarn}`,
    ...Object.entries(m.lockfiles).map(([a, h]) => `- ${a}/yarn.lock sha256 ${h}`),
    `- Sources: ${Object.entries(m.sources).map(([k, v]) => `${k} \`${v}\``).join(' · ')}`,
    `- BuildKit: ${m.buildkit['BuildKit version'] ?? '?'} · ${m.buildkit['Driver Options'] ?? ''}`,
    `- Build network: ${m.network.subnet} — ${m.network.policy}`,
    '',
    '## Installed versions',
    '### Debian',
    ...(m.verify.dpkg ?? []).map((x) => `- ${x}`),
    '### Python (pip freeze)',
    '```',
    ...(m.verify.pip ?? []),
    '```',
    '',
    `Reproducible: **no** — ${m.note}`,
    `Timings: ${Object.entries(m.timings).map(([k, v]) => `${k} ${v}s`).join(' · ')}`,
    '',
  ].join('\n');
}
