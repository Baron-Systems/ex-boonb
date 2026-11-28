import * as assert from 'node:assert/strict';
import { BuildServer } from '../../src/build/BuildServer';
import { availableImages, supplyImage } from '../../src/build/imageSupply';
import { addAppToSite, moveProfiles, updateApp } from '../../src/commands/rolloutCommands';
import { DEFAULT_SOURCES } from '../../src/core/config/sources';
import { BaronError } from '../../src/core/errors';
import type { ServerRecord } from '../../src/core/model/server';
import { Approval } from '../../src/ops/approval';
import { SafetyGate } from '../../src/ops/safety';

function server(id: string, over: Partial<ServerRecord> = {}): ServerRecord {
  return { id, name: id, host: `${id}.example.net`, port: 22, username: 'baron', useAgent: true, environment: 'test', testTarget: true, tags: [], status: 'verified', createdAt: '', updatedAt: '', ...over };
}

const memento = () => {
  const m = new Map<string, unknown>();
  return { get: <T>(k: string) => m.get(k) as T | undefined, update: async (k: string, v: unknown) => void m.set(k, v) };
};

/** A prompter answering pickers with the first item(s) and recording what happened. */
function prompterOf(log: string[], input: (o: { title: string; prompt: string }) => string | undefined = (o) => /Type "([^"]+)"/.exec(o.prompt)?.[1] ?? 'production') {
  return {
    confirm: async () => true,
    input: async (o: { title: string; prompt: string; validate?: (v: string) => string | undefined }) => {
      const v = input(o);
      log.push(`input ${o.title.slice(0, 40)} → ${v ?? 'Esc'}`);
      return v;
    },
    pick: async <T>(i: Array<{ value: T }>) => i[0].value,
    pickMany: async <T>(i: Array<{ value: T }>) => i.map((x) => x.value),
    info: (m: string) => void log.push(`info ${m}`),
    warn: (m: string) => void log.push(`warn ${m}`),
    progress: async <T>(_t: string, f: (tok: never) => Promise<T>) => f({ isCancellationRequested: false, onCancellationRequested: () => ({ dispose: () => undefined }) } as never),
  };
}

const C = (c: string) => c.repeat(40);

/**
 * A small world: build server "bs" (test), "stg" (staging) and "prod" (production); profile p-erp rev 1 on bs with
 * erpnext; image hashes follow the revision content (fake hash = commits).
 */
function world(opts: { failSite?: string; esc?: boolean } = {}) {
  const log: string[] = [];
  // Esc only at the pause before production (the plan's typed confirmation is still answered)
  const prompter = prompterOf(log, opts.esc ? (o) => (/^Update \S+: .* PRODUCTION/.test(o.title) ? undefined : /Type "([^"]+)"/.exec(o.prompt)?.[1] ?? 'x') : undefined);
  const gate = new SafetyGate(() => prompter as never, { append: async () => undefined } as never, { info: () => undefined } as never);
  const servers = [server('bs'), server('stg', { environment: 'staging' }), server('prod', { environment: 'production' })];
  const revs = new Map<string, Record<string, unknown>>();
  const mkRev = (revision: number, fw: string, apps: Array<{ name: string; appId: string; commit: string; branch?: string }>) => {
    const hash = (`${fw.slice(0, 2)}${apps.map((a) => a.name.slice(0, 2) + a.commit.slice(0, 2)).join('')}`.padEnd(64, '0')).replace(/[^0-9a-f]/g, 'f');
    return {
      schema: 1, profileId: 'p-erp', name: 'erp', revision, framework: { repoUrl: 'https://github.com/Baron-Systems/frappe', branch: 'version-16+', commit: fw },
      apps: apps.map((a) => ({ ...a, branch: a.branch ?? 'main', repoUrl: `https://github.com/x/${a.name}`, auth: 'none', frappeDependencies: {}, requiredApps: [] })),
      runtime: { python: '3.14', node: '24.22.3' },
      builder: { version: 'baron-builder/3', arch: 'amd64', baseImage: 'python:3.14-slim-trixie', baseImageDigest: `sha256:${'1'.repeat(64)}`, nodeTarball: { file: 'node-v24.22.3-linux-x64.tar.xz', sha256: '2'.repeat(64) } },
      validation: { checkedAt: '', warnings: [] }, hashInput: {}, hash,
    };
  };
  const r1 = mkRev(1, C('a'), [{ name: 'erpnext', appId: 'erp', commit: C('b') }]);
  revs.set('bs|1', r1);
  const h1 = (r1.hash as string).slice(0, 12);
  const images = new Map<string, Set<string>>([['bs', new Set([h1])], ['stg', new Set([h1])], ['prod', new Set([h1])]]);
  const site = (name: string, hash12: string, apps: string[] = ['erpnext']) => ({ site: name, hash12, state: 'ready', apps, mode: 'economy', tier: 'small', image: `baron/frappe:${hash12}` });
  const sites = new Map<string, ReturnType<typeof site>[]>([
    ['bs', [site('test.erp.example.com', h1)]],
    ['stg', [site('staging.erp.example.com', h1)]],
    ['prod', [site('erp.example.com', h1), site('shop.example.com', h1)]],
  ]);
  const appDefs = [
    { id: 'erp', name: 'erpnext', variant: 'Trade', repoUrl: 'https://github.com/x/erpnext', defaultBranch: 'main', auth: 'none', visibility: 'public' },
    { id: 'hr', name: 'hrms', variant: 'Default', repoUrl: 'https://github.com/x/hrms', defaultBranch: 'main', auth: 'none', visibility: 'public' },
  ];
  const d = {
    servers: { list: () => servers, get: (id: string) => servers.find((s) => s.id === id), require: (id: string) => servers.find((s) => s.id === id)! },
    apps: { list: () => appDefs, require: (id: string) => appDefs.find((a) => a.id === id)! },
    profiles: {
      list: async (id: string) => {
        const n = [...revs.keys()].filter((k) => k.startsWith(`${id}|`)).map((k) => Number(k.split('|')[1]));
        return n.length ? [{ id: 'p-erp', revisions: n.sort(), latest: revs.get(`${id}|${Math.max(...n)}`), integrity: {} }] : [];
      },
      read: async (id: string, _p: string, n: number) => {
        const r = revs.get(`${id}|${n}`);
        if (!r) {
          throw new BaronError('NotFound', 'no revision');
        }
        return r;
      },
      assemble: async (_id: string, spec: { revision: number; framework: { commit?: string }; apps: Array<{ appId: string; commit?: string }>; keepPins?: unknown }) => {
        log.push(`assemble rev ${spec.revision}${spec.keepPins ? ' (pins kept)' : ''}`);
        const draft = mkRev(spec.revision, spec.framework.commit ?? C('f'), spec.apps.map((a) => {
          const def = appDefs.find((x) => x.id === a.appId)!;
          return { name: def.name, appId: a.appId, commit: a.commit ?? C('9') };
        }));
        return { draft, checkErrors: [] };
      },
      saveArgs: (r: { profileId: string; revision: number }) => [r.profileId, String(r.revision), 'b64'],
      save: async (id: string, r: { revision: number }, a: Approval) => (assert.ok(a instanceof Approval), revs.set(`${id}|${r.revision}`, r as never), log.push(`save ${id} rev ${r.revision}`)),
    },
    build: {
      effectiveSources: () => DEFAULT_SOURCES,
      status: async (id: string, h: string) => {
        if (!images.get(id)?.has(h)) {
          return undefined;
        }
        const r = [...revs.values()].find((x) => (x.hash as string).startsWith(h)) as { revision: number } | undefined;
        return { state: 'done', manifest: { profile: { id: 'p-erp', revision: r?.revision ?? 1 }, verify: { apps: { frappe: '16', erpnext: '16' } } } };
      },
      start: async (id: string, r: { hash: string }, _s: unknown, a: Approval) => {
        assert.ok(a instanceof Approval);
        log.push(`build ${id} ${r.hash.slice(0, 12)}`);
        images.get(id)!.add(r.hash.slice(0, 12));
        return { hash12: r.hash.slice(0, 12), state: 'started' };
      },
    },
    sites: {
      list: async (id: string) => sites.get(id) ?? [],
      images: async (id: string) => [...(images.get(id) ?? [])].map((tag) => ({ tag })),
      runApproved: async (sid: string, op: { id: string }, args: string[], a: Approval) => {
        assert.ok(a instanceof Approval);
        log.push(`${op.id} ${sid} ${args.slice(0, 2).join(' ')}`);
        if (op.id === 'helper.site-update') {
          const s = sites.get(sid)!.find((x) => x.site === args[0])!;
          s.hash12 = args[1];
        }
        return { ok: true };
      },
      waitIdle: async (sid: string, name: string) => ({ ...sites.get(sid)!.find((x) => x.site === name)!, state: name === opts.failSite ? 'update-failed' : 'ready' }),
    },
    images: {
      transfer: async (s: string, t: string, h: string, a: unknown) => {
        assert.ok(a, 'transfer runs with the plan approval');
        log.push(`transfer ${s}→${t} ${h}`);
        images.get(t)!.add(h);
        return { size: 1, sha256: 'x' };
      },
    },
    buildServer: new BuildServer(memento(), { list: () => servers, get: (id: string) => servers.find((s) => s.id === id) }),
    gate, docs: { show: async () => undefined }, prompter: () => prompter, output: { append: () => undefined, show: () => undefined }, pollMs: 1,
  };
  return { d, log, sites, images, revs, h1 };
}

suite('11: Build Server, shared profiles, Add App, Update App', () => {
  test('Build Server: no default — asked once and remembered; backup servers and unverified ones refused', async () => {
    const servers = [server('a'), server('b', { role: 'backup' }), server('c', { status: 'unverified' })];
    const bs = new BuildServer(memento(), { list: () => servers, get: (id) => servers.find((s) => s.id === id) });
    assert.equal(bs.id, undefined);
    assert.deepEqual(bs.candidates().map((s) => s.id), ['a']);
    const log: string[] = [];
    assert.equal(await bs.require(prompterOf(log) as never), 'a');
    assert.equal(bs.id, 'a');
    assert.equal(await bs.require({ pick: async () => assert.fail('asked twice') } as never), 'a');
    await assert.rejects(bs.set('b'), /backup server/);
    await assert.rejects(bs.set('c'), /Verify the host key/);
    let changed = 0;
    bs.onDidChange(() => changed++);
    await bs.set('a');
    assert.equal(changed, 1);
  });

  test('images: the server\'s own first, then the Build Server\'s (copied when used); a supply uses the transfer', async () => {
    const w = world();
    await w.d.buildServer.set('bs');
    w.images.get('stg')!.clear();
    w.sites.get('stg')!.length = 0;
    const list = await availableImages(w.d as never, 'stg');
    assert.equal(list.length, 1);
    assert.equal(list[0].from, 'bs');
    assert.match(list[0].label, /on Build Server bs \(copied when used\)/);
    await supplyImage(w.d as never, list[0], 'stg');
    assert.ok(w.log.includes(`transfer bs→stg ${w.h1}`));
    // on the Build Server itself, nothing is "from" anywhere
    assert.ok((await availableImages(w.d as never, 'bs')).every((i) => !i.from));
  });

  test('Add App to Site: new revision with the app (pins kept), built once, copied, site updated, then installed — one approval', async () => {
    const w = world();
    await w.d.buildServer.set('bs');
    const s = await addAppToSite(w.d as never, { serverId: 'prod', site: 'erp.example.com', appIds: ['hr'] });
    assert.ok(w.log.includes('assemble rev 2 (pins kept)'));
    const i = (x: string) => w.log.findIndex((l) => l.startsWith(x));
    assert.ok(i('save bs rev 2') < i('build bs') && i('build bs') < i('transfer bs→prod') && i('transfer bs→prod') < i('helper.site-update prod erp.example.com'));
    assert.ok(i('helper.site-update prod') < i('helper.site-app-install prod erp.example.com hrms'));
    assert.notEqual(s.hash12, w.h1);
    assert.equal(w.sites.get('prod')!.find((x) => x.site === 'shop.example.com')!.hash12, w.h1, 'other sites of the profile keep their image');
    // the same app on a second site of the profile: the identical revision and image are reused (nothing saved or built)
    const n = w.log.length;
    const s2 = await addAppToSite(w.d as never, { serverId: 'prod', site: 'shop.example.com', appIds: ['hr'] });
    assert.equal(s2.hash12, s.hash12);
    assert.ok(!w.log.slice(n).some((l) => /^(save|build|transfer)/.test(l)), w.log.slice(n).join('\n'));
    assert.ok(w.log.slice(n).includes('helper.site-app-install prod shop.example.com hrms'));
  });

  test('Add App to Site: an app already in the image is only installed (no revision, no build, no update)', async () => {
    const w = world();
    await w.d.buildServer.set('bs');
    w.sites.get('prod')![0].apps = [];
    await addAppToSite(w.d as never, { serverId: 'prod', site: 'erp.example.com', appIds: ['erp'] });
    assert.ok(!w.log.some((l) => /^(assemble|save|build|transfer|helper\.site-update)/.test(l)), w.log.join('\n'));
    assert.ok(w.log.includes('helper.site-app-install prod erp.example.com erpnext'));
  });

  test('Update App: built once; test/staging first, PAUSE, then production in order', async () => {
    const w = world();
    await w.d.buildServer.set('bs');
    const r = await updateApp(w.d as never, { app: 'erpnext' });
    assert.deepEqual(r.rows.map((x) => `${x.server}:${x.site}:${x.result}`), [
      'bs:test.erp.example.com:done', 'stg:staging.erp.example.com:done', 'prod:erp.example.com:done', 'prod:shop.example.com:done',
    ]);
    assert.equal(w.log.filter((l) => l.startsWith('build ')).length, 1, 'one build for the profile');
    assert.equal(w.log.filter((l) => l.startsWith('transfer bs→prod')).length, 1, 'one copy per server');
    const pause = w.log.findIndex((l) => l.startsWith('input Update erpnext'));
    assert.ok(pause < w.log.findIndex((l) => l.startsWith('helper.site-update prod')), 'production only after the pause');
    assert.ok(pause > w.log.findIndex((l) => l.startsWith('helper.site-update stg')), 'staging before the pause');
  });

  test('Update App: Esc at the pause → production untouched; a failure on test stops everything after it', async () => {
    const a = world({ esc: true });
    await a.d.buildServer.set('bs');
    const r = await updateApp(a.d as never, { app: 'erpnext' });
    assert.deepEqual(r.rows.filter((x) => x.server === 'prod').map((x) => x.result), ['skipped', 'skipped']);
    assert.ok(!a.log.some((l) => l.startsWith('helper.site-update prod') || l.startsWith('transfer bs→prod')));
    assert.ok(a.log.some((l) => /^info .*production was not touched/.test(l)));

    const b = world({ failSite: 'test.erp.example.com' });
    await b.d.buildServer.set('bs');
    const r2 = await updateApp(b.d as never, { app: 'erpnext' });
    assert.deepEqual(r2.rows.map((x) => x.result), ['failed', 'not started', 'not started', 'not started']);
    assert.ok(!b.log.some((l) => /^input Update erpnext: \d/.test(l)), 'no pause after a failure');
    assert.ok(b.log.some((l) => /^warn Update erpnext STOPPED at test\.erp\.example\.com/.test(l)));
  });

  test('Update App: no new commit → nothing built, nothing asked', async () => {
    const w = world();
    await w.d.buildServer.set('bs');
    w.d.profiles.assemble = (async (_id: string, spec: never) => ({ draft: w.revs.get('bs|1'), checkErrors: [], spec })) as never;
    const r = await updateApp(w.d as never, { app: 'erpnext' });
    assert.deepEqual(r.rows, []);
    assert.ok(w.log.some((l) => /no new commit/.test(l)));
  });

  test('Move Profiles to Build Server: revisions copied in order; a profile with another history there is not copied', async () => {
    const w = world();
    await w.d.buildServer.set('bs');
    // prod has its own (older, local) copy of p-erp rev 1 + rev 2; bs has rev 1 with the SAME content
    w.revs.set('prod|1', w.revs.get('bs|1')!);
    w.revs.set('prod|2', { ...w.revs.get('bs|1')!, revision: 2, hash: 'e'.repeat(64) });
    const r = await moveProfiles(w.d as never, { serverId: 'prod' });
    assert.deepEqual(r, { copied: ['p-erp rev 2'], same: ['p-erp rev 1'], conflicts: [] });
    // different content at the same revision → the whole profile is skipped
    const x = world();
    await x.d.buildServer.set('bs');
    x.revs.set('stg|1', { ...x.revs.get('bs|1')!, hash: 'd'.repeat(64) });
    x.revs.set('stg|2', { ...x.revs.get('bs|1')!, revision: 2, hash: 'c'.repeat(64) });
    const r2 = await moveProfiles(x.d as never, { serverId: 'stg' });
    assert.deepEqual(r2, { copied: [], same: [], conflicts: ['p-erp'] });
    assert.ok(!x.log.some((l) => l.startsWith('save ')));
  });
});
