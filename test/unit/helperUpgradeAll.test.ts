import * as assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Logger } from '../../src/core/logger';
import { Redactor } from '../../src/core/redactor';
import { HELPER_SHA256, HELPER_VERSION } from '../../src/helper/helperSource.generated';
import { HelperService, HelperStatus } from '../../src/helper/HelperService';
import { DockerAccessState } from '../../src/helper/scripts';
import { OP_HELPER_INSTALL } from '../../src/ops/catalog';
import { AuditLog, SafetyGate } from '../../src/ops/safety';
import type { Prompter } from '../../src/ui/prompter';

function st(state: DockerAccessState, version?: string): HelperStatus {
  return {
    state, version, installed: state !== 'none' && state !== 'legacy-group', inDockerGroup: false, problems: [], warnings: [],
    readVia: state === 'helper-verified' ? 'helper' : 'none', checkedAt: '',
  } as unknown as HelperStatus;
}

suite('1.1.6: Upgrade Baron Helper on All Servers', () => {
  let dir: string;
  setup(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'baron-upall-'));
  });
  teardown(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  function world(states: Record<string, HelperStatus | 'unreachable'>, refuse: string[] = []) {
    const servers = Object.keys(states).map((name) => ({ id: `id-${name}`, name, host: `${name}.lan`, username: 'baron', environment: 'test' }));
    const store = { list: () => servers, require: (id: string) => servers.find((s) => s.id === id)! };
    const installs: { server: string; password?: string }[] = [];
    const connections = {
      run: async (serverId: string, op: { id: string }, _args: string[], o?: { sudo?: { password?: string } }) => {
        assert.equal(op.id, OP_HELPER_INSTALL.id);
        const name = store.require(serverId).name;
        installs.push({ server: name, password: o?.sudo?.password });
        return refuse.includes(name)
          ? { code: 1, stdout: '', stderr: 'Sorry, try again.' }
          : { code: 0, stdout: `@@BARON@@ helper-installed ${HELPER_VERSION}\n`, stderr: '' };
      },
      disconnect: async () => undefined,
      connect: async () => undefined,
    };
    const prompts = { confirms: [] as string[], inputs: [] as string[], picks: 0, infos: [] as string[] };
    const prompter = {
      progress: (_t: string, f: () => Promise<unknown>) => f(),
      pickMany: async (items: { value: unknown; picked?: boolean }[]) => (prompts.picks++, items.filter((i) => i.picked).map((i) => i.value)),
      confirm: async (m: string, detail: string) => (prompts.confirms.push(`${m}\n${detail}`), true),
      input: async (o: { title: string; validate?: (v: string) => string | undefined }) => (prompts.inputs.push(o.title), o.validate ? 'upgrade' : 'sudo-pw'),
      info: (m: string) => prompts.infos.push(m),
      warn: () => undefined,
    } as unknown as Prompter;
    const logger = new Logger({ appendLine: () => undefined }, new Redactor());
    const gate = new SafetyGate(() => prompter, new AuditLog(path.join(dir, 'audit.jsonl'), logger), logger);
    const helper = new HelperService(store as never, connections as never, gate, logger);
    const upgraded = new Set<string>();
    helper.probe = async (id: string) => {
      const name = store.require(id).name;
      const s = states[name];
      if (s === 'unreachable') {
        throw new Error('connection refused');
      }
      return upgraded.has(id) || installs.some((i) => i.server === name && !refuse.includes(name)) ? (upgraded.add(id), st('helper-verified', HELPER_VERSION)) : s;
    };
    const plans: string[] = [];
    return { helper, installs, prompts, prompter, plans, show: async (_t: string, text: string) => void plans.push(text) };
  }

  test('only OUTDATED helpers are offered; one plan, one typed approval, one password; a refusing server does not stop the others', async () => {
    const w = world({
      a: st('helper-outdated', '1.12.1'),
      b: st('helper-outdated', '1.11.0'),
      c: st('helper-verified', HELPER_VERSION),
      d: st('helper-integrity-failed', '1.12.1'),
      e: 'unreachable',
      f: st('legacy-group'),
    }, ['a']);
    const r = await w.helper.upgradeAll(w.prompter, w.show);
    assert.deepEqual(w.installs.map((i) => i.server), ['a', 'b']);
    assert.ok(w.installs.every((i) => i.password === 'sudo-pw'));
    assert.deepEqual(r.upgraded, ['b']);
    assert.deepEqual(r.failed.map((f) => f.server), ['a']);
    assert.match(r.failed[0].reason, /sudo refused/);
    assert.deepEqual(r.current, ['c']);
    assert.deepEqual(r.skipped.map((x) => x.server).sort(), ['d', 'e', 'f']);
    assert.equal(w.prompts.confirms.length, 1, 'one approval for all servers');
    assert.match(w.prompts.confirms[0], /\[a\].*\n.*\[b\]/);
    assert.deepEqual(w.prompts.inputs, ['Confirm: Upgrade Baron Helper to ' + HELPER_VERSION + ' on 2 server(s)', 'sudo password']);
    assert.match(w.plans[0], new RegExp(`\\*\\*a\\*\\*.*1\\.12\\.1 → ${HELPER_VERSION.replace(/\./g, '\\.')}`));
    assert.ok(w.plans[0].includes(HELPER_SHA256));
  });

  test('nothing outdated: no list, no approval, no password — only a message', async () => {
    const w = world({ c: st('helper-verified', HELPER_VERSION), d: st('helper-integrity-failed') });
    const r = await w.helper.upgradeAll(w.prompter, w.show);
    assert.equal(w.installs.length, 0);
    assert.equal(w.prompts.picks + w.prompts.confirms.length + w.prompts.inputs.length, 0);
    assert.match(w.prompts.infos[0], /nothing to upgrade.*Up to date: c.*d \(Baron Helper INTEGRITY FAILED/);
    assert.deepEqual(r.upgraded, []);
  });
});
