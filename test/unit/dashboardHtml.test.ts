import * as assert from 'node:assert/strict';
import { ServerRecord } from '../../src/core/model/server';
import { renderDashboardHtml } from '../../src/ui/webview/dashboardHtml';
import { validInput } from './fixtures';

const rec = (over: Partial<ServerRecord> = {}): ServerRecord => ({
  id: 'a',
  ...validInput(),
  status: 'unverified',
  createdAt: 'x',
  updatedAt: 'x',
  ...over,
});

suite('Dashboard HTML', () => {
  test('strict CSP, no scripts', () => {
    const html = renderDashboardHtml({ servers: [rec()], version: '0.1.0' }, 'vscode-resource:', 'style.css');
    assert.match(html, /default-src 'none'; style-src vscode-resource:/);
    assert.doesNotMatch(html, /<script/i);
    assert.doesNotMatch(html, /script-src/);
  });

  test('escapes user-controlled values', () => {
    const html = renderDashboardHtml(
      { servers: [rec({ name: '<img src=x onerror=alert(1)>', tags: ['"><b>'] })], version: '0.1.0' },
      'csp',
      'style.css',
    );
    assert.doesNotMatch(html, /<img src=x/);
    assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  });

  test('summary counts and empty state', () => {
    const html = renderDashboardHtml(
      { servers: [rec(), rec({ id: 'b', name: 'T', environment: 'test' })], activeServerId: 'b', version: '0.1.0' },
      'csp',
      's.css',
    );
    assert.match(html, /<div class="stat-value">2<\/div><div class="stat-label">Servers/);
    assert.match(html, /<div class="stat-value">1<\/div><div class="stat-label">Production/);
    assert.match(html, /badge">active/);
    assert.match(renderDashboardHtml({ servers: [], version: '0.1.0' }, 'c', 's'), /No servers registered/);
  });

  test('1.1.4: servers sharing one host key (cloned) are named; no stale "Phase 2 … nothing is changed" text', () => {
    const key = { algorithm: 'ssh-ed25519', publicKey: 'AAAA', sha256: 'SHA256:same', method: 'manual' as const, verifiedAt: 'x' };
    const html = renderDashboardHtml({ servers: [rec({ hostKey: key }), rec({ id: 'b', name: 'T', hostKey: key }), rec({ id: 'c', name: 'U' })], version: '1.1.4' }, 'c', 's');
    const warn = /⚠ ([^<]*) have the SAME host key/.exec(html)?.[1] ?? '';
    assert.deepEqual(warn.split(', ').sort(), [rec().name, 'T'].sort(), 'only the two that share the key');
    assert.doesNotMatch(html, /Phase 2|Nothing on the servers is changed/);
    assert.doesNotMatch(renderDashboardHtml({ servers: [rec({ hostKey: key })], version: '1' }, 'c', 's'), /SAME host key/);
  });
});
