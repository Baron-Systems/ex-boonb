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
});
