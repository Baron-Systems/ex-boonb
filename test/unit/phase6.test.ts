import * as assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as path from 'node:path';
import { HELPER_SOURCE } from '../../src/helper/helperSource.generated';
import { checkArgs, OP_H_IMAGES_UNUSED, OP_H_SITE_RESIZE, OP_H_SITE_ROLLBACK, OP_H_SITE_UPDATE } from '../../src/ops/catalog';
import { SiteService } from '../../src/sites/SiteService';

const SITE = 'erp.example.com';
const ROOT = path.resolve(__dirname, '../../..');

suite('6: update operations', () => {
  test('risk levels and validation', () => {
    assert.equal(OP_H_SITE_UPDATE.risk, 'change');
    assert.equal(OP_H_SITE_ROLLBACK.risk, 'destructive');
    assert.equal(OP_H_SITE_RESIZE.risk, 'change');
    assert.equal(OP_H_IMAGES_UNUSED.risk, 'read');
    assert.equal(checkArgs(OP_H_SITE_UPDATE, [SITE, 'ab12cd34ef56', '0']), undefined);
    assert.ok(checkArgs(OP_H_SITE_UPDATE, [SITE, 'latest', '0']));
    assert.ok(checkArgs(OP_H_SITE_RESIZE, [SITE, 'huge']));
    assert.ok(checkArgs(OP_H_SITE_ROLLBACK, ['../etc']));
  });

  test('helper update design: every app container stopped before migrate; migrate with the new image; failure leaves the site stopped', () => {
    assert.match(HELPER_SOURCE, /APP_SERVICES = \["backend", "websocket", "worker", "scheduler", "frontend"\]/);
    const run = /def _update_run[\s\S]*?\ndef _rollback_run/.exec(HELPER_SOURCE)![0];
    const iBackup = run.indexOf('_backup_site(doc, "pre-update"');
    const iStop = run.indexOf('"stop"] + APP_SERVICES');
    const iMigrate = run.indexOf('"migrate"]');
    const iAssets = run.indexOf('_refresh_assets(doc, h, log)');
    const iSwap = run.indexOf('os.rename(nxt, d + "/compose.yaml")');
    assert.ok(iBackup > 0 && iBackup < iStop && iStop < iMigrate && iMigrate < iAssets && iAssets < iSwap, 'backup → stop → migrate → assets → swap');
    assert.match(run, /state="update-failed"/);
    assert.match(run, /the site stays stopped/);
    assert.match(HELPER_SOURCE, /this would be a downgrade/);
    assert.match(HELPER_SOURCE, /rm -rf \/vol\/assets && cp -a/, 'old assets deleted, not copied over');
  });

  test('rollback imports with the site user (no root password in a container); image-rm refuses images a site needs', () => {
    const rb = /def _rollback_run[\s\S]*?\ndef v_site_resize/.exec(HELPER_SOURCE)![0];
    assert.match(rb, /_restore_into\(doc, backup, h, log\)/, 'rollback uses the shared restore (Phase 7)');
    const ri = /def _restore_into[\s\S]*?\ndef _version_problem/.exec(HELPER_SOURCE)![0];
    assert.match(ri, /"mariadb", "-u" \+ db_user, db_name\]/);
    assert.match(ri, /MYSQL_PWD=db_pw/);
    assert.match(HELPER_SOURCE, /def v_image_rm[\s\S]*?_protected_images\(\)/);
  });

  test('menus: Update / Change Size on ready sites; Rollback only where a pre-update backup exists', () => {
    const pj = JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8')) as { contributes: { menus: Record<string, Array<{ command: string; when: string }>> } };
    const when = (c: string) => pj.contributes.menus['view/item/context'].filter((m) => m.command === c).map((m) => m.when);
    const re = (w: string) => new RegExp(/viewItem =~ \/(.*)\/$/.exec(w)![1]);
    const rb = re(when('baron.sites.rollback')[0]);
    assert.ok(rb.test('site.ready.prev') && rb.test('site.update-failed.prev') && !rb.test('site.ready') && !rb.test('site.update-failed'));
    const up = re(when('baron.sites.update')[0]);
    assert.ok(up.test('site.ready') && up.test('site.update-failed.prev') && !up.test('site.creating'));
    const open = re(when('baron.sites.open')[0]);
    assert.ok(open.test('site.ready') && open.test('site.ready.prev'), 'existing site menus still match sites that have a rollback');
  });
});

suite('6: SiteService updates', () => {
  test('update shows the downtime and the backup; rollback needs the site name typed and says data since the backup is lost', async () => {
    const requests: Array<{ op: { id: string }; impact: { effects: string[]; requireTypedConfirmation: boolean }; confirmName: string }> = [];
    const s = new SiteService(
      { require: () => ({ id: 's1', name: 'vm' }) } as never,
      {} as never,
      { request: async (r: never) => (requests.push(r), { id: 'a' }), record: async () => undefined } as never,
      { assertCanManage: async () => undefined, runChange: async () => ({ code: 0, stdout: '{"ok":true,"state":"updating"}', stderr: '' }) } as never,
      { info: () => undefined } as never,
    );
    assert.equal(await s.update('s1', SITE, 'ab12cd34ef56', ['frappe: 16.23.0 → 16.24.0']), 'updating');
    assert.equal(requests[0].impact.requireTypedConfirmation, false);
    assert.match(requests[0].impact.effects.join(' '), /pre-update backup.*STOPPED.*stays stopped/s);
    await s.rollback('s1', { site: SITE, previous: { hash12: '0123456789ab', backup: '/var/lib/baron/backups/x/1-pre-update', at: 'x' } } as never);
    assert.equal(requests[1].op.id, 'helper.site-rollback');
    assert.equal(requests[1].impact.requireTypedConfirmation, true);
    assert.equal(requests[1].confirmName, SITE);
    assert.match(requests[1].impact.effects.join(' '), /EVERYTHING written to the site since that backup is lost/);
  });
});
