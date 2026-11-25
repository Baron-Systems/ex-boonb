# Phase 6 — requirements checklist (approved plan + review corrections, 2026-11-25)

Status legend: ☐ open · ☑ done (evidence in the delivery report).

- ☑ Update Site: newer built image; version/commit diff shown; server job: pre-update backup → stop ALL app containers → migrate (new image) → assets replaced (old deleted) → swap (current template) → health.
- ☑ Backup failure → nothing changes, site keeps running.
- ☑ Migrate failure → site stays stopped (update-failed) with the error; no old code on a half-migrated DB.
- ☑ Downgrade refused; image without an app the site uses refused; disk checked for the backup.
- ☑ Rollback Update: explicit, typed; DB recreated by the helper, dump imported with the site's credentials; files restored; previous image.
- ☑ Change Size without recreating the site; memory check.
- ☑ Remove Unused Images: never the image a site runs/targets/needs for rollback, nor a profile's latest build; image-rm itself refuses protected images.
- ☑ Tests: helper Python, unit, VM (v1→v2 with a real patch, downgrade, failing v3, rollback, size, images), targeted regression vm4d0.
- ☑ Docs, CHANGELOG, README; commit, tag, VSIX, SHA256, proof.

## Evidence (2026-11-26)
- VM `npm run test:vm6` (baron-test-build, clean snapshot): **6/6**. Notes: `test/vm/last-run-notes-6.txt`.
  - Three images of one profile (v1, v2 with a patch, v3 with a failing patch).
  - v1→v2 in 39 s: the patch ran, data kept, new assets 200, and the pre-update backup has the database, files and
    site_config.
  - Downgrade refused.
  - v3 → `update-failed`, with only Redis running.
  - Rollback in 17 s: database and files restored, ToDos 2, back on v2.
  - Medium: `-w 4`, 1280 MiB.
  - Images: only v1 removable; removed; `image-rm` of v2 refused.
- Targeted regression: vm4d0 14 (helper 1.6.0 sha `e66d1e44…8817`).
- Local: helper Python 47, unit 502, integration 40, lint clean.
- Found on the VM and fixed:
  - New Site with an older (non-latest) image skipped its applications; they now come from the build manifest.
  - Test fixtures: a git push as the repository owner, and the standard hooks of a Frappe app.
