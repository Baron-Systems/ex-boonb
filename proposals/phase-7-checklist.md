# Phase 7 — requirements checklist (approved plan, 2026-11-26)

Status legend: ☐ open · ☑ done (evidence in the delivery report).

- ☑ Backup Now: DB + public/private files; manifest (sha256, size, versions, image, kind); works running or stopped; no second copy inside the site.
- ☑ Scheduled: systemd timer on the server, default 02:00, keep 7 daily + 4 weekly; survives reboot; retention deletes scheduled only.
- ☑ Backups listed in the tree (date, kind, size).
- ☑ Verify (sha256, gzip, tar); Download (local check); Upload (chunks, verified before accepted, staging cleaned).
- ☑ Restore into an existing site: pre-restore backup; DB recreated by the helper, imported with the site's credentials; files; migrate; typed confirmation.
- ☑ Newer-code backups refused; version-label override (frappe only, typed phrase) for restore and update.
- ☑ Remove Site: pre-remove backup with manifest; schedule removed.
- ☑ Tests: helper Python, unit, VM, targeted regression vm4d0.
- ☑ Docs (docs/backups.md, docs/baron-helper.md), CHANGELOG, README; commit, tag, VSIX, SHA256, proof.

## Evidence (2026-11-26)
- VM `npm run test:vm7` (baron-test-build, clean snapshot): **7/7**. Notes: `test/vm/last-run-notes-7.txt`.
  - Backup: 4 files; manifest = `sha256sum`; 700/600 root; no copy left inside the site.
  - Download + upload round trip, sha256 ok.
  - Tampered byte → checksum mismatch, restore refused.
  - Restore: ToDos 2→1, after.txt gone; restore of the pre-restore backup → ToDos 2, after.txt back (41–42 s each).
  - Timer at 02:00, keeping 2 scheduled (+ the weekly one), other kinds untouched, enabled after a reboot.
  - Newer-frappe backup refused; the typed override passes (recorded in the audit).
  - No leftovers.
- Targeted regression: vm4d0 14 (helper 1.7.0 sha `6308c03f…7845`).
- Local: helper Python 53, unit 543, integration 40, lint clean.
- Deviation from the approved plan (stated in the report): the override cannot require "the same commits" — the
  version-number fix is itself a commit; it is frappe-only plus a typed phrase.

## 0.10.1-7 (after the Phase 7 review, 2026-11-26)
- Delete Backup (typed id; the rollback backup is protected).
- The last failed backup is shown in the tree.
- Interrupted uploads are discarded after 24 h.
- Restores of backups with applications the site lacks are refused (the manifest records `installedApps`).
- Tests: helper Python 56, unit 545, VM Phase 7 8/8 (incl. delete), vm4d0 14 (helper 1.7.1 sha `b3cfcc60…b04b`).
