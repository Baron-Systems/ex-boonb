# Impact of correcting Baron Frappe `__version__` 16.23.0 → 16.19.0

Status: **analysis only, patch NOT pushed** (decision of 2026-11-23: keep as a separate patch until the impact is verified).
Patch: `proposals/baron-frappe-version-16.19.0.patch` (one line in `frappe/__init__.py`).
Source analysed: Baron-Systems/frappe `version-16+` at c0d0425 (+ local patch commit 07321c8), static reading of every use of `__version__`.

## Where the framework version is used

| Use | Code | Effect of 16.23.0 → 16.19.0 |
|---|---|---|
| Restore downgrade guard | `frappe/installer.py` `is_downgrade()`, called by `bench --site X restore` (`frappe/commands/site.py`) | **Main impact.** Backups record `version = <frappe.__version__>` in their SQL header (`frappe/utils/backups.py`). A backup taken under the 16.23.0 label is seen as *newer* than 16.19.0 → `is_downgrade` is True → restore asks "Do you want to continue anyway?"; in a non-interactive run it **aborts** unless `--force`. MariaDB only (the check returns False for other DB types). Partial restore is not checked. |
| Installed Applications | `installed_applications.py`, `migrate.py` → `update_versions()` | Display/record only; updated on the next `bench migrate`. No comparison. |
| Boot info / "About" / error reports | `boot.py`, `request.js` | Display only. |
| Change log & update check | `utils/change_log.py` | Both **hard-disabled** in Baron Frappe (`return` at the top). No effect. |
| Sentry/telemetry release tag | `app.py`, `background_jobs.py`, pulse | Label only. |
| pip package metadata | pyproject (version read from `__version__`) | Installed `frappe` dist becomes 16.19.0. Apps that declare `frappe >16.19` (bench `frappe-dependencies`) would be refused by bench and by Baron Frappe Manager's compatibility check. Baron ERP (`trade`) declares `frappe >=16.0.0,<17.0.0` → unaffected. Other private Baron apps: **not yet checked** (their pyproject must be read). |
| `bench migrate` | `migrate.py` | No version comparison; patches run by patch log, not by version. Unaffected. |
| Baron Frappe Manager profiles | `framework.version` in revisions | Existing revisions are immutable and keep 16.23.0; a new revision after the fix records 16.19.0 (shown as a change by drift). Hash is commit-based, so it changes only because the commit changes. |

## Conclusions

1. Running sites are not broken by the change: migrate, desk and background jobs do not compare framework versions.
2. **Restore of backups taken before the fix** (header 16.23.0) onto the corrected framework triggers the downgrade guard:
   interactive confirmation, or abort in automation unless `--force`. The data is the same code base (both are the
   same 16.19.0 + Baron commits), so forcing is technically safe — but it must be an explicit, informed decision.
3. Any Baron app declaring a frappe minimum above 16.19 would become incompatible. Must be checked per app before pushing.

## What must be verified empirically before pushing (needs a running site → Phase 4d environment, test VM only)

1. Create a site on the current label (16.23.0), take a full backup, confirm the header says 16.23.0.
2. Switch the image to the patched commit (16.19.0), run `bench migrate` → expect success, Installed Applications = 16.19.0.
3. Restore the old backup: without `--force` (expect the downgrade prompt/abort) and with `--force` (expect success,
   site works, no data loss: row counts + file checksums).
4. Backup after the fix and restore it → no prompt.
5. Read the frappe-dependencies of every Baron private app.

## Consequences for Baron Frappe Manager (Phase 7 restore)

The restore flow must read the backup header version and compare it with the target framework version *before* running
`bench restore`; when it is a "downgrade", explain why (for this case: label correction, same code base) and require
explicit confirmation before passing `--force`. Never pass `--force` silently.

## Results of the Phase 4d isolated test (test VM only, 2026-11-25) — deferred: the user applies the change after the project

Image `baron/frappe:<hash12>` (16.23.0) + this patch applied in a test-only overlay image, same site and data, offline:

| Step | Result |
|---|---|
| `frappe.__version__` in the overlay | 16.19.0 |
| `migrate` of the site created on 16.23.0 (with 3 submitted invoices) | rc 0; Installed Applications frappe = 16.19.0; invoices = 3; erpnext 16.20.1 |
| Restore of a 16.23.0 backup without `--force` | downgrade prompt → "Aborted!" (rc 1), as predicted |
| Same restore with `--force` | rc 0 |
| Baron apps' minimum Frappe | Baron ERP `trade`: `frappe >=16.0.0,<17.0.0` → unaffected (the only confirmed Baron app) |

Items 4 (backup after the fix, restore without prompt) and file checksums were not part of this run.
