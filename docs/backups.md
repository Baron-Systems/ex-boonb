# Backups and restore (Phase 7)

Every site has **Backups** in the tree: its backups with date, kind and size, and a warning when the last backup
failed. The menu of a backup has **Verify**, **Download**, **Restore…** and **Delete Backup…** (the backup id is typed;
the backup a Rollback needs cannot be deleted). The menu of **Backups** has **Backup Now**, **Schedule Backups…**, **Show Backups** and
**Upload Backup…**.

## Where backups live

On the server, in `/var/lib/baron/backups/<site>/<UTC time>-<kind>/` (root only). Each folder holds Frappe's own backup
files and a `manifest.json` with the sha256 and size of every file, the image and the application versions:
- database (`…-database.sql.gz`);
- public and private files (`…-files.tar`, `…-private-files.tar`);
- `…-site_config_backup.json`.

| Kind | Made by | Deleted automatically? |
|---|---|---|
| `manual` | Backup Now | never |
| `scheduled` | the daily timer | yes, by the retention rule |
| `pre-update` | Update Site | never |
| `pre-restore` | Restore | never |
| `pre-remove` | Remove Site | never |
| `uploaded` | Upload Backup | never |

**Download** a backup to keep a copy off the server. Copying backups to external storage automatically (S3 etc.) is not
part of this phase.

## Schedule Backups…

- A **systemd timer on the server** runs the backup every day at the hour you choose (default **02:00**, server time).
  It runs even when no VS Code is open.
- It keeps the newest **7** scheduled backups plus one per week for **4** weeks (adjustable). Only `scheduled` backups
  are ever deleted.
- "off" removes the timer; existing backups stay.
- The timer survives server restarts. Removing a site removes its timer.

## Verify, Download, Upload

- **Verify:** recomputes every checksum and tests the gzip and tar files, without restoring anything.
- **Download:** saves the backup to `baron.localBackupDir/<server>/<site>/<backup>/` and checks every file against the
  manifest.
- **Upload:** a folder downloaded with Baron (it contains `manifest.json`).
  - It is sent in 8 MiB parts to a root-only staging area.
  - It is accepted only if every file matches the manifest; otherwise it is discarded.
  - The upload itself restores nothing. Interrupted uploads are discarded after 24 hours.

## Restore Backup…

1. A full **pre-restore backup** of the current state is taken first. If it fails, nothing changes.
2. The site is stopped. The database is recreated by Baron Helper and the dump is imported **with the site's own
   credentials**: no root password enters a container. Public and private files are replaced. A backup of another site
   can be used; its file paths are renamed to this site.
3. `migrate` runs with the site's current image, then the site starts and is checked.

A backup of a site with applications this site does not have is refused.

Everything written after the backup is lost, but it remains in the pre-restore backup, which you can restore to go back.

**Versions**
- A backup from **newer** code than the site runs is refused: update the site first.
- An older backup is fine; `migrate` brings it up to date.
- **Version-label override** (both Update Site and Restore): only when frappe alone looks newer because its version
  *number* was corrected (for example 16.23.0 → 16.19.0 on the same code). Baron asks, then you type
  `version label correction`. It is recorded in the server audit log.

## Measured on the test VM

See the Phase 7 delivery report.
