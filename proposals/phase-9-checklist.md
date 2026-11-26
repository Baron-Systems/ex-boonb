# Phase 9 — requirements checklist (approved plan, 2026-11-26)

Status legend: ☑ open · ☑ done (evidence in the delivery report).

- ☑ Backup server: Prepare Backup Server (helper without Docker), account baron-vault, receive-only forced command,
  root-owned authorized_keys, sudoers rule for vault-receive only; tree section "Backup Storage".
- ☑ Backup key: one per backup server, shown once, SecretStorage, Enter Backup Key on another computer; never on the vault.
- ☑ Enable Offsite Backups (one plan): site key → authorize on the vault → pinned host key (verified in the extension) +
  key on stdin → test.
- ☑ Sending after every backup (gpg AES-256), sha256 verified by the vault, never overwritten, failures never fail the
  local backup, pending sent on the next run / Send Offsite Now; retention 30 days + 12 months.
- ☑ Alerts: offsite failed / stale; backup server disk.
- ☑ Backup Center: every site of every connected server (local + offsite), backup servers, whitelisted buttons.
- ☑ Restore from offsite (same or another server), Recreate Profile from the copy's metadata.
- ☑ Restore Drill: temporary site, restore, check, deleted completely (no backup of it, never offsite).
- ☑ Maintenance: clear cache, maintenance mode, scheduler, check, migrate, install / remove app (backup first).
- ☑ Bulk update: servers × profile, builds missing images, sequential, stops at the first failure, report.
- ☑ Helper 1.9.0 (policy 10); 1.8.0 in the known releases.
- ☑ Tests: helper Python (106, also on 22.04), unit (676), local integration (40), VM test:vm9 9/9, vm4d0.
  ☐ short real test on 192.168.88.73 — not run yet (user decides).
- ☑ Docs (docs/offsite-backups.md, baron-helper.md, overview.md, README), CHANGELOG; commit, tag, VSIX, SHA256, proof.
