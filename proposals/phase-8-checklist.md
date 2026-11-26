# Phase 8 — requirements checklist (approved plan, 2026-11-26)

Status legend: ☑ open · ☑ done (evidence in the delivery report).

- ☑ Monitor panel per server: CPU/load, memory/swap, disk (/ and Docker root), uptime; per site CPU, memory vs tier limit,
  restarts, OOM, newest backup, certificate; 30-minute history in memory; refresh every 10 s only while visible.
- ☑ Alerts inside the extension: check every 60 s while connected (panel open or not); ⚠ in the tree, status bar counter,
  one notification per new alert. Disk > 85 %, memory > 90 %, crashed service, restart/OOM, failed site, certificate
  < 14 days, failed/old backup, shared MariaDB / proxy down. Thresholds in settings.
- ☑ Logs: all services of a site (service filter, range, follow); Frappe log files (fixed name grammar, no links followed,
  size cap); search/filter/save in the editor.
- ☑ Helper 1.8.0 (policy 9): `monitor`, `site-logs`, `site-applog`, all read-only; 1.7.1 added to the known releases.
- ☑ Tests: helper Python, unit, VM `test:vm8` (incl. disk-fill alert), vm4d0, vm5, real server (`test:real`).
  FULL VM regression postponed to 1.0.0 (user approval, 2026-11-26).
- ☑ Docs (docs/monitoring.md, docs/baron-helper.md), CHANGELOG, README; commit, tag, VSIX, SHA256, proof.

Added inside 0.11.0 (approved): Cloudflare DNS for Set Domain; Cloudflare Tunnel (helper `tunnel-up`/`site-tunnel`/`tunnel-down`). ☑
