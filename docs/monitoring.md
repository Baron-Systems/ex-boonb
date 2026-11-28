# Monitoring, alerts and logs (Phase 8)

Nothing is installed or left running on the server for monitoring. The extension asks Baron Helper for a read-only
snapshot (`baron-helper monitor`) and evaluates the alerts itself, while VS Code is connected to the server.

## Monitor panel

**Open Monitor** (pulse icon next to a connected server, or `Baron: Open Monitor`) opens one panel per server:

| Section | Source |
|---|---|
| CPU % (0.5 s sample), load, cores | `/proc/stat`, `/proc/loadavg` |
| Memory, swap | `/proc/meminfo` (`MemAvailable`) |
| Disk `/` and Docker's data root (when it is a separate disk) | `statvfs` (same figures as `df`) |
| Uptime, containers running | `/proc/uptime`, `docker container inspect` |
| Per site: state, services running, CPU, memory against the tier limits, restarts, OOM kills, newest backup, HTTPS certificate | `docker stats --no-stream`, `docker container inspect`, the site's Baron state, the certificate Caddy serves (read at most once an hour) |
| Other containers (shared MariaDB, proxy, anything else) | same |

- The panel refreshes every `baron.monitor.dashboardSec` seconds (default 10) **only while it is visible**.
- The small charts show the last 30 minutes. They are kept in memory only and start empty each time.
- No environment values, passwords or site configuration ever reach the snapshot.

## Alerts

Every connected server whose Baron Helper is verified is checked **once a minute**, whether the panel is open or not.

| Alert | Default |
|---|---|
| Disk fuller than | 85 % (error from 95 %) |
| Memory used above | 90 % (error from 97 %) |
| A site service not running while the others run (a crash; a site you stopped is not an alert) | immediate |
| A service restarted since the last check, or killed for lack of memory (OOM) | immediate |
| Site in `failed` / `update-failed` | immediate |
| HTTPS certificate expires in fewer than | 14 days (error under 3 days / expired) |
| Last backup failed (until a later backup succeeds) | immediate |
| Scheduled backups: newest backup older than | 48 h |
| Shared MariaDB stopped while Economy sites exist / proxy stopped while domains exist | immediate |

- **Where alerts appear:** ⚠ on the server and the site in the tree, a counter in the status bar (click: the list), and the panel.
- **Notifications:** one notification when an alert **appears**, not on every check. An alert disappears by itself when the problem is gone.
- **Settings:** `baron.alerts.enabled`, `diskPercent`, `memPercent`, `certDays`, `backupHours`.
- **Limit:** alerts work while VS Code is open and connected. Unattended alerts (e-mail, webhook from the server) are deliberately out of scope.

## Logs

| Command (right-click a site) | What it shows |
|---|---|
| **Site Logs (all services)…** | `docker compose logs` of the site: all services or one, last 1000 lines, last hour / 24 h (up to 20000 lines), or **follow live** |
| **Framework Log Files…** | The site's Frappe log files: the bench `logs` volume (`bench/…`) and `sites/<site>/logs` (`site/…`); the last 2000 lines (at most the last 4 MiB of the file) |

- Logs open as read-only documents: search with `Ctrl+F`, and Filter / Stop / Save from the editor title bar.
- Secrets are masked as in every Baron log.
- Frappe log files are read by root from the site's volume. The files belong to the container user, so every path
  component is opened **without following links**. A symbolic link placed in the volume (for example to `/etc/shadow`)
  is neither listed nor read.
