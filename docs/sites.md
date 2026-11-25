# Sites (Phase 4e)

A **site** is one Frappe site, with its applications, running on your server from an image built in Phase 4d. Each site
is its own Docker Compose project with its own containers, network, Redis and volumes. In Isolated mode it also gets its
own database.

How Baron Helper creates and protects sites is described in `docs/baron-helper.md` (section "Sites").

## Before you create a site

- The server has Baron Helper **1.4.0** (`helper-verified`).
- A Framework Profile has a finished image: **Build Image…** (Phase 4d). The image must come from template
  `baron-builder/2`. A profile created before 0.7.0 needs a **New Profile Revision…** and a new build.
- The server has free memory for the site and at least 5 GiB of free disk. The wizard checks both and refuses clearly
  otherwise.

## New Site…

Find it under **Sites** on a server (the `+` button) or in the Command Palette.

1. **Image:** the latest built revision of each profile.
2. **Name:** the **final domain**, for example `erp.example.com`. It is also the Frappe site name and **cannot be changed
   later**: the database, files and configuration depend on it. Do not use temporary names.
3. **Mode:**
   - **Economy** (recommended): the site gets its own database and database user inside the server's shared MariaDB.
     The shared MariaDB 11.8 is created with the first Economy site. This uses less memory.
   - **Isolated**: the site gets its own MariaDB container, for important customers or large databases.
4. **Size:**

   | Size | Web workers | Memory (Economy / Isolated) | Use |
   |---|---|---|---|
   | Small (recommended) | 2 | ~1.1 / 1.5 GB | 5–10 concurrent users |
   | Medium | 4 | ~1.6 / 2.1 GB | |
   | Large | 8 | ~2.8 / 3.3 GB | |

   Every container has a memory limit, so one site cannot take memory from the others. One background worker handles
   all queues.
5. **Applications:** the applications in the image that should be installed. `frappe` is always installed.
6. **Administrator password:** used once to create the site and **not stored** by Baron. Keep it in your password
   manager.

Baron then shows the plan and asks for confirmation. The creation runs on the server and takes about 4 minutes; follow
it in the **Baron Sites** output. It continues even if VS Code is closed.

## Working with a site

| Command | What |
|---|---|
| **Open Site** | Opens the site in your browser through an **SSH tunnel** from your computer to `127.0.0.1` on the server. The site is not reachable from the internet before Phase 5 (domain + HTTPS). The tunnel stays open while VS Code runs |
| **Show Site Status** | State, containers and their status |
| **Show Site Creation Log** | The full creation log |
| **Start / Stop / Restart Site** | All containers of the site. Users are disconnected while it is stopped or restarting |
| **Remove Site…** | See below |

Container logs and terminals work as for any container (Infrastructure → Containers, group `baron-<slug>`).

Sites start again automatically after a server restart.

Every developer with SSH access to the server sees and manages the same sites, as with Remote-SSH.

## Updating a site (Phase 6)

**Get a newer version:** create a new revision of the profile with newer commits or another branch (**New Profile
Revision…**), then **Build Image…**.

**Update Site…** (on the site): choose the new image. Baron shows the version and commit changes of each application,
then the plan. On the server:

1. **A full backup first** (database and files), kept as `…-pre-update`. If it fails, nothing changes.
2. **The site is stopped:** users get no response for a few minutes.
3. **`migrate` runs with the new image;** then the new assets, the start, and a check.

If `migrate` fails, the site **stays stopped** with the error, because the old code must not run on a half-migrated
database. Then either:
- **Rollback Update…** (type the site name): database and files come back from the pre-update backup, and the previous
  image runs again. Anything written after that backup is lost.
- **Update again** with a fixed image.

Updating to an **older** version is refused (Frappe cannot migrate backwards); Rollback is the way back.

## Change Size…

Small, Medium or Large, without recreating the site: the containers restart with the new limits within seconds. The
memory is checked before a larger size is applied.

## Remove Unused Images…

Under **Sites**. It lists only the Baron images that no site uses. These are never offered:
- an image a site runs or is being updated to;
- an image a site needs for a rollback;
- the latest build of a profile.

Each removal is confirmed separately.

## Removing a site

**Remove Site…** always takes a **full backup first** (database and files) to
`/var/lib/baron/backups/<slug>/<UTC time>/` on the server. If the backup fails, nothing is removed.

- **Remove the site, keep its data** (recommended): containers and network are removed; volumes and the database are
  kept. The site shows as `removed`. You can delete its data later.
- **Remove the site AND DELETE its data**: needs a second confirmation (type `delete <site>`). The volumes, the
  database and the database user are deleted. This cannot be undone, except from the backup.

Backups are never deleted by Baron.

## Known limitations

- **PDF printing:** Baron images contain Chromium and no wkhtmltopdf. PDF printing in sites needs the deferred Frappe
  change (outside this project).
- **No domain or HTTPS yet:** that is Phase 5. Sites are reachable only through **Open Site**.
- **No scheduled backups or general restore yet:** that is Phase 7. Updates and Rollback are available (Phase 6).

## Measured (test VM: Ubuntu 24.04, 4 vCPU, 8 GB)

| | |
|---|---|
| New site with Baron ERP (Economy, Small) | 4–5 min |
| Memory of a fresh Economy site at idle | ~320 MB (+ ~250 MB for the shared MariaDB) |
| Memory of a fresh Isolated site at idle | ~420 MB (incl. its MariaDB ~150 MB) |
