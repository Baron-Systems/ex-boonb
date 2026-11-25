# Phase 4e — requirements checklist (from the approved plan and decisions of 2026-11-25)

Status legend: ☐ open · ☑ done (evidence in the delivery report).

## Scope
- ☑ New Site wizard: image (built profile), name = final domain (warned: cannot change), mode, size, apps, Administrator password, plan, approval.
- ☑ Sites section: list, state; Open Site, Status, Creation Log, Start/Stop/Restart, Remove.
- ☑ Out of scope: domain/SSL/proxy (5), updates (6), scheduled backups/restore (7). PDF depends on the deferred Frappe change.

## Decisions
- ☑ Open Site through an SSH tunnel only; frontend published on 127.0.0.1 on the server; nothing public.
- ☑ Sizes Small (default) / Medium / Large; memory limit per container; memory and disk check before creation.
- ☑ Economy (default; shared MariaDB 11.8 LTS, own DB + user per site) and Isolated (own MariaDB).
- ☑ One network per site (explicit /27 from 10.210.0.0/16); shared MariaDB joins each Economy site network.
- ☑ Two Redis per site (cache allkeys-lru, queue noeviction); websocket; restart unless-stopped.
- ☑ Remove: backup first (kept), typed site name; deleting data is a second, separate confirmation.

## Security
- ☑ Everything through fixed helper verbs; compose/nginx from the helper's templates only; caller supplies validated values only.
- ☑ Site files root-only (/var/lib/baron/sites, mariadb, backups); containers non-root, cap_drop ALL, no-new-privileges.
- ☑ Administrator password: stdin → root-only file → read-only mount into a throw-away container; never on a command line, audit, container config, journal or disk afterwards (scanned).
- ☑ DB root passwords generated on the server, root-only; never on a command line.
- ☑ Sites cannot reach each other's containers; DB grants only on the site's own database.
- ☑ Multi-developer: any developer with SSH access manages the same sites (Remote-SSH model).

## Image
- ☑ nginx added to the runtime image (frontend from the same image; assets always match); template baron-builder/2.

## Tests and delivery
- ☑ Helper Python, unit, local integration, VM suite (create Economy + Isolated, tunnel, isolation, stop/start/restart, second developer, reboot, remove keep/delete, leftovers, leak scan).
- ☑ Regression once at delivery: 4d (selected), 4d.0, Phase 3, 4a, 4b, 4c.
- ☑ Docs (docs/sites.md, docs/baron-helper.md), CHANGELOG, README.
- ☑ Commit, tag, VSIX, SHA256, proof that the tested build equals the delivered VSIX.

## Evidence (2026-11-25)
- VM suite `npm run test:vm4e` (baron-test-build, clean snapshot, image built in the suite): **7/7**. Notes: `test/vm/last-run-notes-4e.txt`.
  - Economy site with Baron ERP ready in about 5 min.
  - Leak scan (files, journal, container configurations, processes): 0/0/0/0.
  - Sites cannot reach each other: connect_ex 11.
  - Sites come back after a reboot.
  - Removal with data kept, then with data deleted.
- Regression (clean snapshots, helper 1.4.0 sha `3ddfc1ad…ebe2`):
  - vm4d0 14, Phase 3 19, 4a 13, 4b 14, 4c 14;
  - 4d build tests 1, 6, 7 and 7b on the new template.
- Local: helper Python 37, unit 471, integration 40, lint clean.
- Found and fixed on the VM:
  - Docker Hub digests are recorded under the short name.
  - Removing a site whose creation failed before compose existed did not work.
  - MariaDB readiness has to be checked over TCP (first-start init server).
  - The helper (100 KB) no longer fit one install argument; it now travels gzip-compressed, with the sha256 checked
    after decompression.
- Not a leak: the first scan found the password only in the journal lines of the test's own `sudo` scan commands; the
  scan now reads its needle from a file.

## 0.7.1-4e (after the 4e review, 2026-11-25)
- No MariaDB root password reaches a site container: the helper creates the site database and user (SQL on stdin,
  root password through the environment); Frappe runs with `setup_db=False`. VM scan of the 10 application containers
  (files, environment, configuration): 0/0/0.
- needrestart: the install adds `/etc/needrestart/conf.d/baron.conf` (Baron build/site units are never restarted after
  automatic updates). Found by the VM: unattended-upgrades + needrestart cancelled a site creation.
- Tests (targeted, per the approved policy):
  - VM sites suite 7/7;
  - vm4d0 14 (helper 1.4.1 and the new install script);
  - helper Python 37, unit 472, local integration 40.
  The other phases are untouched by this change.
