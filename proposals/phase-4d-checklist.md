# Phase 4d — requirements checklist (built from every 4d decision on record)

Status legend: ☐ open · ☑ done (with evidence in the delivery report).

## Scope and boundaries
- ☑ Build a Frappe image on the VPS from a saved Framework Profile revision (4c); tag `baron/frappe:<hash12>`; reuse by hash.
- ☑ Only the confirmed Baron repos in tests: `Baron-Systems/frappe` `version-16+`, `Baron-Systems/erp` `trade`. Do not invent others.
- ☑ No production servers; no push/merge; 0.4.1 and 0.5.x tags unchanged; PDF patch and version patch stay separate.
- ☑ No site creation in the product (that is 4e) — sites appear only in the smoke test.

## Build
- ☑ Python 3.14 inside the image, independent of the host Python (22.04 hosts have 3.10).
- ☑ No `bench` CLI: layout + `python -m frappe.utils.bench_helper`.
- ☑ Dockerfile rendered by the helper from its embedded template — never accepted from a user or a repository.
- ☑ Sources fetched at the exact pinned commits (deploy keys for private apps, 4b); hash of the saved revision verified first.
- ☑ Base image pinned by digest; Node tarball verified by sha256; npm/yarn/pip/apt from the configured sources (`baron.sources.*`, incl. new `debianMirror`).
- ☑ GitHub library dependencies of Frappe (frappe/pypika, frappe/gunicorn, frappe/air-datepicker) allowed and documented.
- ☑ Runtime image: non-root user 1000, logs/pids dirs, fontconfig cache, `file`, MariaDB client, Chromium (Debian), Arabic fonts; no wkhtmltopdf; no compilers.
- ☑ Long build survives SSH disconnects (systemd unit on the server).
- ☑ Disk/RAM check before building (refuse clearly when too low).

## Security
- ☑ The helper stays a fixed-verb tool: new verbs validated, audited; nothing caller-supplied reaches Docker as free text.
- ☑ Repository code runs only inside BuildKit build containers — never on the host.
- ☑ No SSH keys or credentials in build args, environment, Dockerfile, context or image layers; scan layers and build logs.
- ☑ Builder without `security.insecure`. `network.host` is the buildx default for container builders and equals `baron-build` here; it is never requested (no `--allow`, template without `--network=host`).
- ☑ Build network (decision B): deny private, loopback, link-local (cloud metadata), CGNAT, multicast and the server itself; IPv4 and IPv6; public internet allowed; denials logged; failures clear. Private source hosts that are explicitly configured are allowed.
- ☑ Tests: direct IP to private/metadata/host, IPv6, a hostname that resolves to a private address (rebinding-style), public sources still work.

## Lifecycle
- ☑ Status, live log, cancel (kills the whole unit cgroup), cleanup of temporary files/credentials after success, failure and cancellation.
- ☑ No automatic deletion of shared build cache; `builder-prune` only on explicit approval.
- ☑ Never delete an image a site uses (no sites yet; rule recorded for 4e).

## Manifest
- ☑ Records commits, base digest, Node version/sha256, Yarn version, pip freeze, npm lock hashes, Debian package versions (Chromium, fonts, MariaDB client), sources used, builder/BuildKit versions, timings.
- ☑ Never claims reproducible builds.

## PDF (patch B, tested only in the isolated environment)
- ☑ All documented call sites; Arabic, RTL, private images, headers, footers, **page numbers**, password-protected PDFs.
- ☑ No runtime internet, no Chromium download; `chromium_path`/Debian Chromium used.
- ☑ Fix found in the prototype: page-number placeholders are not filled on the Chromium path.
- ☑ Chromium memory per PDF worker measured (input for RAM tiers).

## Version correction (16.23.0 → 16.19.0)
- ☑ Review minimum Frappe requirements of Baron apps (only `erp`: `frappe >=16.0.0,<17.0.0`).
- ☑ Validate in the isolated build (overlay), not pushed.

## Smoke test (isolated VM)
- ☑ Create site, install ERP, migrate, DB checks, PDF, backup, restore, cleanup.

## Tests and delivery
- ☑ Helper Python tests, unit, local integration, VM build suite (8 GB / 4 CPU / 80 GB VM), cancellation, secrets scan.
- ☑ Full regression: 4d.0, Phase 3, 4a, 4b, 4c.
- ☑ Docs (`docs/baron-helper.md`, build doc), CHANGELOG, README.
- ☑ Commit, tag, VSIX, SHA256, proof that the tested build equals the delivered VSIX (see the delivery report).

## Evidence (2026-11-25)
- VM build suite `npm run test:vm4d` (baron-test-build, clean snapshot): **10/10**. Notes: `test/vm/last-run-notes-4d.txt`.
- Regression (clean snapshots): vm4d0 14, Phase 3 19, 4a 13, 4b 14, 4c 14 — all with helper 1.3.0 sha `0059acbc…cbb5`.
- Local: helper Python 28, unit 435, integration 40 (84 VM tests pending outside a VM run), lint clean.
- Found and fixed by the VM runs:
  - The helper refused scp-like Git URLs with an absolute path.
  - buildx wrote `.token_seed` into `/etc/baron/docker-config`; builds now use a per-build empty config.
  - Cancel waited 60 s; it now kills the client processes at once.
- Deferred (user, after the project): PDF patch and version patch stay outside the repository.

## 0.6.1-4d (after the review, 2026-11-25)
- Live build log ends when the build unit is gone (restart/kill); status `failed` with the reason.
- `build-start` under a lock: simultaneous starts of one revision → one build, the other "already running".
- Tests:
  - helper Python 30;
  - unit 435, local integration 40;
  - VM build tests 1, 6, 7 and the new 7b pass;
  - vm4d0 14 (upgrade 1.3.0 → 1.3.1 included).
- Helper 1.3.1 sha `0930c21b…94bb`.
