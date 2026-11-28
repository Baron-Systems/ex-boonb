# Phase 11 (1.1.0) checklist

Plan: `proposals/phase-11-plan.md` (approved 2026-11-28; question 2 = A: pause before production).

## Build Server
- [x] `BuildServer` (VS Code global state, no default, asked once, changeable; backup / unverified servers refused)
- [x] `Set as Build Server` (server menu, Framework Profiles view menu, welcome button); `★ build server` on the server
- [x] Profile and build commands without a server → the Build Server
- [x] Shared **Framework Profiles** view (Build Server's profiles; same commands); other servers show "Framework Profiles (local)" only when they have some
- [x] `Move Profiles to Build Server…` (in order; a profile with another history there is not copied)

## Automatic image copy
- [x] `imageSupply`: own images first, then the Build Server's ("copied when used")
- [x] New Site / Update Site: copy before the site's own confirmation (one click; typed on production)

## Layered build (helper 1.11.0, baron-builder/3)
- [x] One layer per application; `frappe build --app` only when `<app>/public` exists
- [x] `.git` from a separate build context, copied last
- [x] baron-builder/2 revisions build with the /2 template; /2 images run sites
- [x] Pins (base image digest, Node) kept by Add App, Update App, Deploy to Staging
- [x] KNOWN_HELPER_RELEASES += 1.10.0

## Add App to Site… / Update App…
- [x] Add App: revision (identical one reused) → build → copy → update → install; one approval; app in image = install only
- [x] Update App: every site on every server; one revision per profile; test/staging → pause (type `production`) → production; first failure stops
- [x] Report document

## Tests
- [x] Unit: phase11 (8), phase4d template tests for both builders
- [x] Helper: layered build + /2 compatibility
- [x] VM: vm4d (layered build, cached rebuild 4c: 3.0 min, frappe/erpnext CACHED), vm11 5/5 (two servers)
- [x] Targeted regression: vm4e 7/7, vm6 6/6, vm10 6/6 (bundle a1541cb5…)
- [x] Real test on 192.168.88.73: 4/4 (Build Server set, p-real1 rev 3 baron-builder/3, same bundle a1541cb5…)

## Delivery
- [x] CHANGELOG, user manual (6.0, 13, 16.0, quick reference), image-build.md
- [ ] Commit, tag v1.1.0, VSIX + SHA256, tested = shipped proof, Arabic report
