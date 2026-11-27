# Phase 10 — requirements checklist (approved plan, 2026-11-27)

- ☑ New App: scaffold (Frappe 16), EMPTY GitHub repo through VS Code's sign-in, first push (token via GIT_ASKPASS only), registry entry.
- ☑ Dev Site on test/staging servers: working copies from the image (git, https origin, branch), mounts, --reload, developer_mode;
  Open in VS Code (Remote-SSH); Build Assets.
- ☑ Clone to Staging: fresh backup, image copied when missing, mails muted + scheduler off before the data, restore; kept after restores.
- ☑ Deploy to Staging: new commit → profile revision → build → staging update (one plan).
- ☑ Promote: the SAME image (transfer with checks), sequential safe updates, stop at the first failure; Copy Image to Server.
- ☑ Helper 1.10.0 (policy 11); 1.9.0 in the known releases.
- ☑ Tests: helper, unit, local integration (New App with fake GitHub), vm10; FULL regression; real test on 192.168.88.73.
- ☑ Docs (development.md, baron-helper.md, overview.md, README), CHANGELOG; commit, tag, VSIX, SHA256, proof.

Delivered as 1.0.0 (2026-11-27). Found by the tests and fixed: scheduler off on new sites (since 4e); nginx kept a stale
backend address after restarts (real server); a killed build left its scratch Docker config. Not tested for real:
GitHub with the owner's account (needs permission), Let's Encrypt.
