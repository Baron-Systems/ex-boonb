# Development and release: New App, Dev Site, Staging, Deploy, Promote (Phase 10)

The whole path of a change, from an empty repository to production, from the extension:

```
New App ──► Dev Site (edit, commit, push) ──► Deploy to Staging ──► review ──► Promote to Production
                                                  ▲
                         Clone to Staging (a copy of production, e-mail muted) ─┘
```

Servers are marked in the extension as `test`, `staging` or `production` (Edit Server). Dev sites and staging copies are
only created on `test` / `staging` servers.

## GitHub

Baron uses **VS Code's own GitHub sign-in** (Accounts menu, scope `repo`). No `gh`, no personal token to paste, no key on
any server.

- The token is used only on this computer: GitHub REST API (create the repository, read branch heads and commit lists)
  and one `git push` through `GIT_ASKPASS` (a temporary 0700 script reading an environment variable). It is never in a
  command line, a URL, a file or a log.
- On a dev site, `git push` runs in VS Code over Remote-SSH: VS Code forwards the same sign-in to git on the server.

## New App (GitHub)…

Applications view → **New App (GitHub)…**: name (Python package), title, description, publisher, e-mail, license, owner
(your account or an organization), private / public. Then:

1. the files `bench new-app` creates for Frappe 16 are written to `~/BaronApps/<name>` (`baron.appsDir`):
   `pyproject.toml` (flit), `<name>/__init__.py` (`__version__`), `hooks.py`, `modules.txt`, `patches.txt`, one module
   named after the title, `config/`, `public/`, `templates/`, `www/`, `README.md`, `license.txt`, `.gitignore`;
2. an **empty** repository is created on GitHub (refused if the name exists);
3. the first commit is pushed (branch `main`);
4. the app is added to Applications — a private one with `auth: deployKey` and its SSH URL: set up its deploy key on each
   server (Applications → Set Up Deploy Key) before a build.

Then: New Profile Revision… (add the app) → Build Image → Install App… or Make Dev Site….

## Dev Site

**Make Dev Site…** (site menu) on a ready site of a test / staging server. Choose the applications you will edit:

- each one is copied **out of the site's image** — the exact commit it runs, with its git history — to
  `~<ssh user>/baron-dev/<site>/<app>/`; its `origin` is the repository's https URL, the branch the profile's branch;
- the working copies are owned by the SSH user (git, Remote-SSH) and writable by the containers (uid 1000, ACL — the
  `acl` package is needed when the SSH user is not uid 1000);
- they replace the image's `apps/<app>` in every container of the site (frontend read-only, for the assets);
- gunicorn runs with `--reload` (Python changes apply on save) and `developer_mode` is on (DocType changes made in the
  UI are written into the working copy).

**Open Dev Site in VS Code** opens `vscode-remote://ssh-remote+<user>@<host>/home/<user>/baron-dev/<site>` (Remote-SSH;
with another port or key, add a Host entry to `~/.ssh/config` and set it as the server's SSH config alias).
**Build Assets (dev apps)** runs `frappe build --app <app>` for JS/CSS changes.

Commit and push from VS Code. The dev site keeps the working copies through Update Site / Change Size (the compose
file is re-rendered with them). Removing the site keeps `~/baron-dev/<site>` (it may hold uncommitted work).

## Clone to Staging…

From any site (usually production) to a **new** site on a test / staging server, one confirmation (typed name):

1. a fresh backup of the original (the original keeps running and is never changed);
2. the image is copied to the staging server when it is not there (see Promote);
3. the staging site is created (Economy, small, same apps);
4. **before any data arrives**: `mute_emails = 1` and the scheduler off (`site-staging on`);
5. the backup is restored into it — and after every later restore into it, both are applied again.

Users and passwords are those of the original. Staging Mode Off… re-enables e-mail and the scheduler (typed confirmation).

## Deploy to Staging…

On the staging site: choose the application that changed (or frappe). Baron resolves the **newest commit of its branch**
(on the server, through the same checks as a profile), shows the commits since the running one (GitHub, when signed in),
and with one confirmation:

1. saves a new revision of the site's Framework Profile (only that application's commit changes);
2. builds its image on the staging server;
3. updates the staging site (pre-update backup → stop → migrate → start → check; Rollback Update… stays available).

## Promote to Production…

On the reviewed staging site: choose the production server and its sites. One typed confirmation, then:

1. **the same image** goes to production — `docker image save` on the staging server, the archive downloaded to this
   computer (sha256), uploaded in 8 MiB chunks to the production server's root-only staging area; it is loaded only after
   production checked the checksum and that the archive holds exactly `baron/frappe:<hash12>`, then the Baron labels
   and the image id (rebuilding would not guarantee the same Python packages);
2. each chosen site is updated with the safe update, one after another; **the first failure stops the rest**.

**Copy Image to Server…** does step 1 alone (e.g. to prepare a new production server without building there).

## Helper verbs (1.10.0)

| Verb | Risk | What |
|---|---|---|
| `image-export <h>` | change | `docker image save baron/frappe:<h> \| gzip` → `/var/lib/baron/images/<h>.tar.gz` (0600) + the build manifest |
| `image-read <h> <image\|manifest>` | read | the export as base64 lines (stream) |
| `image-upload <h> <image\|manifest> <chunk>` | read | one chunk to `/var/lib/baron/images/incoming/` (nothing loaded) |
| `image-import <h> <sha256>` | change | checksum; archive tags = exactly `baron/frappe:<h>`; `docker image load`; labels + image id checked (removed again on mismatch); build manifest + status recorded |
| `image-export-drop <h>` | change | deletes the export |
| `site-dev <site> <apps>` | change | working copies, compose with mounts and `--reload`, `developer_mode 1` (rolled back on failure) |
| `site-dev-build <site>` | change | `frappe build --app` per dev app |
| `site-staging <site> <on\|off>` | change | `mute_emails` + scheduler; re-applied after every restore |
