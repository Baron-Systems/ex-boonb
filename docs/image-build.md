# Building Frappe images (Phase 4d)

Baron builds one Docker image per **saved Framework Profile revision** on the server itself and tags it
`baron/frappe:<hash12>`. The first 12 hex characters are those of the profile hash. No registry is needed. Sites
(Phase 4e) will run from these images.

The security-relevant details (verbs, network rules, files) are in `docs/baron-helper.md`.

## 1.1.5: baron-builder/4

- **What changes:** `/3` plus yarn in the runtime stage:

  ```
  COPY --from=build /usr/local/lib/node_modules/yarn …
  ln -s ../lib/node_modules/yarn/bin/yarn.js /usr/local/bin/yarn
  ```

  Build Assets on a dev site runs `frappe build --app <app>`, which calls `yarn run production` and each app's own
  `yarn run build`.
- **Cache:** the build stage is unchanged, so it stays cached.
- **Pins:** a revision moving from `/3` to `/4` keeps its base image digest and Node pins.
- **Dev copies:**
  - Make Dev Site runs `yarn install` in the working copy of an app that has its own `package.json`. The image keeps
    `node_modules` for frappe only.
  - The install runs in a throw-away container of the site image as uid 1000, with only that copy mounted, using the
    npm registry the image was built with.

## 1.1.0: one Build Server, layered builds

- **Build Server.** The owner chooses ONE server (Set as Build Server; asked on the first build when none is chosen).
  Profiles live there and every image is built there. Other servers receive images by transfer (Copy Image, or
  automatically from New Site / Update Site / Add App / Update App): the same bytes, sha256 checked on both sides.
- **baron-builder/3** renders one layer per application, frappe first, then the profile's order:

  ```
  COPY apps/<app> → pip install -e apps/<app>; yarn (if package.json); echo <app> >> sites/apps.txt; frappe build --app <app> --production
  ```

  A layer names only its own application, so changing one application rebuilds it and the ones after it; the layers
  before come from the BuildKit cache. `.git` directories are moved out of the sources before the build and copied last
  from a separate build context (`--build-context gitdirs=…`): a fresh fetch writes a new `.git/index` each time, which
  would otherwise invalidate every application layer.
- **Pins kept.** Add App to Site, Update App and Deploy to Staging keep the base image digest and the Node tarball of the
  revision they start from (a newer `python:3.14-slim-trixie` digest would rebuild everything). New Profile Revision
  still resolves the newest pins.
- baron-builder/2 revisions and images keep working; a /2 revision is built with the /2 template.

## Before you build

- The server has a verified host key, has been prepared (4a), and has **Baron Helper 1.3.1** installed (`helper-verified`).
- A Framework Profile is saved (4c). Private applications need their deploy key set up (4b).
- The server needs at least **15 GiB of free disk** and **1.5 GiB of available memory**. The build refuses clearly
  otherwise.
  - Recommended: 4 vCPU and 8 GB of RAM.
  - A first Baron ERP build takes about 10–20 minutes. Measured on the test VM: see "Measured" below.
- The server needs outbound HTTPS to the configured sources: Docker Hub, nodejs.org, PyPI, npm, Debian and GitHub.

## Commands

| Command | Where | What |
|---|---|---|
| **Build Image…** | profile node (inline), Command Palette | Shows the build plan, asks for confirmation, starts the build on the server and follows its log in the **Baron Build** output. Closing the progress notification only stops watching |
| **Show Image / Build Status** | profile node | The image manifest, or the state and step of a running build |
| **Show Build Log** | profile node | The full log of the last build of that revision |
| **Cancel Image Build…** | profile node | Stops the build on the server and removes its temporary files |
| **Clear Build Cache…** | server node → tools | Deletes the BuildKit cache, after a typed confirmation. Images are kept |

The build runs in a systemd unit on the server (`baron-build-<hash12>`). Closing VS Code or losing the SSH connection
does not stop it. Run **Show Image / Build Status** or **Show Build Log** later, from any developer's VS Code.

If an image of the same revision already exists, **Build Image…** reuses it at once and builds nothing.

## What is in the image

| | |
|---|---|
| Base | `python:3.14-slim-trixie`, pinned by the profile's index digest |
| Python | 3.14 inside the image. The host's Python does not matter (Ubuntu 22.04 hosts have 3.10) |
| Node | the profile's Node 24 tarball, sha256-checked; Yarn 1.22.22; Node is kept for realtime (socket.io) |
| Layout | `/home/frappe/frappe-bench/{apps,sites,env,logs,config/pids}`, with no `bench` CLI |
| Assets | built once at image build time (`frappe build --production`) |
| PDF | Debian `chromium`, `fonts-noto-core` (Noto Naskh/Sans Arabic), `fonts-dejavu-core`, with the fontconfig cache prebuilt. **No wkhtmltopdf** |
| Tools | MariaDB client (backups/restore), `file` (restore checks), `git` |
| Process | `tini` is PID 1 and reaps exited processes, for example Chromium after a PDF job |
| User | `frappe` (uid 1000), never root |
| Not included | compilers and build headers (build stage only), SSH keys, credentials |

Run Frappe commands without `bench`:

```
cd /home/frappe/frappe-bench/sites
python -m frappe.utils.bench_helper frappe --site <site> migrate
```

## Settings (`baron.sources.*`, application scope)

| Setting | Default |
|---|---|
| `imageRegistry` | `docker.io/library` |
| `nodeDistUrl` | `https://nodejs.org/dist` |
| `pypiIndexUrl` | `https://pypi.org/simple` |
| `npmRegistry` | `https://registry.npmjs.org` |
| `debianMirror` | `https://deb.debian.org/debian` (security updates from `<mirror>-security`) |
| `buildkitImage` | `docker.io/moby/buildkit:buildx-stable-1` (digest pinned when the builder is created) |

- Invalid values are errors, never a silent fallback.
- A source on a private address (for example a mirror at `10.0.0.5`) is allowed for builds on that address and port
  only.
- A source that resolves to loopback, link-local/metadata, the build subnet or the server itself is refused.

Frappe also installs three libraries directly from GitHub, as its own `pyproject.toml` declares: `frappe/pypika`,
`frappe/gunicorn` and `frappe/air-datepicker`.

## The manifest

`/var/lib/baron/build/<hash12>/manifest.json` (shown by **Show Image / Build Status**) records:

- **Pins:** the profile, its hash and every commit; the base digest; the Node file and sha256; Yarn.
- **Contents:** what the verification found inside the image (Python, app versions, Chromium, fonts, uid, no wkhtmltopdf,
  no compilers); pip freeze; Debian package versions; `yarn.lock` hashes.
- **Build context:** the sources, the BuildKit version and flags, the build network and its exceptions, and timings.

Builds are **not reproducible**, and the manifest says so: Python dependencies are resolved at build time. The manifest
records what was actually installed.

## Troubleshooting

| Message | Meaning |
|---|---|
| `not enough free disk for a build …` / `… available memory …` | free space or memory first (for example **Clear Build Cache…** or unused images) |
| `source … resolves to …, which builds may never reach` | a `baron.sources.*` value points to loopback, metadata or the server itself |
| `image verification failed: …` | the image was built but does not meet the rules (for example an app is not importable); see the log |
| `docker build failed (see the build log)` | a download or compile step failed; the log names it. Blocked addresses appear in the server's kernel log as `BARON-BUILD-DROP` |
| `the network baron-build exists with unexpected settings` | someone changed the build network; remove it (as root) and build again |
| `a build of this profile is already running` | follow it with **Show Build Log**, or cancel it |

## Measured (test VM: Ubuntu 24.04, 4 vCPU, 8 GB, Docker 29)

| | |
|---|---|
| First build, Baron ERP + one private app (cold cache) | 10.5–11.5 min (fetch 20 s, build ~10 min) |
| Same revision again | instant (reused) |
| Image size | 2.97–3.18 GiB |
| New site + ERP inside the image | ~3 min; `migrate` ~33 s |
| Chromium peak memory during the PDF matrix | ~1.2 GB (all Chromium processes of one worker) |
| BuildKit cache after one build | ~5.9 GB (freed by **Clear Build Cache…**) |
