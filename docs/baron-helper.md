# baron-helper — reference (1.0.0, helper 1.10.0, policy 11)

The **only** way the Baron SSH account reaches Docker on a managed server. Source: `helper/baron-helper.py` (Python ≥ 3.10,
standard library only). The extension embeds the exact source and its sha256 (`src/helper/helperSource.generated.ts`).

## Access model (0.5.2): like VS Code Remote-SSH

- **SSH access is the credential.** Every developer who can log in as the Baron account (`baron`) over SSH — each with
  their own SSH key in `~baron/.ssh/authorized_keys` — can use the helper's operations. There are **no per-computer keys,
  no registration and no sudo password per developer**. Adding a developer = adding their SSH key; removing one = removing
  their key.
- **Every change is confirmed in the extension** (SafetyGate: confirmation, typed name for destructive or shared-impact
  operations) and written to the developer's local audit log and to the server audit log.
- **The helper is installed once per server** (sudo password, explicit plan and confirmation).
- 0.5.0/0.5.1 used signed approvals (one key per computer). They were removed in 0.5.2 on request: they tied a server to one
  registered computer and are not needed when SSH access is the trust boundary.

## Why the helper

Membership in the `docker` group is root-equivalent: `docker run -v /:/host --privileged …` gives full root to anyone
holding the account's SSH key. With baron-helper the account is **removed from the `docker` group** and can only run a
fixed list of Docker operations with validated arguments, through one sudoers rule. SSH access to `baron` therefore lets a
developer manage containers, but **not** become root: no shell, no Docker passthrough, no `docker run`, no shells in
privileged or host-namespace containers, and no user-supplied Dockerfile, compose file, command or path.

## Files on the server

| Path | Owner | Mode | Content |
|---|---|---|---|
| `/opt/baron/bin/baron-helper` | root:root | 0755 | the program (sha256 verified at install and on every connect) |
| `/etc/baron/helper.json` | root:root | 0644 | `{"schema":1,"serverId","user","uid","gid"}` — no secrets |
| `/etc/baron/docker-config/` | root:root | 0700 | **must stay empty** (checked on every call; any content → the helper refuses to run) |
| `/etc/sudoers.d/baron-helper` | root:root | 0440 | the rule below (validated with `visudo -cf` before install) |
| `/var/log/baron/helper.jsonl` | root:root | 0600 | append-only audit (logrotate weekly, 12 kept) |
| `/etc/needrestart/conf.d/baron.conf` | root:root | 0644 | (Ubuntu with needrestart) never restart `baron-build-*` / `baron-site-*` after automatic updates — a restart would cancel a running build or site creation |
| `/run/baron-helper/dockercfg/` | root | 0700 | per-call / per-build empty Docker configs for `imagetools-inspect`, builds and `builder-prune` (tmpfs; removed after use, also after failure or cancellation) |
| `/var/lib/baron/build/<hash12>/` | root | 0700 | per build: `status.json`, `build.log`, rendered `Dockerfile`, `manifest.json`. Sources, key copies and `spec.json` are removed after success, failure and cancellation |
| `/var/lib/baron/buildx/` | root | 0700 | buildx state of the dedicated builder (`BUILDX_CONFIG`) — keeps `docker-config` empty |

The installation removes `/etc/baron/approval.json` left by 0.5.0/0.5.1.

## sudoers (exact)

```
# Managed by Baron Server Manager. Grants ONLY the root-owned helper, without password.
Defaults:baron !requiretty
Defaults:baron listpw=never
Defaults!/opt/baron/bin/baron-helper env_reset, !setenv, secure_path="/usr/sbin:/usr/bin:/sbin:/bin"
baron ALL=(root) NOPASSWD: /opt/baron/bin/baron-helper
```

The rule uses one absolute path, with no wildcards, no `ALL` command, no shell and no `sudoedit`. A command without an
argument list means "any arguments" in sudoers: **the helper itself** rejects everything outside its verb table.
`!setenv` makes `sudo PYTHONPATH=… baron-helper` fail. General password sudo of the account (used only for
preparation and installation) is not granted or changed by Baron. The integrity check warns about other passwordless
rules of the account and about any rule that names `docker` directly.

## Invocation

```
sudo -n /opt/baron/bin/baron-helper <verb> [positional…] [--flag [value]]
```

- **Arguments.** Every argument must be printable ASCII without spaces, at most 300 characters, and match its
  grammar exactly. A positional argument may not start with `-`. Unknown verbs, unknown or repeated flags, and missing
  or extra arguments → exit 64.
- **Docker execution.** Docker runs as `/usr/bin/docker` with an argv list (never a shell). The environment is
  **rebuilt**: `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `DOCKER_CONFIG=/etc/baron/docker-config` (empty), `LC_ALL=C`,
  `HOME=/root`. `imagetools-inspect`, every build and `builder-prune` use a fresh empty per-call `DOCKER_CONFIG` that is
  removed afterwards (buildx writes state such as `.token_seed` into its config directory; `/etc/baron/docker-config`
  must stay empty).
- **Self-check on every call.** The program, config and their directories must be root-owned, not group/other
  writable, and not symlinks; `docker-config` 0700 **and empty**; `/usr/bin/docker` root-owned and not group/other
  writable. The caller's `SUDO_UID` must equal the configured uid.
- **Limits.** Reads time out after 30 s, changes after 120 s, streams after 12 h at most. Output is capped at 16 MiB.
- **Exit codes.** 0 ok · 64 invalid request · 65 policy refusal · 69 Docker unavailable · 70 internal/integrity · 75 busy.

## Allowed operations (80 + 5 internal)

### Read — 18

| Verb | Arguments | Docker argv |
|---|---|---|
| `version` | – | – (version, policy, own sha256, serverId, user) |
| `docker-info` | – | `version --format {{json .}}` · `compose version --short` · `info --format {{json .}}` |
| `inventory` | – | `ps -aq --no-trunc` · `ps -a --no-trunc --format {{json .}}` · `container inspect -- <ids…>` (**Env values removed**) · `image ls --no-trunc --format {{json .}}` · `network ls --no-trunc --format {{json .}}` · `volume ls --format {{json .}}` · `stats --no-stream --no-trunc --format {{json .}}` |
| `events` | – | `events --format {{json .}} --filter type=container --filter type=image --filter type=network --filter type=volume` (stream) |
| `logs` | `<id>` `<tail>` `[--since <s>]` `[--follow]` | `logs --timestamps --tail <tail> [--since <s>] [--follow] -- <id>` (stream when `--follow`) |
| `imagetools-inspect` | `<registry-prefix>` `<logical-image>` | `buildx imagetools inspect <prefix>/<image> --format {{.Manifest.Digest}}` (per-call empty config; cloud-metadata names and obfuscated IP forms refused) |
| `audit-tail` | `<n>` | – (last n audit records) |
| `build-status` | `<hash12>` | – (status, unit state, manifest of a build) |
| `build-log` | `<hash12>` `[--follow]` | – (the build log; follows until the build ends) |
| `site-list` | – | – (every site record + whether its creation unit runs) |
| `site-status` | `<site>` | `compose -p baron-<slug> ps -a --format json` + the site record |
| `site-log` | `<site>` `[--follow]` | – (the creation log; follows until the creation ends or its unit is gone) |
| `backup-list` | `<site>` | – (backups with kind, size, versions; the schedule) |
| `backup-verify` | `<site>` `<backup>` | – (sha256 against the manifest, `gzip -t`, `tar -tf`) |
| `backup-read` | `<site>` `<backup>` `<file>` | – (one file of a backup as base64 lines; stream) |
| `backup-upload` | `<site>` `<upload>` `<file>` `<chunk>`; **stdin** base64 | – (appends one chunk, in order, to a root-only staging area; no approval: nothing is used before `backup-upload-finish`) |
| `images-unused` | – | `image ls baron/frappe`, plus for each image: used by a site (current image, update target, or needed for a rollback), latest build of a profile, removable |
| `proxy-status` | – | proxy state; ports 80/443 busy (and by what); ufw; the server's own addresses; per domain the certificate actually served (`openssl s_client` / `x509`: issuer, expiry) |

### Change / destructive (UI approval in the extension) — 26

| Verb | Risk | Arguments | Docker argv | Checks |
|---|---|---|---|---|
| `container-start` | change | `<id>` | `start -- <id>` | target resolved by inspect; must match exactly |
| `container-stop` | change | `<id>` | `stop -- <id>` | 〃 |
| `container-restart` | change | `<id>` | `restart -- <id>` | 〃 |
| `container-rm` | destructive | `<id>` | `container rm -- <id>` | never `--force` (running → Docker refuses) |
| `image-rm` | destructive | `sha256:<id>` | `image rm -- sha256:<id>` | never `--force`; a `baron/frappe` image a site runs, is updated to or needs for a rollback is refused (Phase 6) |
| `network-rm` | destructive | `<id>` | `network rm -- <id>` | predefined `bridge`/`host`/`none` refused |
| `volume-rm` | destructive | `<name>` | `volume rm -- <name>` | never `--force` |
| `exec-shell` | change | `<id>` `[--user frappe]` | `exec -it [--user frappe] -- <id> /bin/sh -c '<fixed: bash if present, else sh>'` | running, exact id, **exec policy** |
| `build-start` | change | `<profile>` `<rev>` `<registry>` `<nodeDist>` `<pypi>` `<npm>` `<debian>` `<buildkitImage>` | – (starts the systemd unit `baron-build-<hash12>` running `build-run`) | saved revision verified; image exists → reused; disk ≥ 15 GiB and RAM ≥ 1.5 GiB; source hosts checked (below) |
| `build-cancel` | change | `<hash12>` | `systemctl stop baron-build-<hash12>` (KillMode=mixed: the whole cgroup) | temporary files removed |
| `builder-prune` | destructive | – | `buildx prune --builder baron-builder --all --force` | images and manifests are kept; never automatic |
| `site-create` | change | `<site>` `<hash12>` `<mode>` `<tier>` `<apps>` `<registry>`; **stdin** `{"adminPassword"}` | – (starts the unit `baron-site-<slug>` running `site-run`) | image is a Baron image of the current template; apps exist in it; name free; memory and disk checked |
| `site-start` / `site-stop` / `site-restart` | change | `<site>` | `compose -p baron-<slug> start\|stop\|restart` | site ready; Economy: the shared MariaDB is started first |
| `site-domain` | change | `<site>` `<tls auto\|internal>` `<registry>` `[--www]` `[--email <e>]` | proxy compose `up -d` (first time), `network connect <site net> baron-proxy`, `caddy validate` + `caddy reload`, `frappe set-config host_name https://<site>` | site ready; ports 80/443 free (or already the proxy's); an invalid configuration is rolled back |
| `site-update` | change | `<site>` `<hash12>` `[--allow-version-label]` | job unit: pre-update backup → `compose stop` of every app container → `compose -f compose.next.yaml run --rm backend … migrate` (new image) → assets replaced from the new image → swap → `up -d` → ping | apps present in the new image; no downgrade; disk for the backup; failure → site stays stopped (`update-failed`) |
| `site-rollback` | destructive | `<site>` | job unit: stop → DROP/CREATE database (root, SQL on stdin) → `gunzip \| mariadb -u<site user>` (password through the environment) → files restored from the backup's tars → previous image → ping | a pre-update backup exists |
| `backup-now` | change | `<site>` | unit `baron-site-<slug>-backup-now` running `backup-run <site> manual` | site ready; disk ≥ 2 GiB |
| `backup-schedule` | change | `<site>` `<HH\|off>` `<keepDaily>` `<keepWeekly>` | writes `/etc/systemd/system/baron-site-<slug>-backup.{service,timer}` (daily HH:00, Persistent, ±5 min), `daemon-reload`, `enable --now` | 1–365 daily, 0–104 weekly |
| `backup-upload-finish` | change | `<site>` `<upload>` | staging verified against its manifest → `<UTC>-uploaded` | otherwise discarded |
| `site-restore` | destructive | `<site>` `<backup>` `[--allow-version-label]` | job unit: pre-restore backup → stop → DB recreated (root, stdin) + dump imported as the site user → files (renamed to this site) → `migrate` → start → ping | backup intact; not from newer code (frappe-only override with the flag) |
| `backup-delete` | destructive | `<site>` `<backup>` | backup folder removed | refused for the backup a Rollback needs, or one being restored |
| `monitor` | read | `[--certs]` | `/proc` + `statvfs` on the host; `ps -aq`, `container inspect` (state, restarts, OOM, limits; environment dropped), `stats --no-stream`; site states; with `--certs` the served certificates (`openssl s_client`) | – |
| `site-logs` | read | `<site>` `<lines 1–99999>` `[--service <svc>]` `[--since <t>]` `[--follow]` | `compose -p baron-<slug> logs --timestamps --no-color --tail <n> [--since] [--follow] [svc]` | services from a fixed list; follow ends when the client goes away |
| `site-applog` | read | `<site>` `[--file bench/<x>.log\|site/<x>.log]` `[--lines <n>]` | none (files read from the volume mountpoints): list, or the last lines (≤ 4 MiB) | every path component opened with `O_NOFOLLOW`; regular files only |
| `tunnel-up` | change | `<registry>`; **stdin** `{"token"}` | writes `/var/lib/baron/tunnel/token.env` (0600, dir 0700) and the template compose (cloudflared, pinned digest, read-only, `cap_drop: ALL`, no ports), `compose up -d`; the container re-joins the networks of tunnel sites | token grammar checked; unchanged token + running → nothing restarted |
| `site-tunnel` | change | `<site>` | `network connect <site net> baron-tunnel`, nginx config refreshed, `host_name https://<site>`; domain recorded `via: tunnel` | site ready, no other domain, connector running |
| `tunnel-down` | change | – | `compose down` of the connector, token file deleted | refused while a site uses the tunnel |
| `site-resize` | change | `<site>` `<tier>` | compose re-rendered with the new limits/workers, `up -d` (restored on failure) | memory check for the larger size |
| `site-domain-remove` | change | `<site>` | site file removed, `caddy reload`, `network disconnect`, `host_name` cleared | the site has a domain |
| `site-remove` | destructive | `<site>` `[--delete-data]` | backup (`frappe backup --with-files`, copied to `/var/lib/baron/backups/<slug>/<UTC time>`), `compose down [-v]`; with `--delete-data` also `DROP DATABASE`/`DROP USER` in the shared MariaDB | the backup must succeed or nothing is removed |

### Phase 9 — backup server, offsite backups, maintenance, applications (22)

| Verb | Risk | Arguments | What it does | Checks |
|---|---|---|---|---|
| `vault-init` | change | – | system account `baron-vault` (key login only, password `*`), `/var/lib/baron/vault-home/.ssh/authorized_keys` (root 0644), `/etc/sudoers.d/baron-vault` (`vault-receive *` only, validated with `visudo`), `/var/lib/baron/vault` (root 0700), `/etc/baron/vault.json` | warns when `sshd -T` shows AllowUsers/AllowGroups without the account or no public-key login |
| `vault-status` | read | – | free/total space, retention, every server (authorized or revoked) with sites, copies, bytes, newest | – |
| `vault-authorize` | change | `<server id>` `<name>` `<ed25519 public key>` | adds the key with `restrict,command="sudo -n …/baron-helper vault-receive <server id>"` | key grammar `AAAAC3NzaC1lZDI1NTE5AAAAI…` only |
| `vault-revoke` | change | `<server id>` | removes the key; the copies stay | – |
| `vault-list` | read | `<server id>` | the copies of one server (plain metadata) | – |
| `vault-verify` | read | `<server id>` `<site>` `<backup>` | sha256 + size of every stored file | – |
| `vault-read` | read | `<server id>` `<site>` `<backup>` `<file.gpg\|meta.json>` | one stored file as base64 lines (stream) | names from the backup grammar + `.gpg` |
| `vault-delete` | destructive | `<server id>` `<site>` `<backup>` | removes one copy | typed confirmation in the extension |
| `vault-retention` | change | `<days 1–999>` `<months 1–999>` | sets the retention and applies it now | newest copy and anything < 24 h always kept |
| `offsite-key` | change | – | creates `/var/lib/baron/offsite/id_ed25519` once (`ssh-keygen -t ed25519`); returns the public key and this server's id | – |
| `offsite-config` | change | `<host>` `<port>` `<vault name>`; **stdin** `{"knownHosts","passphrase"}` | writes the pinned host key, the backup key (0600) and `config.json`; test connection | `known_hosts` line grammar; key `[A-Za-z0-9_-]{43}`; `gpg` and `ssh` present |
| `offsite-status` | read | – | configuration, public key, last run, per site: last copy, last error, pending / sent backups | – |
| `offsite-test` | read | – | `ping` through the forced command | – |
| `offsite-push` | change | `<site\|all>` `[--backup <id>]` | starts the unit `baron-offsite` running `offsite-run` | one push at a time |
| `offsite-disable` | change | – | removes `/var/lib/baron/offsite` | refused while a push runs |
| `backup-import` | change | `<site>` `<upload>`; **stdin** `{"passphrase"}` | decrypts an uploaded offsite copy (`*.gpg`) with gpg (key in a root-only file under `/run`, deleted after), then exactly `backup-upload-finish` | wrong key / damaged file → refused, upload discarded |
| `backup-copy` | change | `<site>` `<backup>` `<other site>` | verified copy (hard links when possible) into the other site's backups as `<UTC>-uploaded`, `copiedFrom` in its manifest | source intact; sites differ |
| `site-check` | read | `<site>` | ping + users, DocTypes, tables, installed apps, maintenance mode, scheduler (a fixed Python snippet in the backend) | site ready and running |
| `site-maint` | change | `<site>` `<clear-cache\|maintenance-on\|maintenance-off\|scheduler-on\|scheduler-off>` | the matching fixed `frappe` commands in the backend | site ready and running |
| `site-migrate` | change | `<site>` | job unit (`maintaining`): `pre-maint` backup → stop worker + scheduler → `frappe migrate` → `up -d` → ping | failure → site stopped, `update-failed`, the backup to restore named |
| `site-app-install` | change | `<site>` `<app>` | job unit: backup → `frappe install-app <app>` → apps recorded | app in the image, not installed, not frappe |
| `site-app-uninstall` | destructive | `<site>` `<app>` | job unit: backup → `frappe uninstall-app <app> --yes --no-backup` | app installed, not frappe |

### Phase 10 — the same image on another server, dev sites, staging (8)

| Verb | Risk | Arguments | What it does | Checks |
|---|---|---|---|---|
| `image-export` | change | `<hash12>` | `docker image save baron/frappe:<h> \| gzip -1` → `/var/lib/baron/images/<h>.tar.gz` (0600) + `<h>.json` (build manifest) | Baron image of this template with a build manifest; free disk |
| `image-read` | read | `<hash12>` `<image\|manifest>` | the export as base64 lines (stream) | – |
| `image-upload` | read | `<hash12>` `<image\|manifest>` `<chunk>`; **stdin** base64 | appends one chunk to `/var/lib/baron/images/incoming/` (no approval: nothing is loaded before `image-import`) | in order; ≤ 30 GiB; stale uploads removed after 24 h |
| `image-import` | change | `<hash12>` `<sha256>` | `gzip -dc \| docker image load`; build manifest + `status.json` (done, transferred) recorded | sha256; the archive's `RepoTags` must be exactly `["baron/frappe:<h>"]`; manifest describes `<h>`; after the load: Baron labels and the image id (removed again on mismatch); staging files always deleted |
| `image-export-drop` | change | `<hash12>` | deletes the export | – |
| `site-dev` | change | `<site>` `<app,app…>` | copies each app out of the image (with `.git`) to `~<ssh user>/baron-dev/<slug>/<app>`, `origin` = https URL, branch from the profile, owner the SSH user + ACL for uid 1000; compose re-rendered with the mounts and `gunicorn --reload`; `developer_mode 1` | site ready, not a drill; apps installed and in the image; `setfacl` when the SSH user is not uid 1000; the target folder must not exist; rolled back on failure |
| `site-dev-build` | change | `<site>` | `frappe build --app <app>` per dev app, `clear-cache`, frontend restarted | a dev site, running |
| `site-staging` | change | `<site>` `<on\|off>` | on: `set-config mute_emails 1` + `disable-scheduler` (re-applied after every restore into the site); off: both back | site ready and running |

Sites named `drill-<id>.baron-drill.local` (restore drill) are removed without a pre-remove backup, their own backups are
deleted with them, and they are never sent offsite.

**Internal:** `build-run <hash12>`, `site-run <site>` and `backup-run <site> <manual|scheduled>` run only inside the units
started by `build-start` / `site-create` / `backup-now` or the backup timer
(refused when called through sudo, i.e. with `SUDO_UID`, or outside systemd). See "Image builds" and "Sites" below.
`offsite-run <site|all>` likewise runs only inside the `baron-offsite` unit. `vault-receive <server id>` runs only for
the `baron-vault` account of a prepared backup server (its `SUDO_UID` must be that account's uid, never the Baron account's),
through the forced command of a site server's key; it accepts `ping` and `put` (a new backup) and nothing else.

**Not available in any form:** `run`, `create`, `cp`, `commit`, `export`, `import`, `load`, `save`, `push`, `pull`,
`tag`, `build` with a caller-supplied Dockerfile/context/flag, `compose`, `plugin`, `swarm`, `service`, `secret`, `context`,
`system prune`, `update`, `network create/connect`, `exec` with an arbitrary command, and any caller-supplied Docker flag.
Compose/site verbs (4e) are reserved and will be added only with their own approval.

## Argument grammar

| Token | Rule |
|---|---|
| `<id>` | `[a-f0-9]{64}` (full ids only) |
| `sha256:<id>` | `sha256:[a-f0-9]{64}` |
| `<name>` (volume) | `[A-Za-z0-9][A-Za-z0-9_.-]{0,254}` |
| `<tail>` | `[1-9][0-9]{0,5}` and ≤ 100000, or `all` |
| `<s>` (since) | `[1-9][0-9]{0,5}[smh]` or `YYYY-MM-DD[THH:MM[:SS]][Z]` |
| `<registry-prefix>` | `host[:port][/path]`, lowercase (same rule as `baron.sources.imageRegistry`); host not a metadata name, not `169.254.*`/`0.*`, no octal/decimal/hex IP forms |
| `<logical-image>` | `python:[0-9]{1,2}.[0-9]{1,2}-slim-trixie` |
| `<n>` | `[1-9][0-9]{0,3}` |
| `--user` | `frappe` only |
| `<profile>` | `p-[a-z0-9][a-z0-9-]{1,38}[a-z0-9]` (an existing profile directory) |
| `<rev>` | `[1-9][0-9]{0,5}` |
| `<hash12>` | `[0-9a-f]{12}` |
| `<nodeDist>` `<pypi>` `<npm>` `<debian>` | `https://host[:port][/path]`, no credentials, query or fragment |
| `<buildkitImage>` | `registry/path:tag` (lowercase registry, no digest) |
| `<site>` | the final domain: lowercase, at least one dot, 4–63 characters (`erp.example.com`) |
| `<mode>` / `<tier>` | `economy`\|`isolated` / `small`\|`medium`\|`large` |
| `<apps>` | `none` or up to 20 comma-separated app names (`[a-z][a-z0-9_]{1,62}`) |
| `<tls>` | `auto` (Let's Encrypt) \| `internal` (Caddy's own CA: tests / private networks) |
| `--email` | an e-mail address (Let's Encrypt expiry notices) |

## Exec policy

A shell is refused (exit 65, with the reason) in a container that:

- is privileged;
- uses host `pid/ipc/userns/network/uts/cgroupns`;
- adds dangerous capabilities: `ALL`, `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `DAC_READ_SEARCH`, `NET_ADMIN`,
  `SYS_RAWIO`, `BPF`, `PERFMON`, `SYS_BOOT`, `MAC_ADMIN`, `MAC_OVERRIDE`;
- has host devices or `unconfined` seccomp/apparmor/systempaths;
- mounts a daemon socket;
- bind-mounts read-write one of `/`, `/etc`, `/root`, `/home`, `/var/lib/docker`, `/var/run`, `/run`, `/proc`, `/sys`,
  `/dev`, `/boot`, `/usr`, `/opt/baron/secrets`, `/opt/baron/bin`.

## Threat model

| Someone has | Result |
|---|---|
| SSH access to `baron` (a developer) | the 50 fixed operations, each confirmed in their extension; no root, no `docker run`, no privileged/host shells |
| Shell as `baron` without the extension | the same 50 operations by calling the helper directly — nothing more (no confirmation dialog, but still audited on the server) |
| Write access to a repository used in a profile | its code runs only inside BuildKit build containers, on the restricted build network (below) — never on the host |
| Root on the server | out of scope |
| Tampered helper / config / sudoers / group / docker-config | detected on connect (sha256, owners, modes, symlinks, `sudo -n -l`, groups, socket mode) → read-only, never auto-repaired; the helper itself refuses to run; "Install Baron Helper" (sudo password) rewrites Baron's files |
| Unrestricted `NOPASSWD: ALL` or other passwordless rules of the account | reported as a persistent warning |

**Audit with a shared account:** the server audit records the account (`baron`), not the person; each developer's
extension keeps its own local audit log. Use one SSH key per developer so access can be revoked individually.

## Docker access states (per server, detected read-only on connect)

| State | Condition | Allowed |
|---|---|---|
| `helper-verified` | every integrity check passes | all operations above |
| `helper-outdated` | a genuine previous release (exact known checksum: 1.0.0, 1.1.0, 1.2.0, 1.3.0, 1.3.1, 1.4.0) | read-only via the docker group if still a member, else nothing; offer upgrade |
| `legacy-group` | no helper, account in the docker group | **read-only**: inventory, live events, logs, preflight, builder resolution |
| `helper-integrity-failed` | helper present, any check fails | read-only via the docker group if still a member, else nothing |
| `none` | no helper, not in the docker group | nothing; offer "Install Baron Helper…" |

The restriction is enforced in the operation layer, before any confirmation is shown. Baron never installs the helper
silently and never falls back to direct Docker access.

## Image builds (Phase 4d)

Only from a **saved profile revision** (`/opt/baron/profiles/<id>/rev-N.json`, Phase 4c). The helper:

1. **Verifies** the revision again (schema, every field's grammar, the sha256 of its hash input). Only Python 3.14 and amd64
   are accepted (what the template supports).
2. **Fetches** each repository itself, as root, at the exact pinned commit, into `/var/lib/baron/build/<hash12>/src/apps/<name>`.
   - Git runs isolated: no system or global config, a fixed `known_hosts`, and no prompts.
   - Private apps use a **copy** of their deploy key (4b), which is deleted right after the fetch.
   - Nothing from the developer's computer is used.
3. **Renders the Dockerfile** from its own embedded template (`baron-builder/2`; 4e added nginx for the site frontend). A Dockerfile is never accepted from a
   developer or a repository. The template uses:
   - the base image pinned by the profile's digest;
   - the Node tarball checked against the profile's sha256;
   - pip, npm and Debian from the given sources;
   - no `bench` CLI (`python -m frappe.utils.bench_helper frappe build --production`);
   - a runtime stage without compilers: user `frappe` (1000), Debian Chromium, Noto Arabic fonts, MariaDB client, `file`,
     `tini` as PID 1, and no wkhtmltopdf.
4. **Builds** with
   `docker buildx build --builder baron-builder --load --provenance=false --sbom=false --network default`.
   - The build runs in the transient systemd unit `baron-build-<hash12>` (`KillMode=mixed`, 3 h maximum), so it survives
     SSH disconnects.
   - The builder is a dedicated `docker-container` buildx builder. Its BuildKit image digest is pinned at creation, it has
     no `security.insecure` entitlement, and its state lives in `BUILDX_CONFIG=/var/lib/baron/buildx`.
     buildx always allows `network.host` for container builders. Their "host" network is the BuildKit container's own
     network, which here is `baron-build`, behind the same firewall. The entitlement is used only if the client passes
     `--allow network.host` and the Dockerfile asks for `RUN --network=host`. Baron does neither; the VM test checks both.
5. **Verifies** the image with `--network none --read-only --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges`:
   - Python 3.14 and every app importable;
   - Chromium present and wkhtmltopdf absent;
   - Arabic fonts, `tini` and `setpriv` present;
   - no compilers.
6. **Writes `manifest.json`** with:
   - the commits, base digest, Node file and sha256, and Yarn;
   - pip freeze, Debian package versions and `yarn.lock` hashes;
   - the sources, BuildKit version, network policy and timings;
   - `reproducible: false` (Python dependencies are resolved at build time).
7. **Cleans up** in every case (success, failure, cancellation): the sources, key copies and `spec.json`. The build cache
   is kept; it is cleared only with `builder-prune`.

The image is tagged `baron/frappe:<hash12>`. If the tag already exists with the same profile hash label, `build-start`
reuses it and builds nothing.

### Build network (decision B: public internet only)

Build containers run on the bridge network `baron-build` (`10.210.255.0/24`, bridge `baron-build0`, **IPv6 off**). The
iptables chain `BARON-BUILD` (jumped to from `DOCKER-USER`) **logs and drops** traffic to:

| Range | What |
|---|---|
| 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 | private networks (other containers, LAN, VPC) |
| 127.0.0.0/8 | loopback |
| 169.254.0.0/16 | link-local, cloud metadata (169.254.169.254) |
| 100.64.0.0/10 | CGNAT |
| 224.0.0.0/4, 240.0.0.0/4, 0.0.0.0/8 | multicast, reserved |

- `INPUT -s 10.210.255.0/24 -j DROP` closes **the server itself** to builds, on all of its addresses.
- The kernel log prefix is `BARON-BUILD-DROP` (rate-limited to 30/min).
- Name resolution works (Docker's resolver). The rules act on the address actually connected to, so a public name that
  resolves to a private address (rebinding) is blocked too.
- Rules are added idempotently and never flushed while another build may run. Other containers and networks are not
  affected.
- An existing `baron-build` network with IPv6 or another subnet is refused, never reused.

**Private sources configured on purpose** (a registry, mirror or index on a private address, set in
`baron.sources.*`) get a narrow exception: `-d <ip>/32 -p tcp --dport <port> -j RETURN`, only for that address and port.
`build-start` refuses (exit 65), before anything runs, a source that resolves to any of these:
- loopback;
- link-local or metadata;
- multicast or reserved;
- the build subnet;
- one of the server's own addresses.

### Lifecycle

| | |
|---|---|
| Status / log | `build-status`, `build-log [--follow]`. The log is root-written; developers read it only through the helper. Following ends when the build ends, or when its unit is gone (server restart, killed); the status then says `failed` with the reason |
| Simultaneous starts | `build-start` holds a lock (`/var/lib/baron/build/.start.lock`) while it checks and starts: a second request for the same revision gets `exists` or "already running", never a half-prepared build |
| Cancel | `build-cancel` stops the unit. `build-run` then SIGKILLs its client process groups (buildx, git): the closed BuildKit session cancels the solve and its RUN processes. Any rest of the cgroup is killed by systemd (`KillMode=mixed`). Temporary files are removed |
| Resources | refused when free disk < 15 GiB or available memory < 1.5 GiB |
| Images in use | never deleted by the build verbs. `image-rm` never uses `--force`. Site references come in 4e |

## Sites (Phase 4e)

A site is one Docker Compose project `baron-<slug>`, where `<slug>` is the site name with `.` replaced by `-`. It runs
from one Baron image (`baron/frappe:<hash12>`, template `baron-builder/2` or later). The compose file and the nginx
configuration are rendered by the helper from its own templates. Developers choose only validated values: name, image,
mode, size and applications.

**Files (root only)**
- `/var/lib/baron/sites/<slug>/`, mode 0700, holds:
  - `site.json`: the record;
  - `compose.yaml` and `nginx.conf`;
  - `create.log`;
  - `secrets/`: the Isolated database root password.
- `/var/lib/baron/mariadb/`: the shared MariaDB (compose and root password).
- `/var/lib/baron/state.json`: subnets and ports in use.
- `/var/lib/baron/backups/<slug>/`: backups taken before removal, never deleted by Baron.

**Containers (same image; non-root uid 1000; `cap_drop: ALL`; `no-new-privileges`; memory limit; `restart: unless-stopped`)**

| Service | Command |
|---|---|
| backend | gunicorn, 2 / 4 / 8 workers by size |
| frontend | nginx from the same image; assets come from the image. The only published port: `127.0.0.1:<18000–18999>` |
| websocket | `node apps/frappe/socketio.js` |
| worker | one worker for `short,default,long` |
| scheduler | `frappe schedule` |
| redis-cache | Redis 7.4, `allkeys-lru`, no persistence (image pinned by digest at creation) |
| redis-queue | Redis 7.4, AOF, `noeviction` |
| db (Isolated only) | MariaDB 11.8, own volume and root password |

**Network.** Each site gets one bridge network with an explicit /27 from `10.210.0.0/16`. Subnets already used by Docker
and the build network are skipped. In Economy mode the shared MariaDB container `baron-mariadb` joins each site network
with the alias `db`, and sites never share a network with each other. Each Economy site has its own database and its
own user, with privileges on that database only; Frappe creates both.

**Secrets.**
- The Administrator password reaches the helper on stdin. It is written once to a root-only file, then to a per-run
  file (uid 1000, 0400) mounted read-only into a throw-away container that creates the site through Frappe's Python
  API. Both files are deleted in every case.
- It never appears on a command line, in the audit log, in a container configuration or in the journal; the VM test
  scans all of these.
- **No MariaDB root password ever reaches a site container** (since 1.4.1). Application code runs in the site image,
  including install hooks during creation. So the helper creates the site's database and user itself, with a random
  password of their own and privileges on that database only. It runs `docker exec -i` in the database container,
  with the root password in the environment and the SQL on stdin. Frappe then creates the site with `setup_db=False`,
  using only the site's own credentials. The VM test scans every application container (files, environment,
  configuration) for both root passwords.
- Database root passwords are generated on the server and stay in root-only files. They are never on a command line.

**Lifecycle.**
- `site-create` runs in the unit `baron-site-<slug>`, so it survives SSH disconnects. Its steps:
  1. pull and pin Redis and MariaDB;
  2. start Redis and the database;
  3. create the site and install the apps;
  4. start everything;
  5. check that `/api/method/ping` answers through nginx.
- `site-remove` always takes a backup first, and refuses if it fails. Without `--delete-data` the volumes are kept and
  the record says `removed`. With `--delete-data` the volumes, the database and the database user are deleted.
- No image used by a site is deleted by Baron's build verbs, and `image-rm` never uses `--force`.

## Domains and HTTPS (Phase 5)

One Caddy container per server, `baron-proxy`, is the only thing publishing ports 80 and 443. It uses the official
`caddy:2.10-alpine` image, pinned by digest when it is first created, and runs with `cap_drop: ALL` plus
`NET_BIND_SERVICE`, `no-new-privileges` and a 256 MB limit.

**Files and volumes**
- `/var/lib/baron/proxy/compose.yaml`.
- `/var/lib/baron/proxy/caddy/Caddyfile`: the global options (the optional ACME e-mail) and `import sites/*.caddy`.
- `/var/lib/baron/proxy/caddy/sites/<slug>.caddy`: one file per site domain.
- The proxy's volumes keep the certificates and its internal CA.

**Per site**
- `https://<site>` is reverse-proxied to that site's own frontend container (`baron-<slug>-frontend-1:8080`).
- The proxy joins **only** the networks of sites that have a domain, and leaves when the domain is removed.
- `www.<site>` (optional) redirects with 301 to the main name. HTTP redirects to HTTPS with 308 (Caddy's default).
- Frappe's `host_name` is set to `https://<site>`. The site's nginx passes the original scheme on, using
  `X-Forwarded-Proto` from the proxy.
- The site stays reachable through **Open Site** (SSH tunnel to `127.0.0.1`).

**Safety**
- Every change is checked with `caddy validate` before `caddy reload`. A configuration the proxy refuses is rolled back
  to the previous one.
- If ports 80/443 are used by anything else, the helper refuses and names what holds them; it never stops other
  services.
- ufw is reported, never changed.
- Removing a site removes its domain first.

**Certificates**
- `auto`: Let's Encrypt through Caddy (HTTP-01 / TLS-ALPN), renewed automatically. Before asking, the extension checks
  that every name resolves to the server: its own interfaces, not Docker bridges, plus the address used for SSH.
  Otherwise it refuses and shows the records to create.
- `internal`: Caddy's own CA, for tests and private networks. Browsers warn until its root is trusted.

## Updates (Phase 6)

**Update.** `site-update` runs as the site's job unit (`baron-site-<slug>`, protected from needrestart), so it survives
SSH disconnects.

1. **Pre-update backup:** `frappe backup --with-files`, copied to `/var/lib/baron/backups/<slug>/<UTC>-pre-update`. If it
   fails, nothing has changed and the site keeps running.
2. **Stop the site:** every application container stops (backend, websocket, worker, scheduler, frontend), so no old code
   writes to a database being migrated.
3. **Migrate** in a throw-away container of the new image, rendered from the current template.
4. **Refresh the assets:** the sites volume hides the image's `sites/assets`, so the old assets are deleted and the
   image's are copied in.
5. **Swap** the compose file, then start the site and ping it.
6. **If migrate fails,** the site stays stopped in state `update-failed`, with the error. The old code never runs on a
   half-migrated database.

**Rollback** (`site-rollback`) needs the pre-update backup.
- It recreates the database (root, SQL on stdin) and imports the dump with the **site's own credentials**, so no root
  password enters a site container.
- It restores the public and private files, then starts the previous image.
- Everything written after the backup is lost; the extension says so and asks for the site name to be typed.

**Rules**
- A downgrade (any installed app older in the new image) is refused; Rollback is the way back.
- The new image must contain every app the site uses.
- The image a site runs, is being updated to, or needs for a rollback cannot be removed, including by `image-rm`.
- The latest build of each profile is never offered for removal.

## Backups (Phase 7)

`/var/lib/baron/backups/<slug>/<UTC>-<kind>/` holds root-only files (0600) and `manifest.json` (sha256 and size of every
file, image, app versions, kind). Kinds: `manual`, `scheduled`, `pre-update`, `pre-restore`, `pre-remove`, `uploaded`.

**How a backup is taken**
1. `frappe backup --with-files` runs in the running backend; if the site is stopped, a throw-away container runs it.
2. The files are copied off the site's volume with a tar stream from a throw-away container.
3. The copy Frappe leaves inside the site is deleted.

**Retention** runs after each scheduled backup and touches **scheduled** backups only: it keeps the newest `keepDaily`
plus the newest of each of the last `keepWeekly` ISO weeks.

**Restore** uses the same path as Rollback:
- The database is recreated by the helper, and the dump is imported with the site's credentials.
- Files are extracted with paths renamed to the target site.
- A pre-restore backup is taken first; `migrate` runs after.
- A backup whose app versions are newer than the site's image is refused. `--allow-version-label` lets **frappe alone**
  be newer (a version-number correction), never another app.

## Commands

- `Baron: Install / Upgrade Baron Helper…` — once per server: plan, sudo password, typed confirmation.
- `Check Docker Access` — read-only.
- `Show Server Audit Log`.
- `Remove Baron Helper…` — sudo password. The rule is removed first, the audit log is kept, groups are unchanged.

## Recovery (manual, as root on the server)

- **Remove the helper by hand:**
  `rm -f /etc/sudoers.d/baron-helper /opt/baron/bin/baron-helper /etc/baron/helper.json`
- **Restore old docker-group access** (root-equivalent, not recommended): `usermod -aG docker <user>`
