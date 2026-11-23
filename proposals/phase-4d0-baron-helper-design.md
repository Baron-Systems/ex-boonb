# Phase 4d.0 — `baron-helper`: least-privilege Docker access (design for review)

Status: **design only — not implemented.** Baseline: 0.4.1 (unchanged). Test VMs only.
Decisions D1–D5 are resolved in `phase-4d0-final-plan.md`, which takes precedence where the two differ.

## 1. Problem and goals

Today the Baron SSH account is in the `docker` group, which is root-equivalent:

- `docker run -v /:/host --privileged …` gives full host root to anyone holding the SSH key.
- "Only intended operations" is enforced only by the extension (the operation catalog), not by the server.

**Goals**

1. The Baron account can reach Docker **only** through a root-owned helper that executes a **fixed set of verbs**
   with **validated arguments** and **no shell**. It is removed from the `docker` group.
2. The helper can never become a general root command executor. There is no passthrough of Docker arguments, and no
   user-supplied Dockerfile, compose file, command line or path outside fixed roots.
3. Approved functionality of Phases 3–4c is preserved: inventory, live events, logs, start/stop/restart, the removal
   rules, the container terminal and builder resolution.
4. Change and destructive verbs require a **signed, single-use approval** that the extension creates only after the
   UI confirmation. Holding the SSH key alone allows read operations only.
5. A root-owned server-side audit log is kept, plus the existing local audit log.
6. The same design covers later phases: image build (4d), compose projects for sites (4e+) and one-off Frappe commands.
   These are designed here and implemented in their own phases.

**Non-goals**

- Protecting against an attacker who already has root on the server.
- Protecting against an attacker who controls the user's VS Code with its SecretStorage unlocked: that attacker can do
  whatever the user can.
- Rootless Docker.

## 2. Threat model

| Attacker has | Today (docker group) | With baron-helper |
|---|---|---|
| Baron SSH private key (stolen file, rogue process using the agent) | full host root | read-only Docker views, plus the account's own non-root shell. **No** change/destructive verb (no approval key). |
| Shell as the Baron account on the server | root (docker group) | same as above. Cannot modify the helper, its config or sudoers (root-owned). |
| Malicious application repository (setup.py, postinstall, build hooks) | build runs as… root-capable Docker | runs **only inside BuildKit build containers** (unprivileged, no host mounts, no Docker socket, no secrets). The helper never runs repository code on the host. |
| Compromised container (e.g. web app RCE) | container escape only via Docker misconfig | site containers are created only from policy-checked compose projects (non-root, no-new-privileges, no host mounts, no extra caps). |
| Client machine + unlocked SecretStorage | everything | everything the policy allows — still **never** privileged containers, host mounts or arbitrary root commands. |

## 3. Account model

- `baron`, a dedicated account: SSH key only, no password login over SSH.
- It is removed from the `docker` group when the helper is installed.
- **sudo model (decision D1):**
  - **L1 (recommended now):** the account keeps **password-protected** sudo, used only for bootstrap operations that already require the user to type the sudo password every time and are never stored: Docker install, Baron prepare, helper install/upgrade. It also gets one NOPASSWD rule, for the helper only.
  - **L2 (later, optional):** the "Lock down server" command removes general sudo from `baron`. Bootstrap operations then need a separate admin account.
- Sudoers file `/etc/sudoers.d/baron-helper` (0440 root, validated with `visudo -cf` before it is moved in place):

  ```
  Defaults:baron !requiretty, listpw=never, env_reset
  baron ALL=(root) NOPASSWD: /opt/baron/bin/baron-helper
  ```

  The rule names an exact path with no wildcards. `sudo` passes argv without a shell.

## 4. Helper architecture

| Item | Value |
|---|---|
| Program | `/opt/baron/bin/baron-helper`. Python ≥ 3.10 (Ubuntu 22.04 = 3.10, 24.04 = 3.12), standard library only, single file, shebang `#!/usr/bin/python3 -I -S` (isolated: ignores `PYTHON*` env, user site, cwd). |
| Ownership | file `root:root 0755`. `/opt/baron` and `/opt/baron/bin` are `root:root 0755`. On every call the helper refuses to run if any path component of itself or its config is writable by a non-root user or is a symlink. |
| Config | `/etc/baron/helper.json` (`root:root 0644`): Baron uid/gid, server id, allowed roots, limits. No secrets. |
| Approval key | `/etc/baron/approval.key` (`root:root 0600`), 32 random bytes (see §9). |
| Server audit log | `/var/log/baron/helper.jsonl` (`root:root 0600`), opened with `O_APPEND`, logrotate weekly, keeps 12 weeks. |
| Runtime state | `/run/baron-helper/` (`root 0700`): nonces, running streams/builds. tmpfs, so it is cleared on reboot. |
| Docker CLI | executed by absolute path `/usr/bin/docker`. The environment is **replaced** (not inherited): `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `DOCKER_CONFIG=/etc/baron/docker-config` (root-owned, empty, so there is no credential-helper execution), `LC_ALL=C`. No `DOCKER_HOST`, `DOCKER_CONTEXT` or `BUILDKIT_*` from the caller. |
| Execution | `subprocess` with an **argv list**, `shell=False`, `close_fds=True`, `stdin` only where defined, fixed timeouts, bounded output (default 16 MiB per call). |
| Integrity | The extension embeds the exact helper source and its sha256. On connect (read-only, as `baron`) it checks the file hash, owner and mode of the helper, its directories and the config, and `sudo -n -l`, which must list exactly the helper rule. On any mismatch Docker operations are **blocked**, the server is marked "helper integrity failed", and nothing is repaired automatically. |

## 5. Invocation protocol

```
sudo -n /opt/baron/bin/baron-helper <verb> [--request-id <uuid>] [--approval <token>] [args...]
```

- `verb` comes from a fixed table. Unknown verb → exit 64, audited.
- Arguments are positional or fixed flags, each validated by a per-verb schema (§7). Anything extra → exit 64.
- Structured input (build spec, compose spec) is JSON on **stdin**:
  - at most 256 KiB;
  - parsed with a strict schema: unknown keys are rejected and types are checked.
- Output:
  - JSON lines on stdout: `{"ok":true,"data":…}` or `{"ok":false,"code":"…","message":"…"}`;
  - streams emit one JSON object per line.
- Exit codes:
  - 0 ok;
  - 64 usage/validation;
  - 65 policy refusal;
  - 66 approval missing/invalid;
  - 69 Docker unavailable;
  - 70 internal;
  - 75 busy/limit.
- The helper refuses to run when `SUDO_UID` ≠ the configured Baron uid (direct root use is allowed, for diagnostics).

## 6. Verb catalogue

R = read, C = change, D = destructive. Every C/D verb requires `--approval` (§9). Every verb is audited.

### 6.1 Phase 3 parity (implemented in 4d.0)

| Verb | Args (validated) | Exact Docker argv | Risk | Notes |
|---|---|---|---|---|
| `version` | – | – | R | helper version + sha256 + policy version |
| `challenge` | – | – | R | returns a 128-bit nonce (TTL 120 s) for an approval |
| `docker-info` | – | `docker version --format {{json .}}`, `docker info --format {{json .}}` | R | used by preflight / install check |
| `inventory` | – | `docker ps -aq --no-trunc`; `docker inspect <ids…>`; `docker image ls --no-trunc --format {{json .}}`; `docker network ls --no-trunc --format {{json .}}`; `docker volume ls --format {{json .}}`; `docker stats --no-stream --no-trunc --format {{json .}}` | R | `inspect` output is **filtered**: `Config.Env` and `HostConfig.*Secrets*` are replaced by key names only (values never leave the server). |
| `events` | – | `docker events --format {{json .}} --filter type=container --filter type=image --filter type=network --filter type=volume` | R | stream (§10) |
| `logs` | `<container-id>` `<tail 1–100000>` `[--since <RFC3339 or 1–9999[smhd]>]` `[--follow]` | `docker logs --timestamps --tail N [--since S] [--follow] -- <id>` | R | stream (§10) |
| `imagetools-inspect` | `<registry-prefix>` `<logical-image>` | `docker buildx imagetools inspect <prefix>/<image> --format {{.Manifest.Digest}}` | R | same regexes as 0.4.1 (`IMAGE_REGISTRY_RE`, `python:<x.y>-slim-trixie`) |
| `container-start` / `-stop` / `-restart` | `<container-id>` | `docker start\|stop\|restart -- <id>` | C | target resolved to a full id first (§7.3) |
| `container-rm` | `<container-id>` `--confirm <full-id>` | `docker container rm -- <id>` (never `--force`) | D | |
| `image-rm` | `<sha256:image-id>` `--confirm <id>` | `docker image rm -- <id>` (never `--force`) | D | |
| `network-rm` | `<network-id>` `--confirm <id>` | `docker network rm -- <id>` | D | refuses `bridge`, `host`, `none` |
| `volume-rm` | `<volume-name>` `--confirm <name>` | `docker volume rm -- <name>` (never `--force`) | D | |
| `exec-shell` | `<container-id>` `[--user frappe]` | `docker exec -it -- <id> /bin/sh -c 'command -v bash >/dev/null && exec bash -l \|\| exec sh -l'` (fixed literal) | C | interactive (§11); only on containers passing the exec policy (§8) |
| `audit-tail` | `<n 1–1000>` | – | R | last n records of the server audit log (for the UI) |

### 6.2 Designed now, implemented in later phases (each needs its own approval)

| Verb | Phase | Shape |
|---|---|---|
| `build-start` / `build-status` / `build-cancel` / `build-log` | 4d | The JSON spec contains profile id, revision, hash, the 0.4.1 sources and the context name. The helper **renders the Dockerfile itself** from its embedded template (`baron-builder/N`) and never accepts one. Context is restricted to `/opt/baron/build/<hash>/src` (§12). The tag is forced to `baron/frappe:<hash12>`. Runs in a root systemd unit `baron-build-<hash12>.service`; cancel = `systemctl stop` (whole cgroup). |
| `image-verify` | 4d | runs the built image with `--network none --read-only --user 1000 --cap-drop ALL --security-opt no-new-privileges` and a **fixed** verification command embedded in the helper |
| `project-up` / `project-down` / `project-ps` | 4e | the compose project exists only under `/opt/baron/sites/<slug>/`. The helper renders the compose file from a JSON spec, then validates `docker compose config --format json` against the policy (§8.2) before every `up`. |
| `site-cmd` | 4e | `docker compose run --rm <service> python -m frappe.utils.bench_helper frappe --site <site> <subcommand>`, where the subcommand comes from an allowlist: `migrate`, `backup`, `restore`, `install-app`, `uninstall-app`, `set-config` (keys allowlisted), `new-site`, `list-apps`. Arguments are validated per subcommand. |
| `builder-prune` | 4d | `docker builder prune --force --filter until=<h>` only on explicit approval (never automatic) |

**Not available, in any form:**
- `docker run`, `create`, `cp`, `commit`, `export`, `import`, `load`, `save`;
- `push`, `pull` of mutable refs (pull is only by digest, inside build);
- `tag` outside `baron/`;
- `plugin`, `swarm`, `service`, `secret`, `context`, `system prune`, `update`;
- `network create/connect` (only via validated compose projects);
- `exec` with an arbitrary command;
- any flag supplied by the caller.

## 7. Input validation and injection protection

### 7.1 Principles

1. **Allowlist, not escaping.**
   - Every argument has a regex or type with a maximum length.
   - Arguments starting with `-` are rejected unless they are one of the verb's fixed flags.
   - NUL, newline, CR, control and non-ASCII characters are rejected everywhere.
2. **No shell anywhere.**
   - argv lists only. The only literal script is the `exec-shell` command above, which is constant.
   - `--` precedes every positional Docker argument.
3. **Canonical targets.**
   - Ids and names are resolved through `docker inspect --format {{.Id}}` to a full 64-hex id.
   - The action then uses the full id, which closes the gap where a name is swapped between check and use.
4. **Bounded resources.** Each verb has a timeout, output cap, concurrency cap per verb (e.g. 16 streams, 1 build) and stdin size cap.

### 7.2 Patterns

| Type | Regex / rule |
|---|---|
| container id | `^[a-f0-9]{12,64}$` (resolved to 64) |
| container name (input alias) | `^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$` → resolved to id |
| image id | `^sha256:[a-f0-9]{64}$` |
| network id | `^[a-f0-9]{12,64}$` |
| volume name | `^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$` |
| tail | integer 1–100000 |
| since | `^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$` or `^[1-9]\d{0,3}[smhd]$` |
| registry prefix / logical image | 0.4.1 `IMAGE_REGISTRY_RE`; `^python:\d{1,2}\.\d{1,2}-slim-trixie$` (later phases extend the list of logical images, e.g. `mariadb`, `redis`, `nginx`, only with exact patterns) |
| request id | UUID v4 |
| approval token | base64url, ≤ 512 chars |
| JSON specs | strict schema; strings re-validated by the same regexes; paths are **never** accepted, only names that the helper maps to fixed roots |

### 7.3 Fuzz corpus (tests)

Every argument position is run against these:

- `;id`, `$(id)`, `` `id` ``, `|id`, `&&id`;
- newline, NUL and unicode homoglyphs;
- `--privileged`, `-v/:/h`, `--mount`, `-e`, `--entrypoint`;
- `../`, `/etc/shadow`;
- 10 KB strings;
- empty strings and option-like values.

The expected result is always exit 64 or 65, nothing executed, and an audit record.

## 8. Container policy

### 8.1 Exec policy (applies to all containers, Baron or not)

`exec-shell` is refused (exit 65, with the reason shown in the UI) if the target container:

- is `Privileged`;
- uses `PidMode`/`IpcMode`/`UsernsMode` = `host`;
- has `NetworkMode` = `host`;
- adds any capability outside Docker's default set, or `CapAdd` includes `ALL`, `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `DAC_READ_SEARCH`, `NET_ADMIN`, `SYS_RAWIO` or `BPF`;
- has `Devices` or `DeviceCgroupRules`;
- has `SecurityOpt` containing `seccomp=unconfined`, `apparmor=unconfined` or `systempaths=unconfined`;
- mounts the Docker/containerd socket (`/var/run/docker.sock`, `/run/docker.sock`, `/run/containerd/*`);
- bind-mounts a sensitive host path **read-write**: `/`, `/etc`, `/root`, `/home`, `/var/lib/docker`, `/var/run`, `/run`, `/proc`, `/sys`, `/dev`, `/boot`, `/usr`, `/opt/baron/secrets`, `/opt/baron/bin`.

These containers can still be inspected, have their logs read, and be started, stopped, restarted or removed under the existing rules. Shell access to them requires the server's own admin.

Approved Phase 3 behaviour is unchanged for ordinary containers.

### 8.2 Creation policy (enforced from 4e; containers are only ever created from Baron-rendered compose projects)

Every service must have:
- `user` non-root (uid ≥ 1000);
- `security_opt: [no-new-privileges:true]`;
- `cap_drop: [ALL]`, plus at most an allowlist of `cap_add` per role:
  - `CHOWN`, `SETUID`, `SETGID` for `mariadb`;
  - `NET_BIND_SERVICE` for the proxy.

It must **not** have:
- `privileged`;
- `pid/ipc/network/userns: host`;
- `devices`;
- bind mounts other than files rendered under `/opt/baron/sites/<slug>/config/` (read-only);
- the Docker socket;
- published ports except the proxy's 80/443.

Additional requirements:
- Networks use explicit subnets from state.
- Images are only `baron/frappe:<hash12>` or the pinned official images by digest from the configured registry.
- Resource limits are required.

The policy runs on the output of `docker compose config` (normalized), not on the input text.

## 9. Authorization: signed single-use approvals

- At helper install, the extension generates a 32-byte **approval key** per server.
  - It is stored in VS Code **SecretStorage** (`baron.approvalKey.<serverId>`) and in `/etc/baron/approval.key` (root 0600), delivered over the sudo-password install channel (stdin).
  - It is never written to disk on the client or in logs.
- **Flow for every C/D verb:**
  1. UI confirmation (existing SafetyGate, typed confirmation where required) → `Approval` minted (existing).
  2. Extension calls `challenge` → nonce.
  3. The extension computes `token = base64url(HMAC-SHA256(key, canonical(verb, args, nonce, serverId, requestId)))`.
  4. The helper verifies it in constant time, consumes the nonce (single-use, TTL 120 s), then executes.
- **Properties:**
  - The SSH key alone cannot change anything.
  - A token cannot be replayed (nonce), retargeted (args are signed) or used on another server (serverId).
- **Key management:**
  - Rotation via the sudo-password channel.
  - If SecretStorage is lost, change/destructive Docker operations are unavailable until the key is re-provisioned with the sudo password. Reads keep working.
- **Honest limit:** if the client machine *and* its unlocked keyring are compromised, approvals can be forged. The policy (§6–§8) still prevents root-level abuse.

## 10. Streams and process lifecycle

- `logs --follow` and `events` run the Docker child in its own process group. The helper exits and kills the whole group when any of these happens:
  - stdin reaches EOF (the client watchdog closes it);
  - SIGHUP/SIGTERM (the SSH session ends, which sudo forwards);
  - the child exits.
- The helper also has a hard maximum lifetime (default 12 h for streams).
- **No root `docker logs/events` process survives a disconnect.** The VM tests check this with self-excluding probes.

## 11. Terminal access

- **Server terminal:** unchanged. It is a shell as `baron`, which is non-root and has no Docker access.
- **Container terminal:**
  - `ssh -t … sudo -n /opt/baron/bin/baron-helper exec-shell <id> --approval <token>`. The approval is created after the existing confirmation.
  - The helper checks the exec policy, then runs `docker exec -it` with the fixed shell command.
  - The user inside is the container's default user, or `frappe` for Baron containers when requested.
  - Session start and end are audited. Terminal content is not recorded.

## 12. Build-context safety (for 4d, designed here)

- Sources are fetched **as `baron`** (deploy keys stay `baron`-owned, as in 4b) into `/opt/baron/build/<hash>/src/`.
- Before building, the helper verifies:
  - the path is real (no symlink components) and owned by `baron`;
  - it contains no device files, sockets or FIFOs, and no symlinks resolving outside the context;
  - total size and file count are within limits.
- The Dockerfile is rendered by the helper and passed through stdin (`-f -`). `.dockerignore` comes from the helper.
- The build runs **without**:
  - `--ssh` or `--secret`;
  - `--allow` entitlements;
  - `--network host`;
  - `--privileged` and build-arg secrets.

  Build args carry only public source URLs and pins.
- Residual risk: repository code inside the build containers has network access, needed for PyPI and npm. A possible
  hardening (decision D4) is a dedicated build network with egress limited to the configured sources and with the cloud
  metadata address blocked.

## 13. Audit

Each record is one JSON line in `/var/log/baron/helper.jsonl`. Fields:

- `ts`, `request_id`, `uid`, `verb`;
- `args`: validated values; the approval token is replaced by `sha256[:12]`;
- `target_full_id`, `approval: present/valid/invalid/missing`, `nonce_id`;
- `result: ok/refused/failed`, `code`, `rc`, `duration_ms`;
- `helper_version`, `policy_version`.

Never recorded:
- environment values or secrets;
- stdin content (only its size and sha256);
- terminal content;
- log or stream content.

`sudo` additionally logs every invocation to the system auth log.

The extension's local audit log records the same `request_id`, so the two logs correlate.

## 14. Privilege-escalation review

| Vector | Mitigation |
|---|---|
| Arbitrary Docker argv | no passthrough; fixed templates per verb |
| Shell injection | no shell; argv lists; allowlist regexes; control chars rejected |
| Option injection | positional args may not start with `-`; `--` before positionals |
| Privileged / host-mount containers | no `run/create`; compose policy (4e); exec policy for existing ones |
| Docker socket in a container | refused by exec policy (existing) and by the creation policy (new) |
| Replacing trusted images (`tag`, `load`) | no `tag` outside `baron/`, no `load/import`; base images by digest |
| Replacing the helper / config / sudoers | root-owned path chain, verified per call and on connect; `-I -S` Python |
| Python/env hijack (`PYTHONPATH`, `LD_PRELOAD`, `PATH`) | `env_reset` (sudo), `-I -S`, environment rebuilt from scratch, absolute paths |
| Docker CLI plugins / credential helpers | `DOCKER_CONFIG` = empty root-owned dir |
| Symlink tricks in build context or paths | helper accepts no paths; context checked with `lstat`/`O_NOFOLLOW`; fixed roots |
| TOCTOU on names | resolve to full id, act on id |
| Replay / retarget of approvals | nonce + signed args + serverId |
| Resource exhaustion | timeouts, output caps, concurrency caps |
| Leftover root processes | process groups, EOF/SIGHUP kill, max lifetime, systemd units for builds |

## 15. Installation, upgrade, rollback

**Install** (`Baron: Install Baron Helper…`, change, sudo password, plan shown first):
1. Read-only preflight: python3 ≥ 3.10, sudo present, `/etc/sudoers.d` included, Docker installed.
2. A root job writes the helper, config, docker-config dir, log dir and logrotate file with exact owners and modes.
3. Verifies the sha256 against the embedded value.
4. Writes the approval key from stdin.
5. Writes sudoers to a temp file, runs `visudo -cf`, then installs it atomically.
6. Runs `gpasswd -d baron docker` **only if** the user ticks "remove docker group access" (default on, shown explicitly).
7. Self-test through `sudo -n … version`.

If any step fails, the install stops, the previous files are kept, and the step is reported. Nothing is deleted.

**Upgrade:** the same path, triggered when the extension's embedded helper version is newer. Explicit, never silent.

**Rollback / uninstall** (explicit): remove the sudoers file, the helper and the config; optionally re-add the docker group, with a warning that it is root-equivalent.

**Docker install (Phase 3):**
- The `usermod -aG docker` step is replaced by "install Baron Helper".
- The old option stays available behind an explicit "legacy docker-group access (root-equivalent)" choice (decision D2).

## 16. Extension changes

- **`HelperTransport`:**
  - maps the existing Docker catalog ops (`docker.*`, `builder.resolve`, the Docker parts of preflight and install check) to helper verbs;
  - parses the JSON lines;
  - creates approvals (challenge + HMAC) for C/D verbs.
- **Server record** gains `dockerAccess: 'helper' | 'legacy-group' | 'none'`, detected read-only on connect, and the helper version and integrity state.
- **Tree:**
  - Overview shows "Docker access: Baron Helper vX (verified)" or a warning for legacy group access.
  - New commands: Install/Upgrade/Remove Helper, Rotate Approval Key, Show Server Audit.
- Local integration tests get a **fake helper** that mirrors the verb table.

## 17. Impact on approved functionality

| Feature | Change |
|---|---|
| Inventory, live events, logs (follow/filter/save/stop) | same UI; data via helper; `Env` values are no longer sent to the client (only key names) |
| Start/stop/restart/remove with confirmations | same UI; plus a signed approval on the server |
| Container terminal | same, except containers failing the exec policy are refused with a reason |
| Server terminal | unchanged (now non-root, no Docker) |
| Preflight / install check | Docker data via helper; works before the helper is installed (read-only, Docker-group-free subset) |
| Docker install | ends with helper install instead of the docker group (legacy option per D2) |
| 4a/4b/4c (state, apps, deploy keys, profiles) | unchanged (no Docker, no root) except builder resolve via helper |

## 18. Tests

**Unit (extension):**
- verb mapping;
- approval canonicalization and HMAC vectors (shared with the helper's tests);
- integrity-check parsing;
- sudoers and config rendering snapshots;
- the helper source hash embedded in the build.

**Helper unit tests (Python, run on 3.10 and 3.12):**
- validators with the §7.3 fuzz corpus;
- exec policy over crafted `inspect` documents;
- the approval verifier (valid, replayed, expired, retargeted, wrong server, tampered);
- environment and argv construction;
- output caps and timeouts.

**VM suite `vm4d0`** (fresh snapshot; Ubuntu 24.04, plus Ubuntu 22.04 per D3):

| # | Test |
|---|---|
| 1 | install: exact files, owners, modes, sha256, sudoers validated; `baron` not in docker group; `docker ps` as baron → permission denied; `sudo -n -l` lists only the helper |
| 2 | every Phase 3 feature through the helper (inventory, events live, logs follow + stop, actions, removal rules, terminals) |
| 3 | injection corpus via direct `sudo -n baron-helper …` from the account's shell → all refused, nothing executed, audited |
| 4 | forbidden capabilities (run/cp/load/tag/arbitrary exec, unknown flags) → no such verb |
| 5 | exec policy: privileged, socket-mounted, host-pid and `/`-bind containers (created by the admin helper) → shell refused; normal container → allowed |
| 6 | approvals: missing, invalid, replayed, expired, retargeted, other-server → refused; valid → once |
| 7 | SSH key alone (no SecretStorage key) → reads OK, every change refused |
| 8 | disconnect during logs/events/terminal → no root processes left (self-excluding probes) |
| 9 | tampering by admin (helper modified, mode changed, sudoers widened, config symlinked) → extension blocks Docker ops; helper refuses to run |
| 10 | audit: every call recorded; no sudo password, approval key, token or `Env` values in server/client logs or outputs |
| 11 | upgrade and uninstall/rollback paths |
| 12 | nothing left behind |

**Full regression:** Phase 3 suite (in helper mode, plus a legacy-mode subset per D2), 4a, 4b, 4c, unit tests and local integration tests.

**Acceptance:** everything above passes; there is no path from the Baron account to root without the sudo password; the report includes the commit, tag, VSIX and SHA256.

## 19. Decisions requested

- **D1 — sudo model:**
  - L1 (recommended): keep password-protected sudo for bootstrap, plus the NOPASSWD rule for the helper only.
  - L2: remove general sudo now, with a separate admin account.
- **D2 — servers without the helper (legacy docker group):**
  - (a) allowed with a persistent root-equivalent warning, but 4d/4e features (build, sites) require the helper (recommended);
  - (b) Docker features refused until the helper is installed.
- **D3 — Ubuntu 22.04 test VM:** create `baron-test-2204` (4 GB) so the helper is tested on Python 3.10 as well as 3.12? Recommended.
- **D4 — build egress hardening** (dedicated build network limited to the configured sources, metadata IP blocked): in 4d, or later?
- **D5 — signed approvals (§9):** include them in 4d.0 (recommended), or postpone them and rely on policy plus audit only?
