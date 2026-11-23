# Phase 4d.0 — final implementation plan (for approval)

Status: **plan only — implementation NOT authorized.** Baseline 0.4.1 unchanged. Test VMs only.
Supersedes the open points of `phase-4d0-baron-helper-design.md`; that document remains the background design.

## 0. Decisions incorporated

| # | Decision | Effect in this plan |
|---|---|---|
| D1 | Keep password sudo for preparation; NOPASSWD **only** for the exact root-owned helper | §2 sudoers |
| D2 | Servers without a verified helper: visible, persistent warning, **Docker read-only**; build/containers need the helper; never install silently | §5 |
| D3 | Ubuntu 22.04 VM for OS/Docker compatibility only; Frappe always Python 3.14 **inside the image** | §7. The helper uses the host's python3 (3.10/3.12) only for itself; it never runs Frappe. |
| D4 | Build egress: allowlist, deny-by-default, redirects/CDNs handled, denials fail clearly and are logged | §6 (implemented in 4d, mechanism fixed now) |
| D5 | Signed approvals in 4d.0, bound to server + operation + parameters, time-limited, single-use, verified by the helper, audited without secrets, key only in SecretStorage | §4 |
| PDF | Patch stays separate; validated in 4d isolated environment | unchanged here |

## 1. Scope of 4d.0

**In scope:**
- the root-owned `baron-helper`, its sudoers rule, server audit log and signed approvals;
- Phase 3 Docker features moved to the helper;
- legacy read-only mode;
- integrity verification;
- install, upgrade and removal;
- the Ubuntu 22.04 test VM;
- tests and full regression.

**Not in scope:** image build, egress proxy, compose projects and sites. These belong to 4d/4e. Their helper verbs are specified in §3.3 so that the verb format and validation rules already fit them.

## 2. Files, ownership and sudoers (exact)

| Path | Owner:group | Mode | Content |
|---|---|---|---|
| `/opt/baron/bin/` | root:root | 0755 | directory (already root-owned since 4a) |
| `/opt/baron/bin/baron-helper` | root:root | 0755 | single Python file, shebang `#!/usr/bin/python3 -IS` |
| `/etc/baron/` | root:root | 0755 | |
| `/etc/baron/helper.json` | root:root | 0644 | `{"schema":1,"serverId":"<uuid>","user":"<ssh user>","uid":N,"gid":N,"policyVersion":1}`, with no secrets |
| `/etc/baron/approval.key` | root:root | 0600 | `{"kid":"<8 hex>","key":"<base64 32 bytes>"}` |
| `/etc/baron/docker-config/` | root:root | 0700 | empty, so the Docker CLI loads no plugins or credential helpers |
| `/var/log/baron/` | root:root | 0700 | |
| `/var/log/baron/helper.jsonl` | root:root | 0600 | append-only audit |
| `/etc/logrotate.d/baron-helper` | root:root | 0644 | weekly, rotate 12, compress, `create 0600 root root` |
| `/run/baron-helper/` | root:root | 0700 | nonces, stream pids (tmpfs) |
| `/etc/sudoers.d/baron-helper` | root:root | 0440 | below |

**`/etc/sudoers.d/baron-helper`** (rendered with the validated SSH user name `^[a-z_][a-z0-9_-]{0,31}$`; checked with `visudo -cf` before an atomic `mv`):

```
# Managed by Baron Frappe Manager. Grants ONLY the root-owned helper, without password.
Defaults:baron !requiretty
Defaults:baron listpw=never
Defaults!/opt/baron/bin/baron-helper env_reset, !setenv, secure_path="/usr/sbin:/usr/bin:/sbin:/bin", !intercept
baron ALL=(root) NOPASSWD: /opt/baron/bin/baron-helper
```

- The rule has one absolute path, with no wildcards, no `ALL`, no shell, no `sudoedit` and no alias.
- In sudoers, a command without an argument list means "any arguments". This is intended: **the helper itself** rejects everything outside its verb table (§3).
- **`listpw=never`** lets the extension verify the rule with `sudo -n -l` without a password. The expected output is exactly this one NOPASSWD entry, plus whatever password-protected sudo the account already had (D1).
- **Password sudo:**
  - The general password-protected sudo that the account may already have (for example from the `sudo` group) is not granted or changed by Baron.
  - Preparation operations keep asking for the password every time, and it is never stored.

**Integrity check on connect** (read-only, as the SSH user; any mismatch blocks Docker changes and builds, and shows "helper integrity failed"; nothing is repaired automatically):

- sha256 of the helper equals the value embedded in the extension (exact version);
- owner/mode of every file and directory in the table, plus no symlinks along the paths;
- `sudo -n -l` lists the exact helper rule;
- `id -nG` does **not** contain `docker`;
- the helper's `version` verb reports the same version and policy.

The helper also re-checks its own path chain, config and key permissions at **every** invocation, and refuses to run if they are wrong.

## 3. Exact command allowlist

General rules:
- The call is `sudo -n /opt/baron/bin/baron-helper <verb> [--req <uuid>] [--approval <token>] <args…>`.
- Docker is always run as `/usr/bin/docker` with the environment replaced by `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `DOCKER_CONFIG=/etc/baron/docker-config` and `LC_ALL=C`.
- `shell=False`, with argv lists only.
- `<id>` = 64 lowercase hex characters. **Change and destructive verbs require full ids**, which the client already has from the inventory.

### 3.1 Read verbs (no approval)

| Verb | Arguments | Executes (argv) |
|---|---|---|
| `version` | – | – (prints helper version, sha256, policy version, serverId) |
| `challenge` | – | – (creates a nonce, §4) |
| `docker-info` | – | `docker version --format '{{json .}}'` ; `docker info --format '{{json .}}'` ; `docker compose version --short` |
| `inventory` | – | `docker ps -aq --no-trunc` ; `docker inspect -- <id…>` (ids validated) ; `docker image ls --no-trunc --format '{{json .}}'` ; `docker network ls --no-trunc --format '{{json .}}'` ; `docker volume ls --format '{{json .}}'` ; `docker stats --no-stream --no-trunc --format '{{json .}}'`. Inspect is filtered: `Config.Env` values are replaced by key names. |
| `events` | – | `docker events --format '{{json .}}' --filter type=container --filter type=image --filter type=network --filter type=volume` (stream) |
| `logs` | `<id>` `<tail>` `[--since <s>]` `[--follow]` | `docker logs --timestamps --tail <tail> [--since <s>] [--follow] -- <id>` (stream if `--follow`) |
| `imagetools-inspect` | `<registry-prefix>` `<logical-image>` | `docker buildx imagetools inspect <prefix>/<image> --format '{{.Manifest.Digest}}'` |
| `audit-tail` | `<n>` | – (last n audit records) |

### 3.2 Change / destructive verbs (approval required)

| Verb | Arguments | Executes (argv) | Extra checks |
|---|---|---|---|
| `container-start` | `<id>` | `docker start -- <id>` | id exists |
| `container-stop` | `<id>` | `docker stop -- <id>` | |
| `container-restart` | `<id>` | `docker restart -- <id>` | |
| `container-rm` | `<id>` | `docker container rm -- <id>` | never `--force` (running → refused by Docker) |
| `image-rm` | `sha256:<id>` | `docker image rm -- sha256:<id>` | never `--force` |
| `network-rm` | `<id>` | `docker network rm -- <id>` | refuses the predefined `bridge`/`host`/`none` |
| `volume-rm` | `<name>` | `docker volume rm -- <name>` | never `--force` |
| `exec-shell` | `<id>` `[--user frappe]` | `docker exec -it [--user frappe] -- <id> /bin/sh -c 'command -v bash >/dev/null 2>&1 && exec bash -l \|\| exec sh -l'` | exec policy (design §8.1) |

The UI keeps all existing confirmations: typed names for shared impact, destructive actions and production servers.

### 3.3 Reserved for later phases (rejected in 4d.0; each needs its own approval)

| Verb | Phase |
|---|---|
| `build-start`, `build-status`, `build-cancel`, `build-log`, `image-verify`, `builder-prune`, `egress-setup`, `egress-teardown` | 4d |
| `project-up`, `project-down`, `project-ps`, `site-cmd` | 4e |

### 3.4 Argument grammar

| Token | Rule |
|---|---|
| `<id>` | `^[a-f0-9]{64}$` |
| `sha256:<id>` | `^sha256:[a-f0-9]{64}$` |
| `<name>` (volume) | `^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$` |
| `<tail>` | `^[1-9][0-9]{0,5}$`, ≤ 100000 |
| `<s>` | `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` or `^[1-9][0-9]{0,3}[smhd]$` |
| `<registry-prefix>` | 0.4.1 `IMAGE_REGISTRY_RE` |
| `<logical-image>` | `^python:[0-9]{1,2}\.[0-9]{1,2}-slim-trixie$` |
| `<n>` | 1–1000 |
| `--req` | UUID v4 |
| `--approval` | `^v1\.[0-9a-f]{8}\.[A-Za-z0-9_-]{22}\.[0-9]{10}\.[A-Za-z0-9_-]{43}$` |

**Global rules:**
- Unknown verb, unknown flag, missing or extra argument → exit 64.
- Any byte outside printable ASCII → exit 64.
- A positional argument starting with `-` → exit 64.
- `--` always precedes positionals in the Docker argv.

**Limits:**

| Limit | Value |
|---|---|
| Timeouts | 30 s for reads, 120 s for changes; streams run until EOF/HUP, max 12 h |
| Output | 16 MiB per non-stream call |
| Concurrent streams | 16 per user |
| stdin | not read, except for EOF detection on streams |

## 4. Signed approval protocol (D5)

### 4.1 Key

- **Generation:** on the client, `crypto.randomBytes(32)`, with `kid = 8 hex chars` (random).
- **Client storage:** VS Code SecretStorage only (`baron.approvalKey.<serverId>` = `{kid,key}`). Never in settings, files, logs, process arguments or audit records.
- **Delivery:** only during helper install or key rotation. These are sudo-password operations; the key travels on **stdin** of the root job (the same channel as the sudo password since Phase 3) and is written to `/etc/baron/approval.key` (0600 root).
- **One active key:**
  - Rotation replaces the key and invalidates outstanding nonces.
  - If SecretStorage is lost, reads keep working; changes need re-provisioning with the sudo password.

### 4.2 Flow (every change/destructive verb)

1. **UI confirmation:** the existing SafetyGate, with typed confirmation where required. This mints the in-process `Approval`.
2. **Challenge:** `baron-helper challenge` → `{"nonce":"<22 b64url>","issued":T,"exp":T+120}` using server time.
   - The nonce is stored atomically as `/run/baron-helper/nonces/<nonce>` (O_EXCL) with `{uid, issued, exp}`.
   - At most 32 outstanding nonces per uid.
3. **Sign:** `mac = HMAC-SHA256(key, M)` where `M` is the canonical JSON (sorted keys, no spaces, UTF-8) of:

   ```json
   {"v":1,"kid":"…","server":"<serverId from helper.json>","verb":"container-stop",
    "args":["<id>"],"flags":{"user":null},"req":"<uuid>","nonce":"…","exp":T+120}
   ```

   - `args` and `flags` are exactly the validated argument values, in order.
   - The token is `v1.<kid>.<nonce>.<exp>.<b64url(mac)>`.
4. **Verify (helper, before any Docker call)** in this order:
   1. grammar;
   2. `kid` = active key;
   3. `exp` ≥ now and `exp` ≤ nonce.exp;
   4. the nonce file exists, belongs to `SUDO_UID` and is unexpired;
   5. recompute `M` from the **actual parsed** verb, args, flags, `--req` and `helper.json` serverId;
   6. constant-time compare (`hmac.compare_digest`);
   7. **consume the nonce** by atomic unlink *before* executing, so a failure after this point still cannot be replayed;
   8. execute.

   Any failure → exit 66, audited, nothing executed.
5. **Audit:** `approval: valid|invalid|expired|replayed|missing`, `kid`, `nonce_id = sha256(nonce)[:12]`, `token_id = sha256(token)[:12]`. The key, MAC and full nonce are **never** recorded.

### 4.3 Properties

| Property | How |
|---|---|
| Bound to server | `server` = helper's own `serverId`, not client-supplied |
| Bound to operation | `verb` inside `M` |
| Bound to parameters | exact validated args/flags in `M`; full ids (no prefix ambiguity) |
| Time-limited | `exp` ≤ issued + 120 s, server clock only |
| Single-use / replay-proof | server nonce, consumed before execution; `/run` cleared at reboot |
| Verified by root-owned helper | key readable only by root; verification in the helper |
| Audited without secrets | hashes and ids only |

### 4.4 Threat model (approvals and helper)

| Attacker capability | Result |
|---|---|
| Baron SSH private key only (stolen file / agent abuse) | read verbs only; every change/destructive verb → exit 66 |
| Shell as the Baron account on the server | same; cannot read `approval.key` (root 0600) or the nonce store (root 0700); cannot modify the helper, config or sudoers |
| Captured token (logs, network, shoulder-surfing) | useless after one use or 120 s; bound to one verb + exact args + server |
| Replay on another server | different `serverId` and key → invalid |
| Malicious extension or process on the client **without** keyring access | cannot sign |
| Client with unlocked SecretStorage (full user compromise) | can sign, but only allowlisted verbs; never privileged containers, host mounts, arbitrary commands or root shell |
| Root on the server | out of scope (owns everything) |
| Tampered helper/sudoers (admin or attacker with root) | detected on next connect; Docker changes blocked |

## 5. Servers without a verified helper (D2)

Docker access state per server is detected read-only on connect:

| State | Condition | Allowed |
|---|---|---|
| `helper-verified` | helper present, integrity OK, account **not** in `docker` group | everything per allowlist |
| `legacy-group` | no or unverified helper, account in `docker` group | **read-only Docker**: inventory, live events, logs (view/follow/filter/save), preflight Docker data, `imagetools inspect` (4c profiles). Everything else is blocked (below). Persistent warning: "Docker access through the docker group is root-equivalent; Baron runs read-only here. Install Baron Helper to manage Docker." |
| `helper-integrity-failed` | helper present but any check fails | same read-only set, run through the docker group if present; otherwise none. Red warning; never auto-repair |
| `none` | no helper, not in docker group | no Docker data; offer "Install Baron Helper…" |

**Blocked in legacy and failed states:** start/stop/restart, every removal, container terminal (exec), image build (4d), sites/containers creation (4e+).

The blocks are **enforced in the operation layer**: these ops are removed from the catalog for that server, not merely hidden in the UI. An explanation is shown with a button to install the helper.

The helper is installed **only** by the explicit command `Baron: Install Baron Helper…`, which shows the plan, needs the sudo password, and has "remove docker group access" on by default. It is **never** installed silently.

Phase 3's "Install Docker" no longer adds the user to the `docker` group. It ends by offering the helper install as a separate explicit step.

## 6. Build network allowlist and enforcement (D4 — implemented in 4d, fixed now)

### 6.1 Mechanism (deny by default, three layers)

1. **Isolated build network:** the helper creates the Docker network `baron-build`.
   - It is `--internal`, so it has no route out.
   - It has a fixed subnet from the Baron pool.
2. **Dedicated BuildKit:** a buildx builder `baron-builder` (driver `docker-container`, image `moby/buildkit@<digest>` from the configured registry, pinned and recorded in the manifest) attached **only** to `baron-build`.
   - Build steps therefore have no direct internet access.
   - `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` are set for buildkitd (registry pulls) and passed to build steps through the Dockerfile's fixed `ARG`s. These are the standard proxy variables that pip, npm, yarn, apt, curl and git honour.
3. **Egress proxy:** `baron-egress`, a small **CONNECT-only** proxy owned by Baron (Python standard library, embedded in the helper, auditable).
   - It runs in a container from the already-pinned Python base image.
   - It is attached to `baron-build` and to an egress network.
   - It allows `CONNECT host:443` only when `host` is in the allowlist.
   - It resolves DNS itself and refuses loopback, link-local (including the cloud metadata address `169.254.169.254`), multicast and **private** addresses, unless the host is explicitly a configured private source (for example your private registry).
   - Plain HTTP is refused, since all sources are https-only.
4. **Kernel backstop:** helper-managed `DOCKER-USER` iptables rules:
   - drop and LOG any packet from the `baron-build` subnet that is not destined to the proxy IP:3128;
   - prefix `BARON-EGRESS-DROP`.

   This catches tools that ignore proxy variables and raw-socket traffic.

### 6.2 Allowlist (derived from settings, never free-form)

| Source (0.4.1 setting) | Hosts allowed |
|---|---|
| `imageRegistry` = `docker.io/library` | `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com` (blob CDN redirect target) |
| `imageRegistry` = private `host[:port]/…` | that exact `host:port` |
| `nodeDistUrl` | its host (`nodejs.org`) |
| `pypiIndexUrl` | its host (`pypi.org`) + `files.pythonhosted.org` (files CDN) when the index is pypi.org |
| `npmRegistry` | its host (`registry.npmjs.org`); `registry.yarnpkg.com` additionally when the default npm registry is used (yarn.lock `resolved` URLs) |
| `debianMirror` (new, user-level) | its host (`deb.debian.org`, which also serves `debian-security`) |
| Framework git dependencies (documented in the manifest) | `github.com`, `codeload.github.com` |
| Extra (redirect/CDN) | only via the new user-level setting `baron.sources.extraAllowedHosts`: exact hostnames, no wildcards, validated, shown in the build plan and manifest |

**Redirects:** each redirect opens a **new** CONNECT through the proxy, so a redirect works only if its target host is also on the list. The known redirect and CDN hosts are listed above. Anything else is denied and logged, so the user can add it explicitly.

**Residual risk:** host-level filtering cannot restrict paths. For example, `github.com` is reachable as a whole. Path-level control requires your own mirrors (`git insteadOf`, a PyPI or npm mirror), and the design supports that without changes.

### 6.3 Denials

- **Proxy deny:** the client receives `403 Baron egress policy: <host>:<port> not allowed`. The proxy writes `{"ts","build","host","port","resolved","reason"}` to the build's egress log.
- **Kernel drops:** the helper collects `BARON-EGRESS-DROP` journal lines for the build's time window.
- **Collection:**
  - Both are merged into the build log and the manifest (`egress.denied[]`).
  - The build fails with "Unauthorized network access denied: <host>".
  - The UI shows the host and how to allow it (setting), or that it is a source problem.

### 6.4 Lifecycle and verification (4d tests)

- The network, builder and proxy are created by `egress-setup` (approval) and kept for later builds.
- The proxy container is stopped after each build. `egress-teardown` removes everything explicitly.
- **4d VM tests:**
  - allowed sources succeed;
  - a build step trying `https://example.com` → 403 + logged + build fails clearly;
  - a raw TCP connection that ignores proxy variables → kernel drop logged;
  - the metadata IP and private addresses → refused;
  - a redirect to an unlisted host → refused;
  - a private registry on the VM → allowed only when configured.

## 7. Test environments

| VM | Purpose |
|---|---|
| `baron-test-docker` (existing, 24.04) | 4d.0 suite + Phase 3 / 4a / 4b / 4c regression |
| `baron-test-clean` (existing, 24.04) | Docker install → helper install path |
| **`baron-test-2204`** (new, Ubuntu 22.04, 4 GB, 2 vCPU, 30 GB, snapshot `clean`) | helper on host python3 3.10 + Docker (current stable from download.docker.com) compatibility; Phase 3 regression subset. **No Frappe testing on host Python**: all Frappe work happens in images with Python 3.14 (4d). |

The 8 GB `baron-test-build` VM is created in 4d, not 4d.0.

## 8. Implementation steps (after approval)

1. **Helper:**
   - verbs, grammar and exec policy (§3);
   - approvals (§4);
   - audit and self-checks;
   - helper unit tests on Python 3.10 and 3.12, including the fuzz corpus and HMAC test vectors shared with the extension.
2. **Extension:**
   - `HelperTransport`;
   - Docker access states and catalog gating (§5);
   - SecretStorage key handling;
   - challenge + signing;
   - integrity check;
   - install/upgrade/remove/rotate-key commands;
   - Install Docker change (§5);
   - fake helper for local integration tests.
3. **VM tooling:** create `baron-test-2204`, plus an admin-only fixture to create unsafe containers for exec-policy tests.
4. **VM suite `vm4d0`** (design §18, tests 1–12), on 24.04 and 22.04.
5. **Full regression:** Phase 3 in helper mode + legacy read-only subset; 4a, 4b, 4c; unit; local integration.
6. **Documentation:**
   - the root-equivalence of the `docker` group;
   - the helper model, allowlist and sudoers;
   - the approval protocol;
   - recovery steps.
7. **Report:** test results, commit, tag `v0.5.0-4d0`, VSIX + SHA256.

## 9. Acceptance criteria

- The SSH account is not in `docker`, and its only NOPASSWD rule is the exact helper path.
- Every allowlisted verb works; everything else is refused, audited and not executed.
- No change/destructive operation runs without a valid, fresh, single-use approval bound to server, verb and args.
- Legacy servers are Docker read-only, and the restriction is enforced in the operation layer.
- No secret (sudo password, approval key, token, MAC, env values) appears in any log, output or audit.
- No root processes, nonces or temporary files are left after disconnects, cancellations or failures.
- All regressions pass. 0.4.1 behaviour is preserved apart from the documented changes:
  - legacy restrictions;
  - exec policy refusals;
  - Env values are no longer sent to the client.
