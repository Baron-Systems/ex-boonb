# baron-helper — reference (Phase 4d.0, helper 1.0.0, policy 1)

The **only** way the Baron SSH account reaches Docker on a managed server. Source: `helper/baron-helper.py` (Python ≥ 3.10,
standard library only). The extension embeds the exact source and its sha256 (`src/helper/helperSource.generated.ts`).

## Why

Membership in the `docker` group is root-equivalent: `docker run -v /:/host --privileged …` gives full root to anyone
holding the account's SSH key. With baron-helper the account is **removed from the `docker` group** and can only run a
fixed list of Docker operations with validated arguments, through one sudoers rule. The helper is not a general-purpose
root command executor: there is no shell, no Docker passthrough, and no user-supplied Dockerfile, compose file, command or path.

## Files on the server

| Path | Owner | Mode | Content |
|---|---|---|---|
| `/opt/baron/bin/baron-helper` | root:root | 0755 | the program (sha256 verified at install and on every connect) |
| `/etc/baron/helper.json` | root:root | 0644 | `{"schema":1,"serverId","user","uid","gid"}` — no secrets |
| `/etc/baron/approval.json` | root:root | 0600 | `{"kid","verifier"}` — one-way verifier of the approval key (never the key) |
| `/etc/baron/docker-config/` | root:root | 0700 | empty: the Docker CLI loads no plugins / credential helpers |
| `/etc/sudoers.d/baron-helper` | root:root | 0440 | the rule below (validated with `visudo -cf` before install) |
| `/var/log/baron/helper.jsonl` | root:root | 0600 | append-only audit (logrotate weekly, 12 kept) |
| `/run/baron-helper/{nonces,tickets}` | root | 0700 | single-use challenges and terminal tickets (tmpfs) |

## sudoers (exact)

```
# Managed by Baron Frappe Manager. Grants ONLY the root-owned helper, without password.
Defaults:baron !requiretty
Defaults:baron listpw=never
Defaults!/opt/baron/bin/baron-helper env_reset, !setenv, secure_path="/usr/sbin:/usr/bin:/sbin:/bin"
baron ALL=(root) NOPASSWD: /opt/baron/bin/baron-helper
```

The rule uses one absolute path, with no wildcards, no `ALL` command, no shell and no `sudoedit`. A command without an
argument list means "any arguments" in sudoers: **the helper itself** rejects everything outside its verb table.
`!setenv` makes `sudo PYTHONPATH=… baron-helper` fail. General password sudo of the account (used only for
preparation and installation) is not granted or changed by Baron.

## Invocation

```
sudo -n /opt/baron/bin/baron-helper <verb> [positional…] [--flag [value]]
```

- **Arguments.** Every argument must be printable ASCII without spaces, at most 300 characters, and match its
  grammar exactly. A positional argument may not start with `-`. Unknown verbs, unknown or repeated flags, and missing
  or extra arguments → exit 64.
- **Change/destructive verbs.** One JSON line on stdin: `{"req":uuid,"token":…,"key":base64}`, at most 4096 bytes,
  exactly these three keys.
- **Docker execution.** Docker runs as `/usr/bin/docker` with an argv list (never a shell). The environment is
  **rebuilt**: `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `DOCKER_CONFIG=/etc/baron/docker-config`, `LC_ALL=C`, `HOME=/root`.
- **Self-check on every call.** The program, config and their directories must be root-owned, not group/other
  writable, and not symlinks; the verifier must be 0600; the runtime directories root 0700. The caller's `SUDO_UID`
  must equal the configured uid.
- **Limits.** Reads time out after 30 s, changes after 120 s, streams after 12 h at most. Output is capped at 16 MiB.
  At most 32 outstanding challenges per caller.
- **Exit codes.** 0 ok · 64 invalid request · 65 policy refusal · 66 approval missing/invalid/expired/replayed ·
  69 Docker unavailable · 70 internal/integrity · 75 busy.

## Allowed operations (19)

### Read (no approval) — 8

| Verb | Arguments | Docker argv |
|---|---|---|
| `version` | – | – (version, policy, own sha256, serverId, user, approval key id) |
| `challenge` | – | – (new nonce: 128-bit, TTL 120 s) |
| `docker-info` | – | `version --format {{json .}}` · `compose version --short` · `info --format {{json .}}` |
| `inventory` | – | `ps -aq --no-trunc` · `ps -a --no-trunc --format {{json .}}` · `container inspect -- <ids…>` (**Env values removed**) · `image ls --no-trunc --format {{json .}}` · `network ls --no-trunc --format {{json .}}` · `volume ls --format {{json .}}` · `stats --no-stream --no-trunc --format {{json .}}` |
| `events` | – | `events --format {{json .}} --filter type=container --filter type=image --filter type=network --filter type=volume` (stream) |
| `logs` | `<id>` `<tail>` `[--since <s>]` `[--follow]` | `logs --timestamps --tail <tail> [--since <s>] [--follow] -- <id>` (stream when `--follow`) |
| `imagetools-inspect` | `<registry-prefix>` `<logical-image>` | `buildx imagetools inspect <prefix>/<image> --format {{.Manifest.Digest}}` |
| `audit-tail` | `<n>` | – (last n audit records) |

### Change / destructive (signed approval required) — 9 Docker + exec

| Verb | Risk | Arguments | Docker argv | Checks |
|---|---|---|---|---|
| `container-start` | change | `<id>` | `start -- <id>` | target resolved by inspect; must match exactly |
| `container-stop` | change | `<id>` | `stop -- <id>` | 〃 |
| `container-restart` | change | `<id>` | `restart -- <id>` | 〃 |
| `container-rm` | destructive | `<id>` | `container rm -- <id>` | never `--force` (running → Docker refuses) |
| `image-rm` | destructive | `sha256:<id>` | `image rm -- sha256:<id>` | never `--force` |
| `network-rm` | destructive | `<id>` | `network rm -- <id>` | predefined `bridge`/`host`/`none` refused |
| `volume-rm` | destructive | `<name>` | `volume rm -- <name>` | never `--force` |
| `exec-authorize` | change | `<id>` `[--user frappe]` | – (issues a one-time terminal ticket) | exec policy |
| `exec-shell` | ticket | `<id>` `<ticket>` `[--user frappe]` | `exec -it [--user frappe] -- <id> /bin/sh -c '<fixed: bash if present, else sh>'` | ticket single-use, 30 s, bound to caller + container + user; exec policy re-checked |

### Approval key management (signed with the CURRENT key) — 2

| Verb | Risk | Arguments | Effect |
|---|---|---|---|
| `approval-rotate` | change | `<kid>` `<verifier>` | replaces the verifier; outstanding challenges are invalidated |
| `approval-revoke` | destructive | – | removes the verifier: every change is refused until "Reset Approval Key" (sudo password) |

**Changes from the reviewed design (16 → 19 operations), required by the approved key decisions:**

- The **container shell** is split into `exec-authorize` (signed) and `exec-shell` (one-time ticket). The terminal's
  stdin is the user's TTY, so the key cannot be sent on stdin there.
- `approval-rotate` and `approval-revoke` implement the required rotation and revocation **without** the sudo password,
  authenticated by the current key.

**Not available in any form:** `run`, `create`, `cp`, `commit`, `export`, `import`, `load`, `save`, `push`, `pull`,
`tag`, `build`, `compose`, `plugin`, `swarm`, `service`, `secret`, `context`, `system prune`, `update`, `network create/connect`,
`exec` with an arbitrary command, and any caller-supplied Docker flag. Build verbs (4d) and compose/site verbs (4e) are
reserved and will be added only with their own approval.

## Argument grammar

| Token | Rule |
|---|---|
| `<id>` | `[a-f0-9]{64}` (full ids only) |
| `sha256:<id>` | `sha256:[a-f0-9]{64}` |
| `<name>` (volume) | `[A-Za-z0-9][A-Za-z0-9_.-]{0,254}` |
| `<tail>` | `[1-9][0-9]{0,5}` and ≤ 100000, or `all` |
| `<s>` (since) | `[1-9][0-9]{0,5}[smh]` or `YYYY-MM-DD[THH:MM[:SS]][Z]` |
| `<registry-prefix>` | `host[:port][/path]`, lowercase (same rule as `baron.sources.imageRegistry`) |
| `<logical-image>` | `python:[0-9]{1,2}.[0-9]{1,2}-slim-trixie` |
| `<n>` | `[1-9][0-9]{0,3}` |
| `--user` | `frappe` only |
| `<ticket>` | `[0-9a-f]{32}` |
| `<kid>` | `[0-9a-f]{8}` · `<verifier>` `[0-9a-f]{64}` |
| stdin `req` | UUID v4 · `token` `v1.<kid>.<nonce 22>.<exp 10 digits>.<mac 43>` · `key` base64 of 32 bytes |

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

## Signed approvals

- **Key.**
  - 32 random bytes per server, with a random 8-hex `kid`.
  - Stored **only** in VS Code SecretStorage (`baron.server.<id>.approvalKey`).
  - Never written to the server, settings, files, logs, argv or the environment.
- **Server side.** The server stores only `verifier = sha256("baron-approval-verifier/v1\0" + serverId + "\0" + key)`.
  The verifier is required: without it, anyone could invent a key. The key cannot be recovered from it.
- **Flow.**
  1. UI confirmation (SafetyGate; typed name where required).
  2. `challenge` → nonce (server clock, 120 s).
  3. `token = v1.kid.nonce.exp.base64url(HMAC-SHA256(key, canonical({v,kid,server,verb,args,flags,req,nonce,exp})))`.
  4. The key and token are sent on **stdin** only.
- **Helper verification order:**
  1. payload grammar;
  2. `kid` + verifier (constant-time);
  3. `exp ≥ now`;
  4. MAC recomputed from the actually parsed verb, args and flags, and the helper's own serverId (constant-time);
  5. the nonce is **consumed by an atomic rename** — the first concurrent request wins, every other one gets
     `approval-replayed`;
  6. the nonce must belong to the caller and be unexpired, and `exp` must not exceed it;
  7. execute.
- **Rotation.** `approval-rotate`, signed with the current key; the new key is stored locally only after the server
  accepted it.
- **Revocation.** `approval-revoke`; reads keep working.
- **Lost key / reset.** "Reset Approval Key" (sudo password).
- **Audit.** Records `approval`, `kid`, `token_id = sha256(token)[:12]` and `nonce_id`. Never the key, the MAC or the
  full nonce.

## Threat model

| Attacker has | Result |
|---|---|
| Baron SSH private key only | read operations only; every change → 66 |
| Shell as the Baron account | same; cannot read the verifier, nonces or tickets; cannot modify the helper, config or sudoers |
| A captured token | useless after one use or 120 s; bound to one verb, exact arguments and one server |
| The client machine with unlocked SecretStorage | only allowlisted operations; never privileged containers, host mounts, arbitrary commands or a root shell |
| Root on the server | out of scope |
| Tampered helper / config / sudoers / group | detected on connect (sha256, owners, modes, symlinks, `sudo -n -l`, groups, socket mode) → read-only, never auto-repaired; the helper itself refuses to run |
| Unrestricted `NOPASSWD: ALL` granted to the account by someone else | reported as a persistent warning (the SSH key alone is then root regardless of Baron) |

## Docker access states (per server, detected read-only on connect)

| State | Condition | Allowed |
|---|---|---|
| `helper-verified` + key | every integrity check passes and the matching key is in SecretStorage | all operations above |
| `legacy-group` | no helper, account in the docker group | **read-only**: inventory, live events, logs, preflight, builder resolution |
| `helper-integrity-failed` | helper present, any check fails | read-only via the docker group if still a member, else nothing |
| `none` | no helper, not in the docker group | nothing; offer "Install Baron Helper…" |

The restriction is enforced in the operation layer, before any confirmation is shown. Baron never installs the helper
silently and never falls back to direct Docker access.

## Commands

- `Baron: Install / Upgrade Baron Helper…` — plan, sudo password, typed confirmation.
- `Check Docker Access` — read-only.
- `Rotate Approval Key…` / `Revoke Approval Key…`.
- `Reset Approval Key…` — sudo password.
- `Show Server Audit Log`.
- `Remove Baron Helper…` — sudo password. The rule is removed first, the audit log is kept, groups are unchanged.

## Recovery (manual, as root on the server)

- **Remove the helper by hand:**
  `rm -f /etc/sudoers.d/baron-helper /opt/baron/bin/baron-helper /etc/baron/helper.json /etc/baron/approval.json`
- **Restore old docker-group access** (root-equivalent, not recommended): `usermod -aG docker <user>`
