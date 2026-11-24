# baron-helper — reference (0.5.2-4d0, helper 1.2.0, policy 3)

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
| `/run/baron-helper/dockercfg/` | root | 0700 | per-call empty Docker configs of `imagetools-inspect` (tmpfs; removed after use) |

The installation removes `/etc/baron/approval.json` left by 0.5.0/0.5.1.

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
  `HOME=/root`. `imagetools-inspect` uses a fresh empty per-call `DOCKER_CONFIG` that is removed afterwards.
- **Self-check on every call.** The program, config and their directories must be root-owned, not group/other
  writable, and not symlinks; `docker-config` 0700 **and empty**; `/usr/bin/docker` root-owned and not group/other
  writable. The caller's `SUDO_UID` must equal the configured uid.
- **Limits.** Reads time out after 30 s, changes after 120 s, streams after 12 h at most. Output is capped at 16 MiB.
- **Exit codes.** 0 ok · 64 invalid request · 65 policy refusal · 69 Docker unavailable · 70 internal/integrity · 75 busy.

## Allowed operations (15)

### Read — 7

| Verb | Arguments | Docker argv |
|---|---|---|
| `version` | – | – (version, policy, own sha256, serverId, user) |
| `docker-info` | – | `version --format {{json .}}` · `compose version --short` · `info --format {{json .}}` |
| `inventory` | – | `ps -aq --no-trunc` · `ps -a --no-trunc --format {{json .}}` · `container inspect -- <ids…>` (**Env values removed**) · `image ls --no-trunc --format {{json .}}` · `network ls --no-trunc --format {{json .}}` · `volume ls --format {{json .}}` · `stats --no-stream --no-trunc --format {{json .}}` |
| `events` | – | `events --format {{json .}} --filter type=container --filter type=image --filter type=network --filter type=volume` (stream) |
| `logs` | `<id>` `<tail>` `[--since <s>]` `[--follow]` | `logs --timestamps --tail <tail> [--since <s>] [--follow] -- <id>` (stream when `--follow`) |
| `imagetools-inspect` | `<registry-prefix>` `<logical-image>` | `buildx imagetools inspect <prefix>/<image> --format {{.Manifest.Digest}}` (per-call empty config; cloud-metadata names and obfuscated IP forms refused) |
| `audit-tail` | `<n>` | – (last n audit records) |

### Change / destructive (UI approval in the extension) — 8

| Verb | Risk | Arguments | Docker argv | Checks |
|---|---|---|---|---|
| `container-start` | change | `<id>` | `start -- <id>` | target resolved by inspect; must match exactly |
| `container-stop` | change | `<id>` | `stop -- <id>` | 〃 |
| `container-restart` | change | `<id>` | `restart -- <id>` | 〃 |
| `container-rm` | destructive | `<id>` | `container rm -- <id>` | never `--force` (running → Docker refuses) |
| `image-rm` | destructive | `sha256:<id>` | `image rm -- sha256:<id>` | never `--force` |
| `network-rm` | destructive | `<id>` | `network rm -- <id>` | predefined `bridge`/`host`/`none` refused |
| `volume-rm` | destructive | `<name>` | `volume rm -- <name>` | never `--force` |
| `exec-shell` | change | `<id>` `[--user frappe]` | `exec -it [--user frappe] -- <id> /bin/sh -c '<fixed: bash if present, else sh>'` | running, exact id, **exec policy** |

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
| `<registry-prefix>` | `host[:port][/path]`, lowercase (same rule as `baron.sources.imageRegistry`); host not a metadata name, not `169.254.*`/`0.*`, no octal/decimal/hex IP forms |
| `<logical-image>` | `python:[0-9]{1,2}.[0-9]{1,2}-slim-trixie` |
| `<n>` | `[1-9][0-9]{0,3}` |
| `--user` | `frappe` only |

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
| SSH access to `baron` (a developer) | the 15 fixed operations, each confirmed in their extension; no root, no `docker run`, no privileged/host shells |
| Shell as `baron` without the extension | the same 15 operations by calling the helper directly — nothing more (no confirmation dialog, but still audited on the server) |
| Root on the server | out of scope |
| Tampered helper / config / sudoers / group / docker-config | detected on connect (sha256, owners, modes, symlinks, `sudo -n -l`, groups, socket mode) → read-only, never auto-repaired; the helper itself refuses to run; "Install Baron Helper" (sudo password) rewrites Baron's files |
| Unrestricted `NOPASSWD: ALL` or other passwordless rules of the account | reported as a persistent warning |

**Audit with a shared account:** the server audit records the account (`baron`), not the person; each developer's
extension keeps its own local audit log. Use one SSH key per developer so access can be revoked individually.

## Docker access states (per server, detected read-only on connect)

| State | Condition | Allowed |
|---|---|---|
| `helper-verified` | every integrity check passes | all operations above |
| `helper-outdated` | a genuine previous release (exact known checksum: 1.0.0, 1.1.0) | read-only via the docker group if still a member, else nothing; offer upgrade |
| `legacy-group` | no helper, account in the docker group | **read-only**: inventory, live events, logs, preflight, builder resolution |
| `helper-integrity-failed` | helper present, any check fails | read-only via the docker group if still a member, else nothing |
| `none` | no helper, not in the docker group | nothing; offer "Install Baron Helper…" |

The restriction is enforced in the operation layer, before any confirmation is shown. Baron never installs the helper
silently and never falls back to direct Docker access.

## Commands

- `Baron: Install / Upgrade Baron Helper…` — once per server: plan, sudo password, typed confirmation.
- `Check Docker Access` — read-only.
- `Show Server Audit Log`.
- `Remove Baron Helper…` — sudo password. The rule is removed first, the audit log is kept, groups are unchanged.

## Recovery (manual, as root on the server)

- **Remove the helper by hand:**
  `rm -f /etc/sudoers.d/baron-helper /opt/baron/bin/baron-helper /etc/baron/helper.json`
- **Restore old docker-group access** (root-equivalent, not recommended): `usermod -aG docker <user>`
