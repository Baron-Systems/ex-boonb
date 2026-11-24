# baron-helper — reference (0.5.1-4d0, helper 1.1.0, policy 2)

The **only** way the Baron SSH account reaches Docker on a managed server. Source: `helper/baron-helper.py` (Python ≥ 3.10,
standard library only; signatures verified by the system OpenSSL). The extension embeds the exact source and its sha256
(`src/helper/helperSource.generated.ts`).

## Why

Membership in the `docker` group is root-equivalent: `docker run -v /:/host --privileged …` gives full root to anyone
holding the account's SSH key. With baron-helper the account is **removed from the `docker` group** and can only run a
fixed list of Docker operations with validated arguments, through one sudoers rule. The helper is not a general-purpose
root command executor: there is no shell, no Docker passthrough, and no user-supplied Dockerfile, compose file, command or path.

## Files on the server

| Path | Owner | Mode | Content |
|---|---|---|---|
| `/opt/baron/bin/baron-helper` | root:root | 0755 | the program (sha256 verified at install and on every connect) |
| `/etc/baron/helper.json` | root:root | 0644 | `{"schema":1,"serverId","user","uid","gid"}` — no secrets; `serverId` is new for every (re-)registration |
| `/etc/baron/approval.json` | root:root | 0600 | `{"v":2,"alg":"ed25519","kid","pub"}` — the **public** key only |
| `/etc/baron/docker-config/` | root:root | 0700 | **must stay empty** (checked on every call; any content → the helper refuses to run) |
| `/etc/sudoers.d/baron-helper` | root:root | 0440 | the rule below (validated with `visudo -cf` before install) |
| `/var/log/baron/helper.jsonl` | root:root | 0600 | append-only audit (logrotate weekly, 12 kept) |
| `/run/baron-helper/{nonces,tickets,verify,dockercfg}` | root | 0700 | single-use challenges, terminal tickets, transient verification inputs and per-call Docker configs (tmpfs; removed after use) |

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

**0.5.1 review.** The rule was kept unchanged (it is already minimal; every alternative either widens it or breaks the
non-interactive use). The integrity probe now also warns about **other** passwordless rules of the account and about any
rule that names `docker` directly (both bypass the helper); `NOPASSWD: ALL` was already reported.

## Invocation

```
sudo -n /opt/baron/bin/baron-helper <verb> [positional…] [--flag [value]]
```

- **Arguments.** Every argument must be printable ASCII without spaces, at most 300 characters, and match its
  grammar exactly. A positional argument may not start with `-`. Unknown verbs, unknown or repeated flags, and missing
  or extra arguments → exit 64.
- **Signed verbs** (change/destructive and the signed reads `logs`, `imagetools-inspect`). One JSON line on stdin:
  `{"req":uuid,"token":"v2.…"}`, at most 4096 bytes, exactly these two keys. **Nothing secret is ever sent.**
- **Docker execution.** Docker runs as `/usr/bin/docker` with an argv list (never a shell). The environment is
  **rebuilt**: `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `DOCKER_CONFIG=/etc/baron/docker-config` (empty), `LC_ALL=C`,
  `HOME=/root`. `imagetools-inspect` uses a fresh empty per-call `DOCKER_CONFIG` under `/run/baron-helper/dockercfg/`
  that is removed afterwards (buildx writes state there).
- **Self-check on every call.** The program, config and their directories must be root-owned, not group/other
  writable, and not symlinks; `approval.json` 0600; `docker-config` 0700 **and empty**; `/usr/bin/docker` and
  `/usr/bin/openssl` root-owned and not group/other writable; runtime directories root 0700. The caller's `SUDO_UID`
  must equal the configured uid.
- **Limits.** Reads time out after 30 s, changes after 120 s, streams after 12 h at most. Output is capped at 16 MiB.
  At most 32 outstanding challenges.
- **Exit codes.** 0 ok · 64 invalid request · 65 policy refusal · 66 approval/ticket missing, invalid, expired,
  replayed or from another session · 69 Docker unavailable · 70 internal/integrity · 75 busy.

## Allowed operations (19)

### Read without approval — 6

| Verb | Arguments | Docker argv |
|---|---|---|
| `version` | – | – (version, policy, own sha256, serverId, user, approval key id and public key) |
| `challenge` | – | – (new nonce: 128-bit, TTL 120 s) |
| `docker-info` | – | `version --format {{json .}}` · `compose version --short` · `info --format {{json .}}` |
| `inventory` | – | `ps -aq --no-trunc` · `ps -a --no-trunc --format {{json .}}` · `container inspect -- <ids…>` (**Env values removed**) · `image ls --no-trunc --format {{json .}}` · `network ls --no-trunc --format {{json .}}` · `volume ls --format {{json .}}` · `stats --no-stream --no-trunc --format {{json .}}` |
| `events` | – | `events --format {{json .}} --filter type=container --filter type=image --filter type=network --filter type=volume` (stream) |
| `audit-tail` | `<n>` | – (last n audit records) |

### Signed reads (signature, no UI prompt) — 2 · new in 0.5.1

| Verb | Arguments | Docker argv | Why signed |
|---|---|---|---|
| `logs` | `<id>` `<tail>` `[--since <s>]` `[--follow]` | `logs --timestamps --tail <tail> [--since <s>] [--follow] -- <id>` (stream when `--follow`) | application logs may contain secrets; only the key holder can read them |
| `imagetools-inspect` | `<registry-prefix>` `<logical-image>` | `buildx imagetools inspect <prefix>/<image> --format {{.Manifest.Digest}}` (per-call empty config) | makes **root** contact a network host; cloud-metadata names and link-local / obfuscated IP forms are refused |

### Change / destructive (UI approval + signature) — 9 Docker + exec

| Verb | Risk | Arguments | Docker argv | Checks |
|---|---|---|---|---|
| `container-start` | change | `<id>` | `start -- <id>` | target resolved by inspect; must match exactly |
| `container-stop` | change | `<id>` | `stop -- <id>` | 〃 |
| `container-restart` | change | `<id>` | `restart -- <id>` | 〃 |
| `container-rm` | destructive | `<id>` | `container rm -- <id>` | never `--force` (running → Docker refuses) |
| `image-rm` | destructive | `sha256:<id>` | `image rm -- sha256:<id>` | never `--force` |
| `network-rm` | destructive | `<id>` | `network rm -- <id>` | predefined `bridge`/`host`/`none` refused |
| `volume-rm` | destructive | `<name>` | `volume rm -- <name>` | never `--force` |
| `exec-authorize` | change | `<id>` `[--user frappe]` | – (issues a one-time terminal ticket) | exec policy; only from an SSH session |
| `exec-shell` | ticket | `<id>` `<ticket>` `[--user frappe]` | `exec -it [--user frappe] -- <id> /bin/sh -c '<fixed: bash if present, else sh>'` | see *Terminal tickets* |

### Approval key management (signed with the CURRENT key) — 2

| Verb | Risk | Arguments | Effect |
|---|---|---|---|
| `approval-rotate` | change | `<kid>` `<pub>` | replaces the public key; outstanding challenges and tickets are discarded |
| `approval-revoke` | destructive | – | removes the public key (and outstanding challenges/tickets): every signed verb is refused until "Reset Approval Key" (sudo password) |

**Changes from the reviewed design (16 → 19 operations), required by the approved key decisions:**

- The **container shell** is split into `exec-authorize` (signed) and `exec-shell` (one-time ticket). The terminal's
  stdin is the user's TTY, so no signature can be sent on stdin there.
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
| `<registry-prefix>` | `host[:port][/path]`, lowercase (same rule as `baron.sources.imageRegistry`); host not a metadata name, not `169.254.*`/`0.*`, no octal/decimal/hex IP forms |
| `<logical-image>` | `python:[0-9]{1,2}.[0-9]{1,2}-slim-trixie` |
| `<n>` | `[1-9][0-9]{0,3}` |
| `--user` | `frappe` only |
| `<ticket>` | `[0-9a-f]{32}` |
| `<kid>` | `[0-9a-f]{8}` · `<pub>` base64url of 32 bytes (`[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]`) |
| stdin `req` | UUID v4 · `token` `v2.<kid>.<nonce 22>.<exp 10 digits>.<Ed25519 signature, base64url 86>` |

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

## Terminal tickets

- Issued only by a signed `exec-authorize` (bound to the container id and the `--user` flag) and only when the call
  comes through an SSH session of the Baron account.
- 128-bit random, valid **30 s**, **single use** (consumed by an atomic rename).
- Bound to: caller uid, exact container id, `--user` flag and the **SSH connection** — the nearest `sshd` ancestor
  running as the caller, identified by pid **and** start time (a recycled pid never matches). The extension opens the
  terminal as a channel of the same multiplexed connection (`ControlMaster=no` + the same `ControlPath`).
- The ticket is visible in the process list for a moment. A copy used from **any other session** (another login, cron,
  a different connection) is refused with `ticket-session` **without consuming** the legitimate ticket.
- On use, the exec policy is re-checked (the container may have changed since authorization).

## Signed approvals (Ed25519)

- **Key.**
  - One Ed25519 key pair per server registration, with a random 8-hex `kid`.
  - The **private key** (32-byte seed) is stored **only** in VS Code SecretStorage (`baron.server.<id>.approvalKey`,
    JSON `{kid, seed, pub, helperServerId, alg}`) and never leaves the computer: not on the server, in settings, files,
    logs, argv, environment or stdin.
- **Server side.** Only the **public key** (`/etc/baron/approval.json`). Reading it gives nothing that can sign.
  Verification uses the system OpenSSL (`openssl pkeyutl -verify -pubin -rawin`, `OPENSSL_CONF=/dev/null`) on
  root-only transient files that are removed right after; no cryptography is implemented in the helper.
- **Flow.**
  1. UI confirmation (SafetyGate; typed name where required) — not for signed reads.
  2. `challenge` → nonce (server clock, 120 s).
  3. `token = v2.kid.nonce.exp.base64url(Ed25519-sign(seed, canonical({v:2,kid,server,verb,args,flags,req,nonce,exp})))`.
  4. `{"req","token"}` on **stdin** only.
- **Helper verification order:**
  1. payload grammar (exactly `req` and `token`; a 0.5.0 payload with a `key` field is refused);
  2. `kid` = registered key id;
  3. `exp ≥ now`;
  4. signature verified with the registered public key over the message rebuilt from the actually parsed verb, args,
     flags and the helper's own serverId;
  5. the nonce is **consumed by an atomic rename** (only after a valid signature) — the first concurrent request wins,
     every other one gets `approval-replayed`;
  6. the nonce must belong to the caller and be unexpired, and `exp` must not exceed it;
  7. execute.
- **Rotation.** `approval-rotate`, signed with the current key; the new key pair is stored locally only after the server
  accepted its public key.
- **Revocation.** `approval-revoke`; unsigned reads keep working.
- **Lost key / reset / re-registration.** "Reset Approval Key" or "Install Baron Helper" (sudo password): always a **new
  registration** — new `serverId`, new key pair; outstanding challenges and tickets are discarded.
- **Audit.** Records `approval`, `kid`, `token_id = sha256(token)[:12]` and `nonce_id`. Never the token or the full nonce.
- **Upgrade from 0.5.0.** Keys of 0.5.0 (HMAC) are not usable; the 0.5.0 `approval.json` is refused. A genuine helper
  1.0.0 (exact known checksum) is shown as **outdated** (read-only, no incident) and upgraded with "Install Baron Helper".

## Integrity failure, re-registration and trust

- Any failed check on connect → state `helper-integrity-failed`, read-only, **never repaired automatically**, and an
  **integrity incident** is recorded on this computer (time and problems).
- "Install Baron Helper" / "Reset Approval Key" on such a server requires, in addition to the normal plan, sudo
  password and typed operation confirmation:
  1. a **separate security warning** (modal) explaining that root-owned files were changed and that re-registration
     does not make the server trustworthy, and
  2. a **typed acknowledgement**: `<server name> may be compromised`.
- Re-registration deletes the previous key from SecretStorage **before** the root script runs, rewrites every Baron file
  from the extension's copy (nothing reported by the old helper is reused), recreates `docker-config` empty, clears
  `/run/baron-helper`, writes a new `serverId` and public key, and appends `re-register / after-integrity-failure` to the
  server audit log. The previous registration and key stop working.
- **Trust is not restored.** The incident stays and the UI shows "TRUST NOT RESTORED" until the user runs
  "Baron: Clear Integrity Incident…" and types `<server name> was verified independently`.
- Re-registration does **not** detect or remove other changes made with root (sudo rules, services, binaries, Docker
  itself). Investigate or rebuild the server.

## Threat model

| Attacker has | Result |
|---|---|
| Baron SSH private key only | unsigned reads only (inventory, events, info); logs, registry lookups and every change → 66 |
| Shell as the Baron account | same; cannot read nonces or tickets; a ticket seen in `ps` is useless from its session; cannot modify the helper, config or sudoers |
| A captured token | useless after one use or 120 s; bound to one verb, exact arguments and one registration; contains no secret |
| The public key / `approval.json` | cannot sign anything |
| The client machine with unlocked SecretStorage | only allowlisted operations; never privileged containers, host mounts, arbitrary commands or a root shell |
| Root on the server | out of scope — but detected tampering is recorded, never auto-repaired, and re-registration does not restore trust |
| Tampered helper / config / sudoers / group / docker-config | detected on connect (sha256, owners, modes, symlinks, `sudo -n -l`, groups, socket mode); the helper itself refuses to run |
| Other passwordless sudo rules or a sudo rule for docker | reported as a persistent warning |

## Docker access states (per server, detected read-only on connect)

| State | Condition | Allowed |
|---|---|---|
| `helper-verified` + key | every integrity check passes and the matching key pair is in SecretStorage | all operations above (with "TRUST NOT RESTORED" shown while an incident is recorded) |
| `helper-outdated` | a genuine previous release (exact known checksum) | read-only via the docker group if still a member, else nothing; offer upgrade |
| `legacy-group` | no helper, account in the docker group | **read-only**: inventory, live events, logs, preflight, builder resolution |
| `helper-integrity-failed` | helper present, any check fails | read-only via the docker group if still a member, else nothing; incident recorded |
| `none` | no helper, not in the docker group | nothing; offer "Install Baron Helper…" |

The restriction is enforced in the operation layer, before any confirmation is shown. Baron never installs the helper
silently and never falls back to direct Docker access.

## Commands

- `Baron: Install / Upgrade Baron Helper…` — plan, sudo password, typed confirmation (+ security acknowledgement after an integrity failure).
- `Check Docker Access` — read-only.
- `Rotate Approval Key…` / `Revoke Approval Key…`.
- `Reset Approval Key…` — sudo password; new registration.
- `Clear Integrity Incident…` — typed statement that the server was verified independently.
- `Show Server Audit Log`.
- `Remove Baron Helper…` — sudo password. The rule is removed first, the audit log is kept, groups are unchanged.

## Recovery (manual, as root on the server)

- **Remove the helper by hand:**
  `rm -f /etc/sudoers.d/baron-helper /opt/baron/bin/baron-helper /etc/baron/helper.json /etc/baron/approval.json`
- **Restore old docker-group access** (root-equivalent, not recommended): `usermod -aG docker <user>`
