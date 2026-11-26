# Offsite backups, Backup Center, maintenance (Phase 9)

A **backup server** keeps encrypted copies of the backups of your site servers, in another place. If a site server is
lost (disk, provider, account), its sites can be restored on a new server from those copies.

## Roles

| | Site server | Backup server |
|---|---|---|
| Runs | sites (Docker), backups to `/var/lib/baron/backups` | nothing but storage in `/var/lib/baron/vault` |
| Needs | Docker, Baron Helper, `gpg`, `ssh` | Ubuntu, Baron Helper (Docker **not** needed) |
| Has the encryption key | yes (root-only file) | **never** |
| Can delete offsite copies | **no** | only you, through the extension (typed confirmation) or retention |

## Set up (once)

1. **Add the backup server** like any server (Add Server → Verify Host Key → Install Baron Helper). It should be in
   another provider / building than the site servers.
2. **Prepare Backup Server…** (right-click the server). Baron Helper creates:
   - the system account `baron-vault`: key login only, no password, home `/var/lib/baron/vault-home` (owned by root);
   - `/var/lib/baron/vault-home/.ssh/authorized_keys`, written ONLY by the helper (root 0644);
   - `/etc/sudoers.d/baron-vault`, validated with `visudo`: `baron-vault ALL=(root) NOPASSWD: /opt/baron/bin/baron-helper vault-receive *`;
   - `/var/lib/baron/vault` (root 0700).

   The extension then creates the **backup key** (32 random bytes) and shows it ONCE: save it in your password manager
   (`BARON-BACKUP-KEY-1:<name>:<key>`). It is kept in this computer's keychain. On another computer: **Enter Backup Key…**.
3. **Enable Offsite Backups…** on each site server (right-click the server). One confirmation for three steps:
   1. the site server creates its own SSH key (`/var/lib/baron/offsite/id_ed25519`, root-only);
   2. the backup server adds it to `authorized_keys` as
      `restrict,command="sudo -n /opt/baron/bin/baron-helper vault-receive <server id>" ssh-ed25519 …`;
   3. the site server stores the backup server's host key (the one **you verified** in the extension — never trusted on
      first use) and the backup key (sent on stdin), then tests the connection.

## What the site server's key can do

sshd runs the forced command whatever the key holder asks; `restrict` disables shells, ptys and forwarding.
`vault-receive` understands two requests only:

| Request | Result |
|---|---|
| `ping` | free space, the name the backup server knows this server by |
| `put` (site, backup id, files with size + sha256, metadata) | the files are stored in a new directory `…/<server id>/<site>/<backup>/`, each checked against its sha256; an existing backup is **never overwritten** (answer `exists`); a broken transfer leaves nothing |

No read, no list, no delete, no other server's directory. Someone who takes over a site server can add junk, but cannot
read or destroy the offsite copies.

## Sending

- After **every** backup (scheduled, manual, before update / restore / removal / maintenance) the helper sends every backup
  of that site that is not on the backup server yet (oldest first). This runs on the server: VS Code can be closed.
- Each file is encrypted with `gpg --symmetric --cipher-algo AES256` (with integrity check), into
  `/var/lib/baron/offsite/staging` — which needs free space about the size of the backup — then streamed over SSH.
- A failure (backup server off, network, full disk) **never fails the local backup**: it is recorded, shown in the tree
  ("Offsite: ⚠ …") and raised as an alert. The next backup or **Send Backups Offsite Now** sends everything pending.
- Sites of a restore drill (`drill-….baron-drill.local`) are never sent.

## Retention on the backup server

Per site: the newest backup of each of the last **30** days and **12** months that have backups, the newest backup, and
everything younger than a day. Applied after every upload and when you change it (**Offsite Retention…**).

## Backup Center

**Open Backup Center** (archive icon in the Servers view): every site of every connected server with its newest backup,
schedule, newest offsite copy and problems, plus every backup server with its free space and copies. Buttons: Backup
Now, Send Offsite, Restore Drill, Restore…, Verify…, Recreate Profile….

## Restore from an offsite copy

**Restore from Offsite Backup…** (Backup Center or the backup server's menu): choose the copy, the target server and the
target site. One confirmation (typed site name), then:

1. the encrypted files are downloaded to this computer and checked against the sha256 the backup server recorded;
2. they are uploaded to the target server and decrypted there (`backup-import`, key on stdin) and verified against the
   backup's own manifest;
3. the normal safe restore runs (pre-restore backup, site stopped, database + files replaced, migrate, check).

### The original server is gone

1. Add a new server, Prepare it, install Baron Helper.
2. **Recreate Profile from Offsite Backup…**: the exact profile revision (repositories, branches, commits) the site ran is
   in the copy's metadata; it is saved on the new server. Private repositories need their deploy keys there first.
3. **Build Image**, **New Site** with the same applications (the name may stay the same once DNS points to the new server).
4. **Enable Offsite Backups…** for the new server (optional, recommended), then **Restore from Offsite Backup…** and pick
   the old server's copy.

## Restore Drill

Proves that a backup really restores. **Restore Drill…** on a backup (or the site's Backups):

1. a temporary site `drill-<id>.baron-drill.local` is created on the same server (same image and apps, small);
2. the backup is copied to it (`backup-copy`) and restored;
3. it is checked: answers `/api/method/ping`, users, DocTypes, tables, installed applications;
4. it is deleted completely (containers, database, volumes and its own backups) — also when a step failed.

The real site is never touched. A report opens at the end.

## Maintenance (site menu)

| Button | What runs | Safety |
|---|---|---|
| Clear Cache | `frappe clear-cache`, `clear-website-cache` | — |
| Maintenance Mode On / Off | `frappe set-maintenance-mode on/off` | visitors get 503; Administrator can log in |
| Scheduler On / Off | `frappe enable-scheduler` / `disable-scheduler` | — |
| Check Site | ping, users, DocTypes, tables, apps, maintenance mode, scheduler | read-only |
| Migrate… | backup (`pre-maint`) → worker + scheduler stopped → `frappe migrate` → started → checked | on failure the site stays **stopped** with the backup to restore named |
| Install App… | backup → `frappe install-app <app>` (the app must be in the site's image) | same |
| Remove App… | backup → `frappe uninstall-app <app> --yes --no-backup` | typed confirmation (app name); its tables and data are deleted |

To add an application that is not in the image: add it to the profile (New Profile Revision…), Build Image, Update Site,
then Install App….

## Update Sites in Bulk

**Update Sites in Bulk…** (server menu or Command Palette): choose servers and a Framework Profile. Every site on an
older revision of that profile is offered; missing images are built first (each build confirmed). One typed confirmation
(`update`) for the whole list, then one site after another with the normal safe update. **The first failure stops the
run**: that site stays stopped with Rollback Update… offered, no further site is started, and the report lists what was
updated, what failed and what was not started.

## Files

| Where | What |
|---|---|
| site server `/var/lib/baron/offsite/` (root 0700) | `id_ed25519` (+ `.pub`), `known_hosts` (the pinned backup server key), `passphrase` (the backup key, 0600), `config.json`, `status.json`, `offsite.log`, `staging/` (temporary) |
| site server `site.json` → `offsite` | ids sent, last copy, last error |
| backup server `/etc/baron/vault.json` (0600) | authorized servers (id, name, public key), retention |
| backup server `/var/lib/baron/vault/<server id>/<site>/<backup>/` | `*.gpg` + `meta.json` (files with size + sha256, plain metadata: kind, date, image, app versions, profile revision) |
| this computer | the backup key in the OS keychain (`baron.server.<backup server id>.vaultKey`) |

## Manual recovery without the extension

On any Linux machine with `gpg`, with a copy of the directory and the key:

```sh
echo -n '<key>' > key; chmod 600 key
for f in *.gpg; do gpg --batch --pinentry-mode loopback --passphrase-file key -o "${f%.gpg}" -d "$f"; done
```

The result is an ordinary Baron backup (manifest + Frappe's own files): upload it with **Upload Backup…** or restore it with
`bench --site <site> restore` by hand.
