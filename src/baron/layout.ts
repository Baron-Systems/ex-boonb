/**
 * Baron's on-server layout and the scripts that create, inspect and update it.
 *
 *   /opt/baron                 root:root  0755   (the SSH user cannot rename/replace anything at this level)
 *   /opt/baron/jobs            root:root  0755   root-run jobs (Phase 3 installer) — never writable by the SSH user
 *   /opt/baron/state           user       0750   state.json (+ .lock, state.json.bak)
 *   /opt/baron/profiles        user       0750   Framework Profiles (4c)
 *   /opt/baron/sites           user       0750   per-site compose projects (4e)
 *   /opt/baron/secrets         user       0700   deploy keys, git known_hosts (4b)
 *   /opt/baron/secrets/deploy  user       0700
 */
export const BARON_ROOT = '/opt/baron';

export interface LayoutEntry {
  path: string;
  owner: 'root' | 'user';
  mode: string;
}

export const LAYOUT: readonly LayoutEntry[] = [
  { path: '/opt/baron', owner: 'root', mode: '755' },
  { path: '/opt/baron/jobs', owner: 'root', mode: '755' },
  { path: '/opt/baron/state', owner: 'user', mode: '750' },
  { path: '/opt/baron/profiles', owner: 'user', mode: '750' },
  { path: '/opt/baron/sites', owner: 'user', mode: '750' },
  { path: '/opt/baron/secrets', owner: 'user', mode: '700' },
  { path: '/opt/baron/secrets/deploy', owner: 'user', mode: '700' },
];

export const STATE_FILE = '/opt/baron/state/state.json';

/** Read-only: reports type/owner/mode of every layout path and the state file content. */
export const INSPECT_SCRIPT = String.raw`set -u
for p in ${LAYOUT.map((l) => l.path).join(' ')} ${STATE_FILE}; do
  if [ -L "$p" ]; then printf '@@BARON@@ path %s symlink\n' "$p"
  elif [ -e "$p" ]; then printf '@@BARON@@ path %s %s\n' "$p" "$(stat -c '%U %G %a %F' "$p")"
  else printf '@@BARON@@ path %s missing\n' "$p"; fi
done
printf '@@BARON@@ user %s %s\n' "$(id -un)" "$(id -gn)"
printf '@@BARON@@ state\n'
if [ -f ${STATE_FILE} ] && [ ! -L ${STATE_FILE} ]; then head -c 1048576 ${STATE_FILE}; fi
`;

/**
 * Runs as root (sudo) only after approval. "$1" SSH user, "$2" base64 initial state JSON.
 * Idempotent: creates what is missing, corrects owner/mode of the layout directories (never recursively), refuses
 * symlinks or non-directories at layout paths, and NEVER overwrites an existing state.json.
 */
export const PREPARE_SCRIPT = String.raw`set -eu
U="$1"; INIT="$2"
id -u "$U" >/dev/null 2>&1 || { echo "@@BARON@@ error unknown user $U"; exit 20; }
G="$(id -gn "$U")"
for p in ${LAYOUT.map((l) => l.path).join(' ')} ${STATE_FILE}; do
  if [ -L "$p" ]; then echo "@@BARON@@ error refusing symlink at $p"; exit 21; fi
done
for p in ${LAYOUT.map((l) => l.path).join(' ')}; do
  if [ -e "$p" ] && [ ! -d "$p" ]; then echo "@@BARON@@ error not a directory: $p"; exit 22; fi
done
mk() {
  if [ -d "$1" ]; then st=kept; else st=created; fi
  install -d -o "$2" -g "$3" -m "$4" "$1"
  chown "$2:$3" "$1"; chmod "$4" "$1"
  echo "@@BARON@@ $st $1 $2:$3 $4"
}
${LAYOUT.map((l) => `mk ${l.path} ${l.owner === 'root' ? 'root root' : '"$U" "$G"'} 0${l.mode}`).join('\n')}
if [ -e ${STATE_FILE} ]; then
  echo "@@BARON@@ kept ${STATE_FILE}"
else
  tmp="$(mktemp /opt/baron/state/.init.XXXXXX)"
  printf %s "$INIT" | base64 -d > "$tmp"
  python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$tmp" || { rm -f "$tmp"; echo "@@BARON@@ error invalid initial state"; exit 23; }
  chown "$U:$G" "$tmp"; chmod 0640 "$tmp"
  mv "$tmp" ${STATE_FILE}
  echo "@@BARON@@ created ${STATE_FILE}"
fi
echo "@@BARON@@ prepared"
`;

/**
 * Compare-and-swap write of state.json as the SSH user (no sudo). "$1" expected current revision, "$2" base64 new state.
 * Holds an flock on /opt/baron/state/.lock; refuses when the revision on disk differs (concurrent writer), when the new
 * state does not keep serverUuid/schemaVersion or does not advance the revision by exactly one, or when the current file
 * is unreadable. Keeps the previous version as state.json.bak; the replace is an atomic rename.
 */
export const STATE_CAS_SCRIPT = String.raw`set -eu
D=/opt/baron/state; F="$D/state.json"
if [ ! -d "$D" ] || [ -L "$D" ] || [ ! -f "$F" ] || [ -L "$F" ]; then echo "@@BARON@@ not-prepared"; exit 4; fi
exec 9>>"$D/.lock"
flock -w 30 9 || { echo "@@BARON@@ lock-timeout"; exit 5; }
tmp="$(mktemp "$D/.state.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
printf %s "$2" | base64 -d > "$tmp"
python3 - "$F" "$tmp" "$1" <<'BARON_PY'
import json, sys
try:
    cur = json.load(open(sys.argv[1]))
except Exception as e:
    print("@@BARON@@ corrupt-current %s" % type(e).__name__); sys.exit(7)
try:
    new = json.load(open(sys.argv[2]))
except Exception as e:
    print("@@BARON@@ invalid-new %s" % type(e).__name__); sys.exit(6)
exp = int(sys.argv[3])
if cur.get("revision") != exp:
    print("@@BARON@@ conflict %s" % cur.get("revision")); sys.exit(3)
if new.get("revision") != exp + 1 or new.get("serverUuid") != cur.get("serverUuid") or new.get("schemaVersion") != cur.get("schemaVersion"):
    print("@@BARON@@ invalid-new identity/revision"); sys.exit(6)
BARON_PY
chmod 0640 "$tmp"
cp -p "$F" "$F.bak"
mv -f "$tmp" "$F"
trap - EXIT
echo "@@BARON@@ written $(( $1 + 1 ))"
`;
