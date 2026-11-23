/**
 * Server-side scripts for Git access. Private keys are generated ON the server and never printed: scripts only ever
 * output public keys and fingerprints. All paths are fixed under /opt/baron/secrets; parameters arrive as validated
 * positional arguments.
 */
export const DEPLOY_DIR = '/opt/baron/secrets/deploy';
export const GIT_KNOWN_HOSTS = '/opt/baron/secrets/git_known_hosts';

/** Fingerprints GitHub publishes for github.com (docs.github.com → "GitHub's SSH key fingerprints"). */
export const OFFICIAL_HOST_FINGERPRINTS: Readonly<Record<string, readonly string[]>> = {
  'github.com': [
    'SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU', // ed25519
    'SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM', // ecdsa-sha2-nistp256
    'SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s', // rsa
  ],
};

const SSH_FOR_GIT = (key: string) =>
  `ssh -F /dev/null -i ${key} -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o PasswordAuthentication=no ` +
  `-o KbdInteractiveAuthentication=no -o StrictHostKeyChecking=yes -o UserKnownHostsFile=${GIT_KNOWN_HOSTS} ` +
  `-o GlobalKnownHostsFile=/dev/null -o ForwardAgent=no -o ClearAllForwardings=yes -o ConnectTimeout=15 -o LogLevel=ERROR`;

/** Read-only: public keys + fingerprints of deploy keys; known Git hosts. Never reads private key files. */
export const KEYS_STATUS_SCRIPT = String.raw`set -u
D=${DEPLOY_DIR}
if [ ! -d "$D" ]; then echo "@@BARON@@ not-prepared"; exit 0; fi
for p in "$D"/*.pub; do
  [ -f "$p" ] || continue
  id="$(basename "$p" .pub)"
  case "$id" in .retired-*) continue;; esac
  printf '@@BARON@@ key %s %s %s %s\n' "$id" "$(ssh-keygen -lf "$p" | awk '{print $2}')" "$(ls "$D"/.retired-"$id"-*.pub 2>/dev/null | wc -l)" "$(head -c 600 "$p" | tr -d '\n')"
done
if [ -f ${GIT_KNOWN_HOSTS} ]; then
  while read -r h t k; do
    [ -n "$h" ] || continue
    case "$h" in '#'*) continue;; esac
    printf '@@BARON@@ host %s %s %s\n' "$h" "$t" "$k"
  done < ${GIT_KNOWN_HOSTS}
fi
`;

/** Read-only: fetch the Git host's public keys as seen FROM the server ("$1" host, "$2" port). */
export const HOSTKEY_SCAN_SCRIPT = String.raw`set -u
timeout 20 ssh-keyscan -T 10 -p "$2" -t ed25519,ecdsa,rsa "$1" 2>/dev/null
`;

/** Pin (replace) the keys for one Git host: "$1" known_hosts host field, "$2" base64 lines. flock + atomic rename. */
export const HOSTKEY_PIN_SCRIPT = String.raw`set -eu
S=/opt/baron/secrets; F=${GIT_KNOWN_HOSTS}
if [ ! -d "$S" ] || [ -L "$S" ] || [ -L "$F" ]; then echo "@@BARON@@ error not-prepared"; exit 4; fi
exec 9>>"$S/.git_known_hosts.lock"
flock -w 30 9
umask 077
tmp="$(mktemp "$S/.kh.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
python3 - "$F" "$1" "$2" "$tmp" <<'BARON_PY'
import base64, os, sys
path, host, b64, tmp = sys.argv[1:5]
new = [l.strip() for l in base64.b64decode(b64).decode().splitlines() if l.strip()]
for l in new:
    parts = l.split()
    if len(parts) < 3 or parts[0] != host:
        print("@@BARON@@ error invalid-line"); sys.exit(6)
old = []
if os.path.exists(path):
    old = [l.rstrip("\n") for l in open(path) if l.strip() and l.split()[0] != host]
open(tmp, "w").write("\n".join(old + new) + "\n")
BARON_PY
chmod 0644 "$tmp"
mv -f "$tmp" "$F"
trap - EXIT
echo "@@BARON@@ pinned $1"
`;

/** Create a deploy key: "$1" app id, "$2" key comment. Refuses to overwrite. Prints ONLY the public key + fingerprint. */
export const KEY_CREATE_SCRIPT = String.raw`set -eu
D=${DEPLOY_DIR}; K="$D/$1"
if [ ! -d "$D" ] || [ -L "$D" ]; then echo "@@BARON@@ error not-prepared"; exit 4; fi
if [ -e "$K" ] || [ -e "$K.pub" ]; then echo "@@BARON@@ error exists"; exit 3; fi
umask 077
ssh-keygen -q -t ed25519 -N '' -C "$2" -f "$K"
chmod 0600 "$K"; chmod 0644 "$K.pub"
printf '@@BARON@@ pub %s\n' "$(cat "$K.pub")"
printf '@@BARON@@ fp %s\n' "$(ssh-keygen -lf "$K.pub" | awk '{print $2}')"
`;

/**
 * Rotate: the current pair is kept as .retired-<id>-<ts> (0600, for rollback until deleted) and a new pair takes its place.
 * The new public key must be added to the Git host (and the old one removed there) by the user.
 */
export const KEY_ROTATE_SCRIPT = String.raw`set -eu
D=${DEPLOY_DIR}; K="$D/$1"
if [ ! -d "$D" ] || [ -L "$D" ]; then echo "@@BARON@@ error not-prepared"; exit 4; fi
if [ ! -f "$K" ] || [ -L "$K" ]; then echo "@@BARON@@ error missing"; exit 3; fi
umask 077
ts="$(date -u +%Y%m%d%H%M%S)"
old="$(ssh-keygen -lf "$K.pub" | awk '{print $2}')"
ssh-keygen -q -t ed25519 -N '' -C "$2" -f "$D/.new-$1"
mv -f "$K" "$D/.retired-$1-$ts"; mv -f "$K.pub" "$D/.retired-$1-$ts.pub"
mv -f "$D/.new-$1" "$K"; mv -f "$D/.new-$1.pub" "$K.pub"
chmod 0600 "$K" "$D/.retired-$1-$ts"; chmod 0644 "$K.pub"
printf '@@BARON@@ retired %s\n' "$old"
printf '@@BARON@@ pub %s\n' "$(cat "$K.pub")"
printf '@@BARON@@ fp %s\n' "$(ssh-keygen -lf "$K.pub" | awk '{print $2}')"
`;

/** Delete the deploy key of an app (current + retired copies). Private keys are shredded when shred exists. */
export const KEY_DELETE_SCRIPT = String.raw`set -eu
D=${DEPLOY_DIR}
if [ ! -d "$D" ] || [ -L "$D" ]; then echo "@@BARON@@ error not-prepared"; exit 4; fi
n=0
for f in "$D/$1" "$D"/.retired-"$1"-*; do
  case "$f" in *.pub) continue;; esac
  [ -f "$f" ] || continue
  if command -v shred >/dev/null 2>&1; then shred -u -- "$f"; else rm -f -- "$f"; fi
  rm -f -- "$f.pub"
  n=$((n + 1))
done
echo "@@BARON@@ deleted $n"
`;

/**
 * Read-only repository check ("$1" url, "$2" branch, "$3" pinned commit or "", "$4" app id for the deploy key or "",
 * "$5" expected package). Works in its own mktemp directory under /tmp, removed on exit. Git runs with an isolated
 * HOME (no user/system config, no credential helpers, no URL rewrites) and only https/ssh transports.
 */
export const GIT_CHECK_SCRIPT = String.raw`set -u
export LC_ALL=C GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/false SSH_ASKPASS=/bin/false GIT_CONFIG_NOSYSTEM=1
URL="$1"; BR="$2"; WANT="$3"; APPID="$4"; PKG="$5"
M='@@BARON@@'
if ! command -v git >/dev/null 2>&1; then echo "$M error no-git"; exit 0; fi
tmp="$(mktemp -d /tmp/baron-gitcheck.XXXXXX)"
trap 'cd /; rm -rf -- "$tmp"' EXIT
export HOME="$tmp" XDG_CONFIG_HOME="$tmp"
if [ -n "$APPID" ]; then
  K="${DEPLOY_DIR}/$APPID"
  if [ ! -f "$K" ]; then echo "$M error no-key"; exit 0; fi
  if [ ! -f ${GIT_KNOWN_HOSTS} ]; then echo "$M error no-hostkey"; exit 0; fi
  export GIT_SSH_COMMAND="${SSH_FOR_GIT('$K')}"
fi
G() { timeout 300 git -c protocol.allow=never -c protocol.https.allow=always -c protocol.ssh.allow=always -c credential.helper= -c core.askPass=/bin/false "$@"; }
flat() { tr '\r\n' '  ' | head -c 1500; }
if ! refs="$(G ls-remote --heads -- "$URL" 2>&1)"; then printf '%s error access %s\n' "$M" "$(printf %s "$refs" | flat)"; exit 0; fi
head="$(printf '%s\n' "$refs" | awk -v r="refs/heads/$BR" '$2 == r {print $1}')"
if [ -z "$head" ]; then
  echo "$M error branch"
  printf '%s\n' "$refs" | awk '$2 ~ /^refs\/heads\// {sub("refs/heads/", "", $2); print "@@BARON@@ branchlist " $2}' | head -50
  exit 0
fi
echo "$M head $head"
target="$head"
if [ -n "$WANT" ]; then target="$WANT"; fi
if [ -n "$WANT" ] && [ "$WANT" != "$head" ]; then
  if ! out="$(G clone -q --bare --filter=tree:0 --single-branch --branch "$BR" -- "$URL" "$tmp/r.git" 2>&1)"; then printf '%s error fetch %s\n' "$M" "$(printf %s "$out" | flat)"; exit 0; fi
  cd "$tmp/r.git"
  # NOTE: in a partial clone, cat-file lazily fetches missing objects from the remote (git < 2.44 cannot disable
  # this), so presence alone does not prove branch membership. Existence first, then real ancestry.
  if ! G cat-file -e "$WANT^{commit}" 2>/dev/null; then echo "$M error commit-not-found"; exit 0; fi
  if ! G merge-base --is-ancestor "$WANT" "refs/heads/$BR" 2>/dev/null; then echo "$M error commit-not-on-branch"; exit 0; fi
else
  if ! out="$(G clone -q --bare --depth=1 --filter=blob:none --single-branch --branch "$BR" -- "$URL" "$tmp/r.git" 2>&1)"; then printf '%s error fetch %s\n' "$M" "$(printf %s "$out" | flat)"; exit 0; fi
  cd "$tmp/r.git"
fi
echo "$M target $target"
printf '%s top %s\n' "$M" "$(G ls-tree --name-only "$target" | flat)"
printf '%s pkg %s\n' "$M" "$(G ls-tree --name-only "$target" -- "$PKG/" 2>/dev/null | sed "s#^$PKG/##" | flat)"
for f in pyproject.toml setup.py package.json "$PKG/hooks.py" "$PKG/__init__.py"; do
  if G cat-file -e "$target:$f" 2>/dev/null; then
    printf '%s file %s\n' "$M" "$f"
    G cat-file -p "$target:$f" | head -c 65536
    printf '\n%s endfile\n' "$M"
  fi
done
echo "$M done"
`;
