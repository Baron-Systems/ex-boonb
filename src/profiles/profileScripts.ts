/**
 * Server-side scripts for Framework Profiles (/opt/baron/profiles/<id>/rev-<n>.json).
 * Revisions are immutable: created with a hard link (fails if the file exists), mode 0440, under an flock.
 * The server verifies the content independently before writing: schema, ids, sha256(canonical(hashInput)) == hash,
 * hashInput consistent with the commits/digests in the file, and no credential-looking content.
 */
export const PROFILES_DIR = '/opt/baron/profiles';

/** Python verifier shared by save and list (reads one revision JSON from argv[1]; prints problems). */
export const VERIFY_PY = String.raw`
import hashlib, json, re, sys

def canon(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def problems(rev):
    p = []
    if rev.get("schema") != 1: p.append("schema")
    if not re.fullmatch(r"p-[a-z0-9][a-z0-9-]{1,38}[a-z0-9]", str(rev.get("profileId", ""))): p.append("profileId")
    if not isinstance(rev.get("revision"), int) or rev["revision"] < 1: p.append("revision")
    hi = rev.get("hashInput") or {}
    if hashlib.sha256(canon(hi).encode("utf-8")).hexdigest() != rev.get("hash"): p.append("hash")
    fw = rev.get("framework") or {}
    if (hi.get("framework") or {}).get("commit") != fw.get("commit"): p.append("hashInput.framework")
    apps = rev.get("apps") or []
    happs = hi.get("apps") or []
    if [(a.get("name"), a.get("commit")) for a in apps] != [(a.get("name"), a.get("commit")) for a in happs]: p.append("hashInput.apps")
    b = rev.get("builder") or {}
    hb = hi.get("builder") or {}
    if hb.get("baseImageDigest") != b.get("baseImageDigest") or hb.get("nodeTarballSha256") != (b.get("nodeTarball") or {}).get("sha256") or hb.get("version") != b.get("version"): p.append("hashInput.builder")
    if hi.get("runtime") != rev.get("runtime"): p.append("hashInput.runtime")
    if re.search(r"-----BEGIN|PRIVATE KEY|\bpassword\b|\btoken\b|\bsecret\b|ghp_[A-Za-z0-9]{10,}|://[^/\s:@]+:[^/\s@]+@", json.dumps(rev), re.I): p.append("credential-like content")
    return p
`;

/** "$1" profile id, "$2" revision, "$3" base64 JSON. */
export const PROFILE_SAVE_SCRIPT = String.raw`set -eu
B=${PROFILES_DIR}
if [ ! -d "$B" ] || [ -L "$B" ]; then echo "@@BARON@@ error not-prepared"; exit 4; fi
D="$B/$1"
if [ -L "$D" ]; then echo "@@BARON@@ error symlink"; exit 21; fi
mkdir -p -m 0750 "$D"
exec 9>>"$D/.lock"
flock -w 30 9 || { echo "@@BARON@@ error lock-timeout"; exit 5; }
tmp="$(mktemp "$D/.rev.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
printf %s "$3" | base64 -d > "$tmp"
python3 - "$tmp" "$1" "$2" "$D" <<'BARON_PY'
${VERIFY_PY}
import os
path, pid, rev, d = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
try:
    obj = json.load(open(path))
except Exception:
    print("@@BARON@@ error invalid-json"); sys.exit(6)
p = problems(obj)
if obj.get("profileId") != pid or obj.get("revision") != rev: p.append("id/revision mismatch")
if p:
    print("@@BARON@@ error rejected " + ",".join(p)); sys.exit(6)
existing = sorted(int(m.group(1)) for m in (re.fullmatch(r"rev-(\d+)\.json", f) for f in os.listdir(d)) if m)
expected = (existing[-1] + 1) if existing else 1
if rev != expected:
    print("@@BARON@@ error revision-conflict expected %d" % expected); sys.exit(3)
BARON_PY
chmod 0440 "$tmp"
if ! ln "$tmp" "$D/rev-$2.json" 2>/dev/null; then echo "@@BARON@@ error exists"; exit 3; fi
rm -f "$tmp"
trap - EXIT
echo "@@BARON@@ saved $1 $2"
`;

/** Read-only: every profile with its revision numbers, the latest revision content and a server-side integrity verdict. */
export const PROFILES_LIST_SCRIPT = String.raw`set -u
B=${PROFILES_DIR}
if [ ! -d "$B" ]; then echo "@@BARON@@ not-prepared"; exit 0; fi
python3 - "$B" <<'BARON_PY'
${VERIFY_PY}
import os
base = sys.argv[1]
for pid in sorted(os.listdir(base)):
    d = os.path.join(base, pid)
    if not re.fullmatch(r"p-[a-z0-9][a-z0-9-]{1,38}[a-z0-9]", pid) or os.path.islink(d) or not os.path.isdir(d):
        continue
    revs = sorted(int(m.group(1)) for m in (re.fullmatch(r"rev-(\d+)\.json", f) for f in os.listdir(d)) if m)
    if not revs:
        continue
    out = {"id": pid, "revisions": revs, "integrity": {}}
    for n in revs:
        f = os.path.join(d, "rev-%d.json" % n)
        try:
            obj = json.load(open(f))
            out["integrity"][str(n)] = problems(obj) + ([] if obj.get("profileId") == pid and obj.get("revision") == n else ["id/revision mismatch"])
            if n == revs[-1]:
                out["latest"] = obj
        except Exception as e:
            out["integrity"][str(n)] = ["unreadable: " + type(e).__name__]
    print("@@BARON@@ profile " + json.dumps(out, ensure_ascii=False))
BARON_PY
`;

/** Read-only: one revision ("$1" id, "$2" revision). */
export const PROFILE_READ_SCRIPT = String.raw`set -u
f="${PROFILES_DIR}/$1/rev-$2.json"
if [ -f "$f" ] && [ ! -L "$f" ]; then head -c 1048576 "$f"; else echo "@@BARON@@ missing"; fi
`;

/**
 * Read-only builder resolution: CPU architecture, the base image INDEX digest (docker buildx imagetools — no pull) and the
 * latest Node "$2".x linux tarball from the Node distribution's SHASUMS256 (printed to stdout, nothing written).
 * "$1" logical image (python:3.14-slim-trixie), "$2" node major, "$3" image registry prefix, "$4" Node distribution URL.
 */
export const BUILDER_RESOLVE_SCRIPT = String.raw`set -u
arch="$(dpkg --print-architecture 2>/dev/null || uname -m)"
printf '@@BARON@@ arch %s\n' "$arch"
case "$arch" in amd64|x86_64) na=x64;; arm64|aarch64) na=arm64;; *) na=unsupported;; esac
if command -v docker >/dev/null 2>&1; then
  printf '@@BARON@@ image %s\n' "$(timeout 90 docker buildx imagetools inspect "$3/$1" --format '{{.Manifest.Digest}}' 2>&1 | tr '\r\n' '  ' | head -c 400)"
else
  echo "@@BARON@@ image no-docker"
fi
printf '@@BARON@@ node %s\n' "$(timeout 30 curl -fsS --proto =https "$4/latest-v$2.x/SHASUMS256.txt" 2>&1 | grep -E "node-v[0-9.]+-linux-$na\.tar\.xz$" | head -1)"
`;

/** Same as BUILDER_RESOLVE_SCRIPT, but Docker is reached only through baron-helper (Phase 4d.0). */
export const BUILDER_RESOLVE_HELPER_SCRIPT = String.raw`set -u
arch="$(dpkg --print-architecture 2>/dev/null || uname -m)"
printf '@@BARON@@ arch %s\n' "$arch"
case "$arch" in amd64|x86_64) na=x64;; arm64|aarch64) na=arm64;; *) na=unsupported;; esac
printf '@@BARON@@ image %s\n' "$(timeout 100 sudo -n /opt/baron/bin/baron-helper imagetools-inspect "$3" "$1" 2>&1 | tr '\r\n' '  ' | head -c 400)"
printf '@@BARON@@ node %s\n' "$(timeout 30 curl -fsS --proto =https "$4/latest-v$2.x/SHASUMS256.txt" 2>&1 | grep -E "node-v[0-9.]+-linux-$na\.tar\.xz$" | head -1)"
`;
