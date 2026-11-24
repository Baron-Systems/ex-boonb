import { HELPER_SHA256, HELPER_VERSION } from './helperSource.generated';
import { HELPER_PATH } from './protocol';

/**
 * Root scripts (sudo password, explicit approval) that install / remove baron-helper, and the read-only integrity probe
 * run as the SSH user. Nothing here is executed silently.
 */

/** Exact sudoers content. `$U` is the validated SSH user name (^[a-z_][a-z0-9_-]{0,31}$). */
export function sudoersFor(user: string): string {
  return [
    '# Managed by Baron Frappe Manager. Grants ONLY the root-owned helper, without password.',
    `Defaults:${user} !requiretty`,
    `Defaults:${user} listpw=never`,
    `Defaults!${HELPER_PATH} env_reset, !setenv, secure_path="/usr/sbin:/usr/bin:/sbin:/bin"`,
    `${user} ALL=(root) NOPASSWD: ${HELPER_PATH}`,
    '',
  ].join('\n');
}

/**
 * Install, upgrade or re-register (root). "$1" base64 helper source, "$2" expected sha256, "$3" NEW helper serverId (uuid),
 * "$4" SSH user, "$5" approval key id, "$6" Ed25519 PUBLIC key (base64url), "$7" remove-docker-group flag (1/0), "$8" 1 when
 * the server previously failed its integrity check (recorded in the server audit log; trust is NOT restored by this).
 * No secret is sent here. Every Baron-owned file is rewritten from the extension's copy; nothing existing is reused.
 */
export const HELPER_INSTALL_SCRIPT = String.raw`set -eu
umask 077
M='@@BARON@@'
fail() { echo "$M error $1"; exit 20; }
U="$4"
id -u "$U" >/dev/null 2>&1 || fail "unknown-user"
UID_N="$(id -u "$U")"; GID_N="$(id -g "$U")"
[ "$UID_N" != 0 ] || fail "root-user-not-supported"
[ -x /usr/bin/python3 ] || fail "python3-missing"
/usr/bin/python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || fail "python3-too-old"
command -v visudo >/dev/null 2>&1 || fail "visudo-missing"
[ -d /etc/sudoers.d ] || fail "no-sudoers-d"
grep -Eq '^[@#]includedir[[:space:]]+/etc/sudoers.d' /etc/sudoers || fail "sudoers-d-not-included"
[ -x /usr/bin/docker ] || fail "docker-missing"
[ -x /usr/bin/openssl ] || fail "openssl-missing"
pem="$(/usr/bin/python3 -I -c 'import base64,sys
k=base64.urlsafe_b64decode(sys.argv[1]+"=")
assert len(k)==32
print("-----BEGIN PUBLIC KEY-----\n"+base64.b64encode(bytes.fromhex("302a300506032b6570032100")+k).decode()+"\n-----END PUBLIC KEY-----")' "$6" 2>/dev/null)" || fail "bad-public-key"
printf '%s\n' "$pem" | OPENSSL_CONF=/dev/null /usr/bin/openssl pkey -pubin -noout >/dev/null 2>&1 || fail "openssl-without-ed25519"
command -v runuser >/dev/null 2>&1 || fail "runuser-missing"
for p in /opt/baron /opt/baron/bin /opt/baron/bin/baron-helper /etc/baron /etc/baron/helper.json /etc/baron/approval.json \
         /etc/baron/docker-config /var/log/baron /etc/sudoers.d/baron-helper /etc/logrotate.d/baron-helper; do
  [ ! -L "$p" ] || fail "symlink-at-$p"
done
echo "$M step 1/6 helper program"
install -d -o root -g root -m 0755 /opt/baron /opt/baron/bin
tmp="$(mktemp /opt/baron/bin/.baron-helper.XXXXXX)"
trap 'rm -f "$tmp" /etc/baron/.tmp.* /etc/sudoers.d/.baron-helper.* 2>/dev/null || true' EXIT
printf %s "$1" | base64 -d > "$tmp"
sha="$(sha256sum "$tmp" | cut -d' ' -f1)"
[ "$sha" = "$2" ] || fail "checksum-mismatch"
chown root:root "$tmp"; chmod 0755 "$tmp"
mv -f "$tmp" ${HELPER_PATH}
echo "$M step 2/6 configuration"
install -d -o root -g root -m 0755 /etc/baron
# recreated EMPTY: content planted there (config.json, credential helpers, proxies) would be used by Docker as root
rm -rf /etc/baron/docker-config
install -d -o root -g root -m 0700 /etc/baron/docker-config
# outstanding challenges and terminal tickets belong to the previous registration
rm -rf /run/baron-helper
t="$(mktemp /etc/baron/.tmp.XXXXXX)"
printf '{"schema":1,"serverId":"%s","user":"%s","uid":%s,"gid":%s}\n' "$3" "$U" "$UID_N" "$GID_N" > "$t"
chown root:root "$t"; chmod 0644 "$t"; mv -f "$t" /etc/baron/helper.json
t="$(mktemp /etc/baron/.tmp.XXXXXX)"
printf '{"v":2,"alg":"ed25519","kid":"%s","pub":"%s"}\n' "$5" "$6" > "$t"
chown root:root "$t"; chmod 0600 "$t"; mv -f "$t" /etc/baron/approval.json
install -d -o root -g root -m 0700 /var/log/baron
if [ "$8" = 1 ]; then
  printf '{"ts":"%s","verb":"re-register","result":"after-integrity-failure","serverId":"%s","kid":"%s","note":"helper files rewritten; server trust NOT restored"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$3" "$5" >> /var/log/baron/helper.jsonl
  chmod 0600 /var/log/baron/helper.jsonl
fi
echo "$M step 3/6 log rotation"
t="$(mktemp /etc/baron/.tmp.XXXXXX)"
printf '/var/log/baron/helper.jsonl {\n  weekly\n  rotate 12\n  compress\n  missingok\n  notifempty\n  create 0600 root root\n}\n' > "$t"
chown root:root "$t"; chmod 0644 "$t"; mv -f "$t" /etc/logrotate.d/baron-helper
echo "$M step 4/6 sudoers rule (validated with visudo)"
t="$(mktemp /etc/sudoers.d/.baron-helper.XXXXXX)"
cat > "$t" <<BARON_SUDOERS
# Managed by Baron Frappe Manager. Grants ONLY the root-owned helper, without password.
Defaults:$U !requiretty
Defaults:$U listpw=never
Defaults!${HELPER_PATH} env_reset, !setenv, secure_path="/usr/sbin:/usr/bin:/sbin:/bin"
$U ALL=(root) NOPASSWD: ${HELPER_PATH}
BARON_SUDOERS
chown root:root "$t"; chmod 0440 "$t"
visudo -cf "$t" >/dev/null || fail "sudoers-invalid"
mv -f "$t" /etc/sudoers.d/baron-helper
visudo -c >/dev/null || { rm -f /etc/sudoers.d/baron-helper; fail "sudoers-broken-rolled-back"; }
echo "$M step 5/6 docker group"
if [ "$7" = 1 ] && id -nG "$U" | tr ' ' '\n' | grep -qx docker; then
  gpasswd -d "$U" docker >/dev/null
  echo "removed $U from the docker group (direct Docker access is root-equivalent)"
else
  echo "docker group unchanged"
fi
echo "$M step 6/6 self-test as $U"
v="$(runuser -u "$U" -- sudo -n ${HELPER_PATH} version 2>&1 | tail -1)"
case "$v" in '{"ok":true,'*) ;; *) fail "self-test-failed";; esac
echo "$M helper-installed $v"
`;

/** Remove (root). "$1" SSH user. Removes the sudoers rule FIRST; keeps the audit log as evidence. Never touches groups. */
export const HELPER_REMOVE_SCRIPT = String.raw`set -eu
M='@@BARON@@'
rm -f /etc/sudoers.d/baron-helper
visudo -c >/dev/null || echo "$M warning sudoers-check-failed"
rm -f ${HELPER_PATH} /etc/baron/helper.json /etc/baron/approval.json /etc/logrotate.d/baron-helper
rmdir /etc/baron/docker-config 2>/dev/null || true
rm -rf /run/baron-helper
echo "$M helper-removed (audit log kept in /var/log/baron)"
`;

const PROBE_PATHS = ['/opt', '/opt/baron', '/opt/baron/bin', HELPER_PATH, '/etc/baron', '/etc/baron/helper.json', '/etc/baron/approval.json', '/etc/baron/docker-config'];

/** Read-only integrity probe as the SSH user. Never needs a password (listpw=never once installed). */
export const HELPER_PROBE_SCRIPT = String.raw`set -u
M='@@BARON@@'
for p in ${PROBE_PATHS.join(' ')}; do
  if [ -L "$p" ]; then echo "$M stat $p symlink"; elif [ -e "$p" ]; then echo "$M stat $p $(stat -c '%u %g %a %F' "$p" 2>/dev/null || echo unreadable)"; else echo "$M stat $p missing"; fi
done
if [ -r ${HELPER_PATH} ]; then echo "$M sha256 $(sha256sum ${HELPER_PATH} | cut -d' ' -f1)"; fi
echo "$M uid $(id -u)"
echo "$M groups $(id -nG)"
echo "$M sock $(stat -c '%U %G %a' /var/run/docker.sock 2>/dev/null || echo missing)"
echo "$M rules-begin"
sudo -n -l 2>&1 | head -60
echo "$M rules-end"
if [ -x ${HELPER_PATH} ]; then echo "$M version $(sudo -n ${HELPER_PATH} version 2>&1 | tail -1)"; fi
`;

export type DockerAccessState = 'helper-verified' | 'legacy-group' | 'helper-outdated' | 'helper-integrity-failed' | 'none';

/**
 * Genuine helper releases an upgrade may replace WITHOUT treating the server as tampered (exact checksums only). Anything
 * else that differs from this extension's helper is an integrity failure.
 */
export const KNOWN_HELPER_RELEASES: Readonly<Record<string, string>> = Object.freeze({
  '1.0.0': 'bd21b3c252491be8ad30e3abec2b92378ed3deae1abfd2a7434b9d102ed80544',
});

export interface HelperProbe {
  stats: Record<string, { uid: number; gid: number; mode: string; type: string } | 'missing' | 'symlink'>;
  sha256?: string;
  uid?: number;
  groups: string[];
  sock?: string;
  sudo: string;
  version?: { ok?: boolean; version?: string; policy?: number; sha256?: string; serverId?: string; user?: string; approvalKid?: string | null; approvalPub?: string | null; message?: string };
}

export function parseHelperProbe(out: string): HelperProbe {
  const p: HelperProbe = { stats: {}, groups: [], sudo: '' };
  const lines = out.replace(/\r/g, '').split('\n');
  let inSudo = false;
  const sudo: string[] = [];
  for (const l of lines) {
    if (l === '@@BARON@@ rules-begin') {
      inSudo = true;
      continue;
    }
    if (l === '@@BARON@@ rules-end') {
      inSudo = false;
      continue;
    }
    if (inSudo) {
      sudo.push(l);
      continue;
    }
    const m = /^@@BARON@@ (\S+) ?(.*)$/.exec(l);
    if (!m) {
      continue;
    }
    const [, k, v] = m;
    if (k === 'stat') {
      const [file, ...rest] = v.split(' ');
      if (rest[0] === 'missing' || rest[0] === 'symlink') {
        p.stats[file] = rest[0];
      } else if (rest[0] === 'unreadable') {
        p.stats[file] = { uid: -1, gid: -1, mode: '777', type: 'unreadable' };
      } else if (rest.length >= 4) {
        p.stats[file] = { uid: Number(rest[0]), gid: Number(rest[1]), mode: rest[2], type: rest.slice(3).join(' ') };
      }
    } else if (k === 'sha256') {
      p.sha256 = v.trim();
    } else if (k === 'uid') {
      p.uid = Number(v);
    } else if (k === 'groups') {
      p.groups = v.trim().split(/\s+/).filter(Boolean);
    } else if (k === 'sock') {
      p.sock = v.trim();
    } else if (k === 'version') {
      try {
        p.version = JSON.parse(v) as HelperProbe['version'];
      } catch {
        p.version = { ok: false, message: v.slice(0, 200) };
      }
    }
  }
  p.sudo = sudo.join('\n');
  return p;
}

export interface HelperEvaluation {
  state: DockerAccessState;
  /** How read-only Docker data is obtained in this state. */
  readVia: 'helper' | 'group' | 'none';
  /** Why the helper is not verified (empty when verified). */
  problems: string[];
  /** Verified, but worth a persistent warning (e.g. unrestricted passwordless sudo exists anyway). */
  warnings: string[];
  installed: boolean;
  version?: string;
  helperServerId?: string;
  approvalKid?: string | null;
  approvalPub?: string | null;
  inDockerGroup: boolean;
}

const EXPECTED_MODES: Record<string, string> = {
  [HELPER_PATH]: '755',
  '/etc/baron/helper.json': '644',
  '/etc/baron/approval.json': '600',
  '/etc/baron/docker-config': '700',
};

/** Decide the Docker access state from a probe (pure). */
export function evaluateHelperProbe(p: HelperProbe): HelperEvaluation {
  const inDockerGroup = p.groups.includes('docker');
  const installed = p.stats[HELPER_PATH] !== undefined && p.stats[HELPER_PATH] !== 'missing';
  const problems: string[] = [];
  const warnings: string[] = [];
  if (!installed) {
    return { state: inDockerGroup ? 'legacy-group' : 'none', readVia: inDockerGroup ? 'group' : 'none', problems: ['baron-helper is not installed'], warnings, installed, inDockerGroup };
  }
  for (const f of PROBE_PATHS) {
    const s = p.stats[f];
    if (s === 'symlink') {
      problems.push(`${f} is a symlink`);
    } else if (s === 'missing' || s === undefined) {
      if (f !== '/etc/baron/approval.json') {
        problems.push(`${f} is missing`);
      }
    } else {
      if (s.uid !== 0) {
        problems.push(`${f} is not owned by root`);
      }
      const mode = parseInt(s.mode, 8);
      if (mode & 0o022) {
        problems.push(`${f} is writable by group/others (mode ${s.mode})`);
      }
      if (EXPECTED_MODES[f] && s.mode !== EXPECTED_MODES[f]) {
        problems.push(`${f} has mode ${s.mode}, expected ${EXPECTED_MODES[f]}`);
      }
    }
  }
  if (p.sha256 !== HELPER_SHA256) {
    problems.push(p.sha256 ? `helper checksum ${p.sha256.slice(0, 12)}… differs from this extension's helper ${HELPER_VERSION} (${HELPER_SHA256.slice(0, 12)}…)` : 'helper checksum unavailable');
  }
  const rule = new RegExp(`\\(root\\) NOPASSWD: ${HELPER_PATH.replace(/\//g, '\\/')}\\s*$`, 'm');
  if (!rule.test(p.sudo)) {
    problems.push('the sudoers rule for the helper is missing or different');
  }
  if (/NOPASSWD:\s*ALL\b/.test(p.sudo)) {
    warnings.push('this account also has unrestricted passwordless sudo (NOPASSWD: ALL) — the SSH key alone is root-equivalent regardless of Baron');
  } else {
    const other = p.sudo
      .split('\n')
      .filter((l) => /NOPASSWD:/.test(l) && !rule.test(l))
      .map((l) => l.trim());
    if (other.length) {
      warnings.push(`this account has other passwordless sudo rules besides the helper: ${other.join('; ').slice(0, 300)}`);
    }
  }
  if (p.sudo.split('\n').some((l) => /\(.*\)/.test(l) && /docker/.test(l) && !l.includes(HELPER_PATH))) {
    warnings.push('a sudo rule of this account mentions docker directly — that bypasses Baron Helper');
  }
  if (inDockerGroup) {
    problems.push('the account is still in the docker group (direct, root-equivalent Docker access)');
  }
  if (p.sock && p.sock !== 'missing') {
    const mode = parseInt(p.sock.split(' ')[2] ?? '0', 8);
    if (mode & 0o006) {
      problems.push(`the Docker socket is accessible to everyone (mode ${p.sock.split(' ')[2]})`);
    }
  }
  const v = p.version;
  if (!v?.ok) {
    problems.push(`helper self-check failed: ${v?.message ?? 'no answer'}`);
  } else {
    if (v.version !== HELPER_VERSION) {
      problems.push(`helper reports version ${v.version}, expected ${HELPER_VERSION}`);
    }
    if (v.sha256 !== HELPER_SHA256) {
      problems.push('helper reports a different checksum');
    }
  }
  // A genuine previous release (exact known checksum, reported by itself, nothing else wrong) is OUTDATED, not tampered.
  const knownOld = p.sha256 !== undefined && Object.values(KNOWN_HELPER_RELEASES).includes(p.sha256) && v?.ok === true && v.sha256 === p.sha256 && KNOWN_HELPER_RELEASES[v.version ?? ''] === p.sha256;
  const onlyVersion = problems.every((x) => /^helper checksum |^helper reports version |^helper reports a different checksum$/.test(x));
  if (problems.length && knownOld && onlyVersion) {
    return {
      state: 'helper-outdated',
      readVia: inDockerGroup ? 'group' : 'none',
      problems: [`Baron Helper ${v?.version} is installed; this extension needs ${HELPER_VERSION} (upgrade with "Install Baron Helper", sudo password)`],
      warnings,
      installed,
      version: v?.version,
      helperServerId: v?.serverId,
      approvalKid: null,
      approvalPub: null,
      inDockerGroup,
    };
  }
  return {
    state: problems.length ? 'helper-integrity-failed' : 'helper-verified',
    readVia: problems.length ? (inDockerGroup ? 'group' : 'none') : 'helper',
    problems,
    warnings,
    installed,
    version: v?.version,
    helperServerId: v?.serverId,
    approvalKid: v?.approvalKid,
    approvalPub: v?.approvalPub,
    inDockerGroup,
  };
}
