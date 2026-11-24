#!/usr/bin/python3 -IS
"""baron-helper — the ONLY way the Baron account reaches Docker (Baron Frappe Manager, Phase 4d.0).

Runs as root through exactly one sudoers rule. It is NOT a general command executor:
  * a fixed verb table; every argument is validated against an allowlist grammar;
  * Docker is executed by absolute path with argv lists (never a shell) and a rebuilt environment;
  * change/destructive verbs (and the sensitive reads `logs` / `imagetools-inspect`) require a signed, single-use,
    time-limited approval (Ed25519). The server holds ONLY the public key; no secret ever reaches the server.
    Signatures are verified by the system OpenSSL (/usr/bin/openssl pkeyutl);
  * every call is written to a root-only audit log (never secrets, env values, stdin or stream content).

Standard library only; Python >= 3.10. Shebang flags are combined ("-IS"): Linux passes everything after the interpreter as ONE argument.
"""

import base64
import hashlib
import json
import os
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import time
import uuid

VERSION = "1.1.0"
POLICY_VERSION = 2

# ---------------------------------------------------------------- paths / test root

_TEST_ROOT = os.environ.get("BARON_HELPER_TEST_ROOT", "") if os.geteuid() != 0 else ""
# Test mode (unprivileged only): every path is re-rooted and the expected owner is the caller. As root it is ignored.
ROOT = _TEST_ROOT.rstrip("/")
OWNER_UID = os.geteuid() if ROOT else 0
HELPER_PATH = ROOT + "/opt/baron/bin/baron-helper"
CONFIG_PATH = ROOT + "/etc/baron/helper.json"
APPROVAL_PATH = ROOT + "/etc/baron/approval.json"
DOCKER_CONFIG = ROOT + "/etc/baron/docker-config"
AUDIT_DIR = ROOT + "/var/log/baron"
AUDIT_PATH = AUDIT_DIR + "/helper.jsonl"
RUN_DIR = ROOT + "/run/baron-helper"
DOCKER = (os.environ.get("BARON_HELPER_TEST_DOCKER", "") if ROOT else "") or "/usr/bin/docker"
OPENSSL = "/usr/bin/openssl"
DOCKER_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "DOCKER_CONFIG": DOCKER_CONFIG, "LC_ALL": "C", "HOME": "/root"}
if ROOT:
    DOCKER_ENV["PATH"] = os.path.dirname(DOCKER) + ":" + DOCKER_ENV["PATH"]
    DOCKER_ENV["HOME"] = ROOT

NONCE_TTL = 120
TICKET_TTL = 30
MAX_NONCES = 32
MAX_OUTPUT = 16 * 1024 * 1024
READ_TIMEOUT = 30
CHANGE_TIMEOUT = 120
STREAM_MAX_SECONDS = 12 * 3600
MARK = "@@BARON@@"
SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")  # SubjectPublicKeyInfo header for a raw Ed25519 key
SESSION_COMMS = ("sshd", "sshd-session")

EX_OK, EX_USAGE, EX_POLICY, EX_APPROVAL, EX_UNAVAILABLE, EX_INTERNAL, EX_BUSY = 0, 64, 65, 66, 69, 70, 75


class Refused(Exception):
    def __init__(self, code, rc, message):
        super().__init__(message)
        self.code, self.rc, self.message = code, rc, message


# ---------------------------------------------------------------- grammar

RE = {
    "id": re.compile(r"[a-f0-9]{64}"),
    "image": re.compile(r"sha256:[a-f0-9]{64}"),
    "volume": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}"),
    "tail": re.compile(r"[1-9][0-9]{0,5}|all"),
    "since": re.compile(r"[1-9][0-9]{0,5}[smh]|[0-9]{4}-[0-9]{2}-[0-9]{2}(T[0-9]{2}:[0-9]{2}(:[0-9]{2})?Z?)?"),
    "registry": re.compile(
        r"(?=.{1,200}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*"
    ),
    "logical": re.compile(r"python:[0-9]{1,2}\.[0-9]{1,2}-slim-trixie"),
    "n": re.compile(r"[1-9][0-9]{0,3}"),
    "user": re.compile(r"frappe"),
    "ticket": re.compile(r"[0-9a-f]{32}"),
    "req": re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"),
    "token": re.compile(r"v2\.([0-9a-f]{8})\.([A-Za-z0-9_-]{22})\.([0-9]{10})\.([A-Za-z0-9_-]{86})"),
    "kid": re.compile(r"[0-9a-f]{8}"),
    "pub": re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]"),
}
PRINTABLE = re.compile(r"[\x21-\x7e]*")

# verb -> (risk, positional grammar, allowed flags {flag: grammar or None for boolean})
VERBS = {
    "version": ("read", [], {}),
    "challenge": ("read", [], {}),
    "docker-info": ("read", [], {}),
    "inventory": ("read", [], {}),
    "events": ("read", [], {}),
    "logs": ("signed-read", ["id", "tail"], {"--since": "since", "--follow": None}),
    "imagetools-inspect": ("signed-read", ["registry", "logical"], {}),
    "audit-tail": ("read", ["n"], {}),
    "container-start": ("change", ["id"], {}),
    "container-stop": ("change", ["id"], {}),
    "container-restart": ("change", ["id"], {}),
    "container-rm": ("destructive", ["id"], {}),
    "image-rm": ("destructive", ["image"], {}),
    "network-rm": ("destructive", ["id"], {}),
    "volume-rm": ("destructive", ["volume"], {}),
    "exec-authorize": ("change", ["id"], {"--user": "user"}),
    "exec-shell": ("ticket", ["id", "ticket"], {"--user": "user"}),
    "approval-rotate": ("change", ["kid", "pub"], {}),
    "approval-revoke": ("destructive", [], {}),
}


def parse_args(argv):
    if not argv:
        raise Refused("usage", EX_USAGE, "no verb")
    verb, rest = argv[0], argv[1:]
    if verb not in VERBS:
        raise Refused("unknown-verb", EX_USAGE, "unknown verb")
    risk, positional, flags = VERBS[verb]
    pos, opts = [], {}
    i = 0
    while i < len(rest):
        a = rest[i]
        if not PRINTABLE.fullmatch(a) or len(a) > 300:
            raise Refused("bad-argument", EX_USAGE, "argument contains forbidden characters")
        if a.startswith("-"):
            if a not in flags or a in opts:
                raise Refused("bad-flag", EX_USAGE, "flag not allowed for this verb")
            g = flags[a]
            if g is None:
                opts[a] = True
                i += 1
                continue
            if i + 1 >= len(rest):
                raise Refused("bad-flag", EX_USAGE, "flag value missing")
            v = rest[i + 1]
            if not PRINTABLE.fullmatch(v) or not RE[g].fullmatch(v):
                raise Refused("bad-argument", EX_USAGE, "invalid value for " + a)
            opts[a] = v
            i += 2
            continue
        pos.append(a)
        i += 1
    if len(pos) != len(positional):
        raise Refused("bad-arity", EX_USAGE, "wrong number of arguments")
    for v, g in zip(pos, positional):
        if not RE[g].fullmatch(v):
            raise Refused("bad-argument", EX_USAGE, "invalid " + g)
        if g == "tail" and v != "all" and int(v) > 100000:
            raise Refused("bad-argument", EX_USAGE, "tail must be 1-100000 or all")
    return verb, risk, pos, opts


# ---------------------------------------------------------------- self checks

def _check_path(p, file_mode=None, must_exist=True):
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        if must_exist:
            raise Refused("integrity", EX_INTERNAL, "missing " + p)
        return
    if stat.S_ISLNK(st.st_mode):
        raise Refused("integrity", EX_INTERNAL, "symlink not allowed: " + p)
    if st.st_uid != OWNER_UID:
        raise Refused("integrity", EX_INTERNAL, "wrong owner: " + p)
    if st.st_mode & 0o022:
        raise Refused("integrity", EX_INTERNAL, "writable by group/others: " + p)
    if file_mode is not None and stat.S_IMODE(st.st_mode) != file_mode:
        raise Refused("integrity", EX_INTERNAL, "wrong mode: " + p)


def _check_chain(p, file_mode=None):
    _check_path(p, file_mode)
    d = os.path.dirname(p)
    stop = ROOT or "/"
    while True:
        if ROOT and d == ROOT:
            break
        if not ROOT:
            # system directories above /opt and /etc are root-owned and not group/other writable on Ubuntu
            st = os.lstat(d)
            if stat.S_ISLNK(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                raise Refused("integrity", EX_INTERNAL, "unsafe directory: " + d)
        else:
            _check_path(d)
        if d == stop or d == "/":
            break
        d = os.path.dirname(d)


def _check_system_binary(p):
    """/usr/bin/docker and /usr/bin/openssl: root-owned, not group/other writable, and so is every directory above."""
    try:
        real = os.path.realpath(p)
        for q in [real] + [os.path.dirname(real)]:
            st = os.stat(q)
            if st.st_uid != 0 or st.st_mode & 0o022:
                raise Refused("integrity", EX_INTERNAL, "unsafe system binary: " + p)
    except FileNotFoundError:
        if p == OPENSSL:
            raise Refused("integrity", EX_INTERNAL, "missing " + p)


def self_check():
    _check_chain(HELPER_PATH, 0o755)
    _check_chain(CONFIG_PATH, 0o644)
    _check_path(DOCKER_CONFIG, 0o700)
    st = os.lstat(DOCKER_CONFIG)
    if not stat.S_ISDIR(st.st_mode):
        raise Refused("integrity", EX_INTERNAL, "not a directory: " + DOCKER_CONFIG)
    if os.listdir(DOCKER_CONFIG):
        # an injected config.json could name credential helpers or proxies that Docker would run/use as root
        raise Refused("integrity", EX_INTERNAL, "unexpected content in " + DOCKER_CONFIG + " (must stay empty)")
    if not ROOT:
        _check_system_binary(DOCKER)
        _check_system_binary(OPENSSL)
    _check_path(APPROVAL_PATH, 0o600, must_exist=False)
    _check_path(AUDIT_DIR, 0o700, must_exist=False)


def load_config():
    try:
        with open(CONFIG_PATH, "rb") as f:
            cfg = json.loads(f.read(65536))
    except Exception:
        raise Refused("integrity", EX_INTERNAL, "unreadable config")
    if (
        not isinstance(cfg, dict)
        or cfg.get("schema") != 1
        or not RE["req"].fullmatch(str(cfg.get("serverId", "")))
        or not isinstance(cfg.get("uid"), int)
        or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", str(cfg.get("user", "")))
    ):
        raise Refused("integrity", EX_INTERNAL, "invalid config")
    return cfg


def caller_uid(cfg):
    if ROOT:
        return os.geteuid()
    sudo_uid = os.environ.get("SUDO_UID")
    if sudo_uid is None:
        return 0  # direct root use (diagnostics)
    if not sudo_uid.isdigit() or int(sudo_uid) != cfg["uid"]:
        raise Refused("caller", EX_POLICY, "caller is not the configured Baron account")
    return int(sudo_uid)


def own_sha256():
    h = hashlib.sha256()
    with open(HELPER_PATH, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- audit

class Audit:
    def __init__(self, verb, uid):
        self.rec = {"ts": _now_iso(), "pid": os.getpid(), "uid": uid, "verb": verb, "helper": VERSION, "policy": POLICY_VERSION}
        self.t0 = time.monotonic()

    def set(self, **kw):
        self.rec.update(kw)

    def write(self, result, rc, code=None):
        self.rec.update(result=result, rc=rc, ms=int((time.monotonic() - self.t0) * 1000))
        if code:
            self.rec["code"] = code
        try:
            os.makedirs(AUDIT_DIR, mode=0o700, exist_ok=True)
            fd = os.open(AUDIT_PATH, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, (json.dumps(self.rec, sort_keys=True, separators=(",", ":")) + "\n").encode())
            finally:
                os.close(fd)
        except OSError:
            pass


def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _short(s):
    return hashlib.sha256(s.encode()).hexdigest()[:12]


# ---------------------------------------------------------------- runtime dir, nonces, tickets

def run_dir(sub):
    for d in (RUN_DIR, RUN_DIR + "/" + sub):
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(d)
        if stat.S_ISLNK(st.st_mode) or st.st_uid != OWNER_UID or stat.S_IMODE(st.st_mode) != 0o700:
            raise Refused("integrity", EX_INTERNAL, "unsafe runtime directory")
    return RUN_DIR + "/" + sub


def _sweep(d, now):
    live = 0
    for name in os.listdir(d):
        p = d + "/" + name
        try:
            with open(p, "rb") as f:
                rec = json.loads(f.read(4096))
            if rec.get("exp", 0) < now or ".used." in name:
                os.unlink(p)
            else:
                live += 1
        except (OSError, ValueError):
            try:
                os.unlink(p)
            except OSError:
                pass
    return live


def _create_record_bytes(d, name, data):
    fd = os.open(d + "/" + name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def _create_record(d, name, rec):
    _create_record_bytes(d, name, json.dumps(rec).encode())


def _consume(d, name):
    """Atomically take a single-use record: the first rename wins, every concurrent or later attempt fails."""
    src = d + "/" + name
    dst = src + ".used." + str(os.getpid()) + "." + secrets.token_hex(4)
    try:
        os.rename(src, dst)
    except FileNotFoundError:
        return None
    try:
        with open(dst, "rb") as f:
            return json.loads(f.read(4096))
    finally:
        try:
            os.unlink(dst)
        except OSError:
            pass


def new_challenge(uid):
    d = run_dir("nonces")
    now = int(time.time())
    if _sweep(d, now) >= MAX_NONCES:
        raise Refused("busy", EX_BUSY, "too many outstanding challenges")
    nonce = base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("=")
    _create_record(d, nonce, {"uid": uid, "issued": now, "exp": now + NONCE_TTL})
    return {"nonce": nonce, "issued": now, "exp": now + NONCE_TTL}


# ---------------------------------------------------------------- approvals

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def read_approval_key():
    """{"v":2,"alg":"ed25519","kid":8hex,"pub":base64url(32 bytes)} — a PUBLIC key; None when revoked/not provisioned."""
    try:
        with open(APPROVAL_PATH, "rb") as f:
            v = json.loads(f.read(4096))
    except FileNotFoundError:
        return None
    except Exception:
        raise Refused("integrity", EX_INTERNAL, "unreadable approval key")
    if (
        not isinstance(v, dict)
        or set(v.keys()) != {"v", "alg", "kid", "pub"}
        or v.get("v") != 2
        or v.get("alg") != "ed25519"
        or not RE["kid"].fullmatch(str(v.get("kid", "")))
        or not RE["pub"].fullmatch(str(v.get("pub", "")))
    ):
        raise Refused("integrity", EX_INTERNAL, "invalid approval key file (re-register the server)")
    return v


def b64u_decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def ed25519_verify(pub_raw, msg, sig):
    """Verify with the system OpenSSL (no crypto implemented here). Inputs go through a root-only 0700 directory that is
    removed afterwards; none of them is secret (public key, message, signature)."""
    if len(pub_raw) != 32 or len(sig) != 64:
        return False
    d = run_dir("verify") + "/" + secrets.token_hex(8)
    os.mkdir(d, 0o700)
    try:
        pem = b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(SPKI_ED25519_PREFIX + pub_raw) + b"\n-----END PUBLIC KEY-----\n"
        for name, data in (("pub.pem", pem), ("msg", msg), ("sig", sig)):
            _create_record_bytes(d, name, data)
        try:
            p = subprocess.run(
                [OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", d + "/pub.pem", "-rawin", "-in", d + "/msg", "-sigfile", d + "/sig"],
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"}, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, close_fds=True, cwd="/",
            )
        except (OSError, subprocess.TimeoutExpired):
            raise Refused("integrity", EX_INTERNAL, "signature verification unavailable (openssl)")
        return p.returncode == 0 and b"Signature Verified Successfully" in p.stdout
    finally:
        for name in ("pub.pem", "msg", "sig"):
            try:
                os.unlink(d + "/" + name)
            except OSError:
                pass
        try:
            os.rmdir(d)
        except OSError:
            pass


def read_auth_stdin():
    """One JSON line on stdin: {"req":uuid,"token":"v2...."}. Bounded; nothing else accepted. No secret is ever sent."""
    buf = b""
    while len(buf) <= 4096:
        c = os.read(0, 4097 - len(buf))
        if not c:
            break
        buf += c
        if b"\n" in buf:
            break
    line = buf.split(b"\n", 1)[0]
    if len(line) > 4096:
        raise Refused("approval", EX_APPROVAL, "approval payload too large")
    try:
        p = json.loads(line.decode("ascii"))
        req, token = p["req"], p["token"]
    except Exception:
        raise Refused("approval-missing", EX_APPROVAL, "approval missing")
    if set(p.keys()) != {"req", "token"} or not isinstance(req, str) or not RE["req"].fullmatch(req) or not isinstance(token, str):
        raise Refused("approval", EX_APPROVAL, "invalid approval payload")
    return req, token


def signed_message(cfg, kid, verb, pos, opts, req, nonce, exp):
    flags = {k.lstrip("-"): (v if v is not True else True) for k, v in sorted(opts.items())}
    return canonical({"v": 2, "kid": kid, "server": cfg["serverId"], "verb": verb, "args": pos, "flags": flags, "req": req, "nonce": nonce, "exp": exp}).encode()


def verify_approval(cfg, uid, verb, pos, opts, audit):
    req, token = read_auth_stdin()
    audit.set(req=req, token_id=_short(token))
    m = RE["token"].fullmatch(token)
    if not m:
        raise Refused("approval-invalid", EX_APPROVAL, "malformed approval token")
    kid, nonce, exp, sig = m.group(1), m.group(2), int(m.group(3)), m.group(4)
    audit.set(kid=kid, nonce_id=_short(nonce))
    key = read_approval_key()
    if key is None:
        raise Refused("approval-revoked", EX_APPROVAL, "no approval key is registered on this server")
    if kid != key["kid"]:
        raise Refused("approval-invalid", EX_APPROVAL, "approval key id does not match this server")
    now = int(time.time())
    if exp < now:
        raise Refused("approval-expired", EX_APPROVAL, "approval expired")
    msg = signed_message(cfg, kid, verb, pos, opts, req, nonce, exp)
    if not ed25519_verify(b64u_decode(key["pub"]), msg, b64u_decode(sig)):
        raise Refused("approval-invalid", EX_APPROVAL, "approval signature does not match the operation")
    rec = _consume(run_dir("nonces"), nonce)  # atomic, single use — only AFTER the signature is valid
    if rec is None:
        raise Refused("approval-replayed", EX_APPROVAL, "approval already used or unknown")
    if rec.get("uid") != uid or rec.get("exp", 0) < now or exp > rec.get("exp", 0):
        raise Refused("approval-expired", EX_APPROVAL, "approval challenge expired or belongs to another caller")
    audit.set(approval="valid")


# ---------------------------------------------------------------- docker execution

def docker(args, timeout, check=False, env=None):
    try:
        p = subprocess.run(
            [DOCKER] + args, env=env or DOCKER_ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, close_fds=True, cwd="/",
        )
    except FileNotFoundError:
        raise Refused("docker-unavailable", EX_UNAVAILABLE, "Docker is not installed")
    except subprocess.TimeoutExpired:
        raise Refused("timeout", EX_INTERNAL, "Docker did not answer in time")
    out, err = p.stdout[:MAX_OUTPUT], p.stderr[:65536]
    if check and p.returncode != 0:
        raise Refused("docker-error", EX_INTERNAL, err.decode("utf-8", "replace").strip()[-400:] or "docker failed")
    return p.returncode, out, err


def section(name, args, timeout=READ_TIMEOUT, transform=None):
    try:
        rc, out, err = docker(args, timeout)
        text = (out + err).decode("utf-8", "replace")
        if transform and rc == 0:
            text = transform(out.decode("utf-8", "replace"))
    except Refused as e:
        rc, text = 127, e.message
    sys.stdout.write("%s begin %s\n%s\n%s end %s %d\n" % (MARK, name, text.rstrip("\n"), MARK, name, rc))
    sys.stdout.flush()
    return rc


def redact_env(text):
    try:
        docs = json.loads(text)
    except ValueError:
        return "[]"
    for d in docs if isinstance(docs, list) else []:
        cfg = d.get("Config") or {}
        env = cfg.get("Env")
        if isinstance(env, list):
            cfg["Env"] = [str(e).split("=", 1)[0] for e in env]
    return json.dumps(docs)


def inspect_one(kind, ident):
    args = {"container": ["container", "inspect"], "image": ["image", "inspect"], "network": ["network", "inspect"], "volume": ["volume", "inspect"]}[kind]
    rc, out, _ = docker(args + ["--", ident], READ_TIMEOUT)
    if rc != 0:
        raise Refused("not-found", EX_POLICY, kind + " not found")
    try:
        doc = json.loads(out)[0]
    except Exception:
        raise Refused("docker-error", EX_INTERNAL, "unexpected inspect output")
    return doc


SENSITIVE_HOST_PATHS = ("/", "/etc", "/root", "/home", "/var/lib/docker", "/var/run", "/run", "/proc", "/sys", "/dev", "/boot", "/usr", "/opt/baron/secrets", "/opt/baron/bin")
SOCKETS = ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd", "/var/run/containerd")
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_ADMIN", "SYS_RAWIO", "BPF", "PERFMON", "SYS_BOOT", "MAC_ADMIN", "MAC_OVERRIDE"}


def exec_policy_violations(doc):
    """Reasons why an interactive shell must not be opened in this container (empty = allowed)."""
    v = []
    hc = doc.get("HostConfig") or {}
    if hc.get("Privileged"):
        v.append("privileged container")
    for k in ("PidMode", "IpcMode", "UsernsMode", "NetworkMode", "UTSMode", "CgroupnsMode"):
        if str(hc.get(k) or "") == "host":
            v.append(k + "=host")
    caps = {str(c).upper().replace("CAP_", "") for c in (hc.get("CapAdd") or [])}
    bad = sorted(caps & DANGEROUS_CAPS)
    if bad:
        v.append("added capabilities: " + ", ".join(bad))
    if hc.get("Devices") or hc.get("DeviceCgroupRules") or hc.get("DeviceRequests"):
        v.append("host devices")
    for s in hc.get("SecurityOpt") or []:
        if re.search(r"(seccomp|apparmor|systempaths)[=:]unconfined", str(s)):
            v.append("security option " + str(s))
    for m in doc.get("Mounts") or []:
        src = os.path.normpath(str(m.get("Source") or "/"))
        if m.get("Type") != "bind":
            continue
        if any(src == s or src.startswith(s + "/") for s in SOCKETS) or src.endswith(".sock"):
            v.append("mounts a daemon socket (" + src + ")")
        elif m.get("RW", True) and any(src == p or (p != "/" and src.startswith(p + "/")) for p in SENSITIVE_HOST_PATHS):
            v.append("read-write bind mount of host path " + src)
    return v


def stream(args, max_seconds=STREAM_MAX_SECONDS, watch_stdin=True):
    """Run docker in its own process group, output passed through. Stopped on HUP/TERM, at the time limit, and — for
    follow streams (watch_stdin) — when stdin reaches EOF (the client went away). Returns 0 when Baron stopped it."""
    try:
        child = subprocess.Popen(
            [DOCKER] + args, env=DOCKER_ENV, stdin=subprocess.DEVNULL, stdout=None, stderr=subprocess.STDOUT,
            close_fds=True, cwd="/", start_new_session=True,
        )
    except FileNotFoundError:
        raise Refused("docker-unavailable", EX_UNAVAILABLE, "Docker is not installed")

    def stop(*_):
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(child.pid, sig)
            except ProcessLookupError:
                return
            for _ in range(20):
                if child.poll() is not None:
                    return
                time.sleep(0.1)

    hung_up = []
    for s in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT, signal.SIGPIPE):
        signal.signal(s, lambda *_: hung_up.append(1))
    deadline = time.monotonic() + max_seconds
    stdin_open = watch_stdin
    stopped = False
    try:
        while child.poll() is None and not hung_up:
            if time.monotonic() > deadline:
                break
            if stdin_open:
                try:
                    r, _, _ = select.select([0], [], [], 1.0)
                except (OSError, ValueError):
                    r = []
                    stdin_open = False
                if r:
                    try:
                        data = os.read(0, 4096)
                    except OSError:
                        data = b""
                    if not data:
                        stopped = True
                        break  # client went away
            else:
                time.sleep(0.2)
        else:
            stopped = bool(hung_up)
        if child.poll() is None:
            stopped = True
    finally:
        stop()
    return 0 if stopped else (child.returncode or 0)


# ---------------------------------------------------------------- verbs

def out(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def v_version(cfg, uid, pos, opts, audit):
    key = read_approval_key()
    out({"ok": True, "version": VERSION, "policy": POLICY_VERSION, "sha256": own_sha256(), "serverId": cfg["serverId"], "user": cfg["user"],
         "approvalAlg": "ed25519", "approvalKid": key["kid"] if key else None, "approvalPub": key["pub"] if key else None})


def v_challenge(cfg, uid, pos, opts, audit):
    c = new_challenge(uid)
    audit.set(nonce_id=_short(c["nonce"]))
    out({"ok": True, **c})


def v_docker_info(cfg, uid, pos, opts, audit):
    section("version", ["version", "--format", "{{json .}}"])
    section("compose", ["compose", "version", "--short"])
    section("info", ["info", "--format", "{{json .}}"])


def v_inventory(cfg, uid, pos, opts, audit):
    section("version", ["version", "--format", "{{json .}}"])
    try:
        rc, raw, _ = docker(["ps", "-aq", "--no-trunc"], READ_TIMEOUT)
    except Refused as e:
        rc, raw = 127, b""
        sys.stdout.write("%s begin ids\n%s\n%s end ids 127\n" % (MARK, e.message, MARK))
        return
    ids = [i for i in raw.decode().split() if RE["id"].fullmatch(i)]
    sys.stdout.write("%s begin ids\n%s\n%s end ids %d\n" % (MARK, "\n".join(ids), MARK, rc))
    section("ps", ["ps", "-a", "--no-trunc", "--format", "{{json .}}"])
    if ids:
        section("inspect", ["container", "inspect", "--"] + ids, transform=redact_env)
    else:
        sys.stdout.write("%s begin inspect\n[]\n%s end inspect 0\n" % (MARK, MARK))
    section("images", ["image", "ls", "--no-trunc", "--format", "{{json .}}"])
    section("networks", ["network", "ls", "--no-trunc", "--format", "{{json .}}"])
    section("volumes", ["volume", "ls", "--format", "{{json .}}"])
    section("stats", ["stats", "--no-stream", "--no-trunc", "--format", "{{json .}}"])


def v_events(cfg, uid, pos, opts, audit):
    return stream(["events", "--format", "{{json .}}", "--filter", "type=container", "--filter", "type=image", "--filter", "type=network", "--filter", "type=volume"])


def v_logs(cfg, uid, pos, opts, audit):
    ident, tail = pos
    args = ["logs", "--timestamps", "--tail", tail]
    if "--since" in opts:
        args += ["--since", opts["--since"]]
    follow = bool(opts.get("--follow"))
    if follow:
        args += ["--follow"]
    return stream(args + ["--", ident], max_seconds=STREAM_MAX_SECONDS if follow else CHANGE_TIMEOUT, watch_stdin=follow)


METADATA_HOSTS = re.compile(r"metadata|metadata\.google\.internal|metadata\.azure\.com|instance-data|instance-data\.ec2\.internal|metadata\.platformequinix\.com")


def registry_host_problem(registry):
    """Root contacts this registry. The call itself needs the owner's signature (signed read), and private registries on
    loopback / private addresses / internal names are legitimate, so only cloud-metadata targets and obfuscated IP
    forms are refused here. DNS answers are NOT filtered — that is the Phase 4d egress policy."""
    host = registry.split("/", 1)[0].split(":", 1)[0]
    if METADATA_HOSTS.fullmatch(host):
        return "cloud metadata endpoints are not allowed"
    if re.fullmatch(r"[0-9.]+|0x[0-9a-f]+", host):
        parts = host.split(".")
        if len(parts) != 4 or any(len(p) > 1 and p.startswith("0") for p in parts) or any(not p.isdigit() or int(p) > 255 for p in parts):
            return "non-canonical IP address forms are not allowed"
        if parts[0] == "169" and parts[1] == "254" or parts[0] == "0":
            return "link-local / metadata addresses are not allowed"
    return None


def v_imagetools(cfg, uid, pos, opts, audit):
    problem = registry_host_problem(pos[0])
    if problem:
        raise Refused("policy", EX_POLICY, problem)
    # buildx writes state under DOCKER_CONFIG: use a fresh, empty, root-only directory for this call and remove it,
    # so /etc/baron/docker-config stays empty and no credentials or proxies are ever used for the lookup.
    d = run_dir("dockercfg") + "/" + secrets.token_hex(8)
    os.mkdir(d, 0o700)
    env = dict(DOCKER_ENV, DOCKER_CONFIG=d)
    try:
        rc, o, e = docker(["buildx", "imagetools", "inspect", pos[0] + "/" + pos[1], "--format", "{{.Manifest.Digest}}"], 90, env=env)
    finally:
        subprocess.run(["/bin/rm", "-rf", "--", d], env={"PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
    sys.stdout.write((o + e).decode("utf-8", "replace"))
    return 0 if rc == 0 else EX_INTERNAL


def v_audit_tail(cfg, uid, pos, opts, audit):
    n = int(pos[0])
    try:
        with open(AUDIT_PATH, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 2 * 1024 * 1024))
            lines = f.read().decode("utf-8", "replace").splitlines()[-n:]
    except FileNotFoundError:
        lines = []
    for l in lines:
        sys.stdout.write(l + "\n")


def _require_same(doc, ident):
    if doc.get("Id") != ident:
        raise Refused("not-found", EX_POLICY, "target does not match")


def v_container(action):
    def run(cfg, uid, pos, opts, audit):
        ident = pos[0]
        _require_same(inspect_one("container", ident), ident)
        args = {"start": ["start"], "stop": ["stop"], "restart": ["restart"], "rm": ["container", "rm"]}[action]
        rc, o, e = docker(args + ["--", ident], CHANGE_TIMEOUT)
        sys.stdout.write((o + e).decode("utf-8", "replace"))
        return 0 if rc == 0 else EX_INTERNAL
    return run


def v_image_rm(cfg, uid, pos, opts, audit):
    ident = pos[0]
    _require_same(inspect_one("image", ident), ident)
    rc, o, e = docker(["image", "rm", "--", ident], CHANGE_TIMEOUT)
    sys.stdout.write((o + e).decode("utf-8", "replace"))
    return 0 if rc == 0 else EX_INTERNAL


def v_network_rm(cfg, uid, pos, opts, audit):
    ident = pos[0]
    doc = inspect_one("network", ident)
    _require_same(doc, ident)
    if doc.get("Name") in ("bridge", "host", "none"):
        raise Refused("policy", EX_POLICY, "predefined Docker networks cannot be removed")
    rc, o, e = docker(["network", "rm", "--", ident], CHANGE_TIMEOUT)
    sys.stdout.write((o + e).decode("utf-8", "replace"))
    return 0 if rc == 0 else EX_INTERNAL


def v_volume_rm(cfg, uid, pos, opts, audit):
    name = pos[0]
    if inspect_one("volume", name).get("Name") != name:
        raise Refused("not-found", EX_POLICY, "target does not match")
    rc, o, e = docker(["volume", "rm", "--", name], CHANGE_TIMEOUT)
    sys.stdout.write((o + e).decode("utf-8", "replace"))
    return 0 if rc == 0 else EX_INTERNAL


def _exec_target(ident):
    doc = inspect_one("container", ident)
    _require_same(doc, ident)
    if not (doc.get("State") or {}).get("Running"):
        raise Refused("policy", EX_POLICY, "container is not running")
    v = exec_policy_violations(doc)
    if v:
        raise Refused("exec-policy", EX_POLICY, "shell refused by Baron exec policy: " + "; ".join(v))
    return doc


def _proc_stat(pid):
    with open("/proc/%d/stat" % pid, "rb") as f:
        raw = f.read().decode("utf-8", "replace")
    comm = raw[raw.index("(") + 1: raw.rindex(")")]
    rest = raw[raw.rindex(")") + 2:].split()
    return comm, int(rest[1]), rest[19]  # comm, ppid, starttime (field 22)


def _proc_uid(pid):
    with open("/proc/%d/status" % pid, "rb") as f:
        for line in f.read().decode("utf-8", "replace").splitlines():
            if line.startswith("Uid:"):
                return int(line.split()[1])
    return -1


def ssh_session(uid):
    """Identity of the SSH connection this call came through: the nearest sshd ancestor that runs as the caller
    (pid + start time, so a recycled pid never matches). Multiplexed channels of one connection share it; a process
    started any other way (another login, cron, a different connection) has a different one or none."""
    if ROOT:
        forced = os.environ.get("BARON_HELPER_TEST_SESSION")
        if forced is not None:
            return forced or None
    try:
        pid = os.getppid()
        for _ in range(24):
            if pid <= 1:
                return None
            comm, ppid, start = _proc_stat(pid)
            if comm in SESSION_COMMS and (ROOT or _proc_uid(pid) == uid):
                return "%d:%s" % (pid, start)
            pid = ppid
    except (OSError, ValueError, IndexError):
        return None
    return None


def v_exec_authorize(cfg, uid, pos, opts, audit):
    ident = pos[0]
    _exec_target(ident)
    session = ssh_session(uid)
    if not session:
        raise Refused("policy", EX_POLICY, "container shells are available only from an SSH session of the Baron account")
    d = run_dir("tickets")
    now = int(time.time())
    _sweep(d, now)
    ticket = secrets.token_hex(16)
    _create_record(d, ticket, {"uid": uid, "id": ident, "user": opts.get("--user"), "session": session, "exp": now + TICKET_TTL})
    audit.set(ticket_id=_short(ticket))
    out({"ok": True, "ticket": ticket, "exp": now + TICKET_TTL})


def v_exec_shell(cfg, uid, pos, opts, audit):
    ident, ticket = pos
    audit.set(ticket_id=_short(ticket))
    d = run_dir("tickets")
    session = ssh_session(uid)
    try:  # peek first: a copy presented from another session is refused WITHOUT burning the legitimate user's ticket
        with open(d + "/" + ticket, "rb") as f:
            peek = json.loads(f.read(4096))
    except (OSError, ValueError):
        peek = None
    if peek is not None and (not session or peek.get("session") != session):
        raise Refused("ticket-session", EX_APPROVAL, "terminal ticket belongs to another SSH session")
    rec = _consume(d, ticket)
    now = int(time.time())
    if rec is None or rec.get("uid") != uid or rec.get("id") != ident or rec.get("user") != opts.get("--user") or rec.get("exp", 0) < now:
        raise Refused("ticket-invalid", EX_APPROVAL, "terminal ticket invalid, expired or already used")
    if not rec.get("session") or rec.get("session") != session:
        # the ticket is visible in the process list for a moment: a copy used from any other session is worthless
        raise Refused("ticket-session", EX_APPROVAL, "terminal ticket belongs to another SSH session")
    _exec_target(ident)  # re-check: the container may have changed since authorization
    args = [DOCKER, "exec", "-it"] + (["--user", "frappe"] if opts.get("--user") else []) + [
        "--", ident, "/bin/sh", "-c", "if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi",
    ]
    audit.write("started", 0)
    os.execve(DOCKER, args, DOCKER_ENV)


def _write_atomic(path, data, mode):
    tmp = path + ".tmp." + str(os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, path)


def v_approval_rotate(cfg, uid, pos, opts, audit):
    kid, pub = pos
    if len(b64u_decode(pub)) != 32:
        raise Refused("bad-argument", EX_USAGE, "invalid public key")
    _write_atomic(APPROVAL_PATH, json.dumps({"v": 2, "alg": "ed25519", "kid": kid, "pub": pub}).encode(), 0o600)
    _clear_runtime()
    audit.set(new_kid=kid)
    out({"ok": True, "kid": kid})


def _clear_runtime():
    """Outstanding challenges and terminal tickets were issued under the previous key: discard them all."""
    for sub in ("nonces", "tickets"):
        d = run_dir(sub)
        for name in os.listdir(d):
            try:
                os.unlink(d + "/" + name)
            except OSError:
                pass


def v_approval_revoke(cfg, uid, pos, opts, audit):
    try:
        os.unlink(APPROVAL_PATH)
    except FileNotFoundError:
        pass
    _clear_runtime()
    out({"ok": True, "revoked": True})


HANDLERS = {
    "version": v_version,
    "challenge": v_challenge,
    "docker-info": v_docker_info,
    "inventory": v_inventory,
    "events": v_events,
    "logs": v_logs,
    "imagetools-inspect": v_imagetools,
    "audit-tail": v_audit_tail,
    "container-start": v_container("start"),
    "container-stop": v_container("stop"),
    "container-restart": v_container("restart"),
    "container-rm": v_container("rm"),
    "image-rm": v_image_rm,
    "network-rm": v_network_rm,
    "volume-rm": v_volume_rm,
    "exec-authorize": v_exec_authorize,
    "exec-shell": v_exec_shell,
    "approval-rotate": v_approval_rotate,
    "approval-revoke": v_approval_revoke,
}


def main(argv):
    os.umask(0o077)
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # reader went away: exit quietly (streams install their own handler)
    try:
        os.chdir("/")
    except OSError:
        pass
    verb_for_audit = argv[0] if argv and argv[0] in VERBS else "invalid"
    audit = Audit(verb_for_audit, os.environ.get("SUDO_UID") or os.geteuid())
    try:
        verb, risk, pos, opts = parse_args(argv)
        audit.set(args=[_short(a) if verb == "exec-shell" and i == 1 else a for i, a in enumerate(pos)], flags=dict(opts))
        self_check()
        cfg = load_config()
        uid = caller_uid(cfg)
        audit.set(uid=uid)
        if risk in ("change", "destructive", "signed-read"):
            verify_approval(cfg, uid, verb, pos, opts, audit)
        rc = HANDLERS[verb](cfg, uid, pos, opts, audit) or 0
        audit.write("ok" if rc == 0 else "failed", rc)
        return rc
    except Refused as e:
        audit.set(approval=audit.rec.get("approval") or ("refused" if e.rc == EX_APPROVAL else None))
        audit.write("refused" if e.rc in (EX_USAGE, EX_POLICY, EX_APPROVAL) else "failed", e.rc, e.code)
        sys.stdout.write(json.dumps({"ok": False, "code": e.code, "message": e.message}) + "\n")
        sys.stdout.flush()
        return e.rc
    except Exception as e:  # never leak a traceback with paths/values
        audit.write("failed", EX_INTERNAL, "internal:" + type(e).__name__)
        sys.stdout.write(json.dumps({"ok": False, "code": "internal", "message": type(e).__name__}) + "\n")
        return EX_INTERNAL


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
