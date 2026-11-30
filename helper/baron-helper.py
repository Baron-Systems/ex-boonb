#!/usr/bin/python3 -IS
"""baron-helper — the ONLY way the Baron account reaches Docker (Baron Server Manager, Phase 4d.0, 0.5.2).

Runs as root through exactly one sudoers rule. It is NOT a general command executor:
  * a fixed verb table; every argument is validated against an allowlist grammar;
  * Docker is executed by absolute path with argv lists (never a shell) and a rebuilt, credential-free environment;
  * no `docker run`, no privileged/host-namespace/host-socket shells, no free commands;
  * every call is written to a root-only audit log (never secrets, env values or stream content).
Access model (0.5.2, like VS Code Remote-SSH): whoever can log in as the Baron account over SSH may use these fixed
operations; confirmations happen in the extension. There are no per-computer keys or signed approvals.

Standard library only; Python >= 3.10. Shebang flags are combined ("-IS"): Linux passes everything after the interpreter as ONE argument.
"""

import calendar
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

VERSION = "1.12.2"
POLICY_VERSION = 12

# ---------------------------------------------------------------- paths / test root

_TEST_ROOT = os.environ.get("BARON_HELPER_TEST_ROOT", "") if os.geteuid() != 0 else ""
# Test mode (unprivileged only): every path is re-rooted and the expected owner is the caller. As root it is ignored.
ROOT = _TEST_ROOT.rstrip("/")
OWNER_UID = os.geteuid() if ROOT else 0
HELPER_PATH = ROOT + "/opt/baron/bin/baron-helper"
CONFIG_PATH = ROOT + "/etc/baron/helper.json"
DOCKER_CONFIG = ROOT + "/etc/baron/docker-config"
AUDIT_DIR = ROOT + "/var/log/baron"
AUDIT_PATH = AUDIT_DIR + "/helper.jsonl"
RUN_DIR = ROOT + "/run/baron-helper"
DOCKER = (os.environ.get("BARON_HELPER_TEST_DOCKER", "") if ROOT else "") or "/usr/bin/docker"
DOCKER_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "DOCKER_CONFIG": DOCKER_CONFIG, "LC_ALL": "C", "HOME": "/root"}
if ROOT:
    DOCKER_ENV["PATH"] = os.path.dirname(DOCKER) + ":" + DOCKER_ENV["PATH"]
    DOCKER_ENV["HOME"] = ROOT

MAX_OUTPUT = 16 * 1024 * 1024
READ_TIMEOUT = 30
CHANGE_TIMEOUT = 120
STREAM_MAX_SECONDS = 12 * 3600
MARK = "@@BARON@@"

EX_OK, EX_USAGE, EX_POLICY, EX_UNAVAILABLE, EX_INTERNAL, EX_BUSY = 0, 64, 65, 69, 70, 75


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
    "uuid": re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"),
}
PRINTABLE = re.compile(r"[\x21-\x7e]*")

# verb -> (risk, positional grammar, allowed flags {flag: grammar or None for boolean})
VERBS = {
    "version": ("read", [], {}),
    "docker-info": ("read", [], {}),
    "inventory": ("read", [], {}),
    "events": ("read", [], {}),
    "logs": ("read", ["id", "tail"], {"--since": "since", "--follow": None}),
    "imagetools-inspect": ("read", ["registry", "logical"], {}),
    "audit-tail": ("read", ["n"], {}),
    "container-start": ("change", ["id"], {}),
    "container-stop": ("change", ["id"], {}),
    "container-restart": ("change", ["id"], {}),
    "container-rm": ("destructive", ["id"], {}),
    "image-rm": ("destructive", ["image"], {}),
    "network-rm": ("destructive", ["id"], {}),
    "volume-rm": ("destructive", ["volume"], {}),
    "exec-shell": ("change", ["id"], {"--user": "user"}),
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
    """/usr/bin/docker: root-owned, not group/other writable, and so is every directory above."""
    try:
        real = os.path.realpath(p)
        for q in [real] + [os.path.dirname(real)]:
            st = os.stat(q)
            if st.st_uid != 0 or st.st_mode & 0o022:
                raise Refused("integrity", EX_INTERNAL, "unsafe system binary: " + p)
    except FileNotFoundError:
        pass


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
    if not ROOT and os.path.lexists(DOCKER):  # a backup server (Phase 9) needs no Docker; docker verbs then just fail
        _check_system_binary(DOCKER)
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
        or not RE["uuid"].fullmatch(str(cfg.get("serverId", "")))
        or not isinstance(cfg.get("uid"), int)
        or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", str(cfg.get("user", "")))
    ):
        raise Refused("integrity", EX_INTERNAL, "invalid config")
    return cfg


def caller_uid(cfg, verb=None):
    if ROOT:
        return os.geteuid()
    sudo_uid = os.environ.get("SUDO_UID")
    vault = _read_json(ROOT + "/etc/baron/vault.json") if verb == "vault-receive" else None
    if verb == "vault-receive":  # Phase 9: ONLY the receive-only account of a prepared backup server, via its forced command
        if not isinstance(vault, dict) or sudo_uid is None or not sudo_uid.isdigit() or int(sudo_uid) != vault.get("uid") or int(sudo_uid) == cfg["uid"]:
            raise Refused("caller", EX_POLICY, "vault-receive is only for the offsite account of a backup server")
        return int(sudo_uid)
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


# ---------------------------------------------------------------- runtime dir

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
    out({"ok": True, "version": VERSION, "policy": POLICY_VERSION, "sha256": own_sha256(), "serverId": cfg["serverId"], "user": cfg["user"]})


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
    doc = inspect_one("image", ident)
    _require_same(doc, ident)
    # Phase 6: never an image a site runs, is being updated to, or needs for a rollback
    used = sorted(t for t in (doc.get("RepoTags") or []) if t.startswith("baron/frappe:") and t.split(":", 1)[1] in _protected_images())
    if used:
        raise Refused("policy", EX_POLICY, "%s is used by a site (or kept for its rollback)" % ", ".join(used))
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


def v_exec_shell(cfg, uid, pos, opts, audit):
    ident = pos[0]
    _exec_target(ident)  # running, exact id, exec policy (no privileged / host namespaces / host sockets / sensitive mounts)
    args = [DOCKER, "exec", "-it"] + (["--user", "frappe"] if opts.get("--user") else []) + [
        "--", ident, "/bin/sh", "-c", "if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi",
    ]
    audit.write("started", 0)
    os.execve(DOCKER, args, DOCKER_ENV)


# ---------------------------------------------------------------- Phase 4d: image builds
#
# A build turns a SAVED Framework Profile revision (/opt/baron/profiles/<id>/rev-<n>.json, hash-verified here) into the
# image baron/frappe:<hash12>. The Dockerfile is rendered from TEMPLATES below — never accepted from anyone. Sources are
# fetched by the helper itself (root, isolated git, deploy keys of 4b) into a root-only directory. The build runs in a
# transient systemd unit (survives SSH disconnects; cancel = stop the unit's cgroup) on a dedicated BuildKit builder whose
# network may reach the public internet but never private, loopback, link-local (cloud metadata), CGNAT or multicast
# addresses, nor the server itself (decision B). Temporary files and key copies are removed after every outcome.

# baron-builder/3 (1.11.0): one layer per application (frappe first, then each app in profile order), so a rebuild after a
# change in one app reuses the cached layers before it. baron-builder/2 revisions and images stay supported.
TEMPLATE_VERSION = "baron-builder/4"
TEMPLATE_VERSIONS = ("baron-builder/2", "baron-builder/3", TEMPLATE_VERSION)
BUILD_ROOT = ROOT + "/var/lib/baron/build"
BUILDX_CONFIG = ROOT + "/var/lib/baron/buildx"
PROFILES_DIR = ROOT + "/opt/baron/profiles"
DEPLOY_DIR = ROOT + "/opt/baron/secrets/deploy"
GIT_KNOWN_HOSTS = ROOT + "/opt/baron/secrets/git_known_hosts"
GIT = "/usr/bin/git"
SSH = "/usr/bin/ssh"
SYSTEMD_RUN = "/usr/bin/systemd-run"
SYSTEMCTL = "/usr/bin/systemctl"
IPTABLES = "/usr/sbin/iptables"
BUILD_NETWORK = "baron-build"
BUILD_SUBNET = "10.210.255.0/24"
BUILD_BRIDGE = "baron-build0"
BUILDER = "baron-builder"
BUILD_CHAIN = "BARON-BUILD"
DENIED_NETS = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
               "224.0.0.0/4", "240.0.0.0/4")
MIN_FREE_DISK = 15 * 1024 ** 3
MIN_AVAILABLE_RAM = 1536 * 1024 ** 2
BUILD_TIMEOUT = 3 * 3600
FINAL_STATES = ("done", "exists", "failed", "cancelled")

RE.update({
    "profile": re.compile(r"p-[a-z0-9][a-z0-9-]{1,38}[a-z0-9]"),
    "rev": re.compile(r"[1-9][0-9]{0,5}"),
    "hash12": re.compile(r"[0-9a-f]{12}"),
    "https": re.compile(r"(?=.{1,300}$)https://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~%+-]+)*"),
    "imgref": re.compile(r"(?=.{1,250}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"),
})
APP_NAME = re.compile(r"[a-z][a-z0-9_]{1,62}")
APP_ID = re.compile(r"[a-z0-9][a-z0-9-]{1,62}")
COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
SHA256 = re.compile(r"[0-9a-f]{64}")
NODE_FILE = re.compile(r"node-v([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})-linux-(x64|arm64)\.tar\.xz")
# Same forms as the extension's registry (4b): https, ssh://[user@]host[:port]/path and scp-like user@host:[/]path.
# Hosts, users and paths never start with "-" (no option injection into ssh/git); ".." segments are refused separately.
_HOST = r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
_USER = r"[A-Za-z0-9_][A-Za-z0-9._-]{0,31}"
_PATH = r"[A-Za-z0-9._~][A-Za-z0-9._~-]*(?:/[A-Za-z0-9._~][A-Za-z0-9._~-]*)*"
GIT_URL = re.compile(
    r"https://" + _HOST + r"(?::[0-9]{1,5})?/" + _PATH
    + r"|" + _USER + r"@" + _HOST + r":/?" + _PATH
    + r"|ssh://(?:" + _USER + r"@)?" + _HOST + r"(?::[0-9]{1,5})?/" + _PATH
)
if ROOT:  # unprivileged tests use local repositories
    GIT_URL = re.compile(GIT_URL.pattern + r"|file:///[A-Za-z0-9._~/-]+")



def _git_url_ok(u):
    u = str(u or "")
    return bool(GIT_URL.fullmatch(u)) and ".." not in u.split("://", 1)[-1].replace(":", "/").split("/")


VERBS.update({
    "build-start": ("change", ["profile", "rev", "registry", "https", "https", "https", "https", "imgref"], {}),
    "build-run": ("internal", ["hash12"], {}),
    "build-status": ("read", ["hash12"], {}),
    "build-log": ("read", ["hash12"], {"--follow": None}),
    "build-cancel": ("change", ["hash12"], {}),
    "builder-prune": ("destructive", [], {}),
})

TEMPLATE_V2 = r'''# syntax=docker/dockerfile:1
# Rendered by baron-helper ({template}) — do not edit. Profile {profile} rev {rev}, hash {hash}.
FROM {base} AS build
ARG PIP_INDEX_URL={pypi}
ENV DEBIAN_FRONTEND=noninteractive PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_INDEX_URL={pypi}
RUN set -eu; for f in /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list; do [ -f "$f" ] && sed -i -e 's#http://deb.debian.org/debian-security#{debian}-security#g' -e 's#http://deb.debian.org/debian#{debian}#g' "$f"; done; \
    apt-get update && apt-get install -y --no-install-recommends git build-essential pkg-config libmariadb-dev ca-certificates curl xz-utils \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; curl -fsSLo /tmp/node.tar.xz '{node_url}' \
    && echo '{node_sha256}  /tmp/node.tar.xz' | sha256sum -c - \
    && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --exclude=CHANGELOG.md --exclude=README.md --exclude=LICENSE \
    && rm /tmp/node.tar.xz && npm config set registry '{npm}' -g && npm install -g yarn@1.22.22 && yarn config set registry '{npm}' -g
RUN useradd -m -u 1000 -s /bin/bash frappe
USER frappe
WORKDIR /home/frappe/frappe-bench
COPY --chown=frappe:frappe apps ./apps
RUN set -eu; python -m venv env && env/bin/pip install -U pip wheel{pip_editables}
RUN set -eu; yarn config set registry '{npm}'; for app in {apps}; do \
      if [ -f "apps/$app/package.json" ]; then cd "apps/$app"; if [ -f yarn.lock ]; then yarn install --frozen-lockfile --non-interactive; else yarn install --non-interactive; fi; cd ../..; fi; \
    done
RUN set -eu; mkdir -p sites logs config/pids && printf '%s\n' {apps} > sites/apps.txt && echo '{{}}' > sites/common_site_config.json \
    && cd sites && ../env/bin/python -m frappe.utils.bench_helper frappe build --production \
    && cd .. && for d in apps/*; do [ "$d" = apps/frappe ] || rm -rf "$d/node_modules"; done

FROM {base} AS runtime
ENV DEBIAN_FRONTEND=noninteractive
RUN set -eu; for f in /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list; do [ -f "$f" ] && sed -i -e 's#http://deb.debian.org/debian-security#{debian}-security#g' -e 's#http://deb.debian.org/debian#{debian}#g' "$f"; done; \
    apt-get update && apt-get install -y --no-install-recommends libmariadb3 mariadb-client chromium fonts-noto-core fonts-dejavu-core \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 git file ca-certificates tini nginx \
    && fc-cache -f && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/bin/node /usr/local/bin/node
RUN useradd -m -u 1000 -s /bin/bash frappe
COPY --from=build --chown=frappe:frappe /home/frappe/frappe-bench /home/frappe/frappe-bench
USER frappe
WORKDIR /home/frappe/frappe-bench/sites
ENV PATH=/home/frappe/frappe-bench/env/bin:$PATH
# PID 1 reaps exited processes (e.g. Chromium of finished PDF jobs) in every container started from this image
ENTRYPOINT ["/usr/bin/tini", "--"]
LABEL com.baronsystems.managed="true" com.baronsystems.role="frappe-image" com.baronsystems.profile="{profile}" \
      com.baronsystems.profile-revision="{rev}" com.baronsystems.profile-hash="{hash}" com.baronsystems.builder="{template}"
'''

# baron-builder/3: the same image as /2, built in per-application layers. Git metadata comes from a second build context
# (`gitdirs`) and is copied last: a fresh fetch writes a new .git/index every time, which would otherwise invalidate the
# cache of every application layer.
TEMPLATE_V3 = r'''# syntax=docker/dockerfile:1
# Rendered by baron-helper ({template}) — do not edit. Profile {profile} rev {rev}, hash {hash}.
FROM {base} AS build
ARG PIP_INDEX_URL={pypi}
ENV DEBIAN_FRONTEND=noninteractive PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_INDEX_URL={pypi}
RUN set -eu; for f in /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list; do [ -f "$f" ] && sed -i -e 's#http://deb.debian.org/debian-security#{debian}-security#g' -e 's#http://deb.debian.org/debian#{debian}#g' "$f"; done; \
    apt-get update && apt-get install -y --no-install-recommends git build-essential pkg-config libmariadb-dev ca-certificates curl xz-utils \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; curl -fsSLo /tmp/node.tar.xz '{node_url}' \
    && echo '{node_sha256}  /tmp/node.tar.xz' | sha256sum -c - \
    && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --exclude=CHANGELOG.md --exclude=README.md --exclude=LICENSE \
    && rm /tmp/node.tar.xz && npm config set registry '{npm}' -g && npm install -g yarn@1.22.22 && yarn config set registry '{npm}' -g
RUN useradd -m -u 1000 -s /bin/bash frappe
USER frappe
WORKDIR /home/frappe/frappe-bench
RUN set -eu; python -m venv env && env/bin/pip install -U pip wheel && yarn config set registry '{npm}' \
    && mkdir -p sites logs config/pids && : > sites/apps.txt && echo '{{}}' > sites/common_site_config.json
{app_layers}
RUN set -eu; for d in apps/*; do [ "$d" = apps/frappe ] || rm -rf "$d/node_modules"; done
{git_layers}

FROM {base} AS runtime
ENV DEBIAN_FRONTEND=noninteractive
RUN set -eu; for f in /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list; do [ -f "$f" ] && sed -i -e 's#http://deb.debian.org/debian-security#{debian}-security#g' -e 's#http://deb.debian.org/debian#{debian}#g' "$f"; done; \
    apt-get update && apt-get install -y --no-install-recommends libmariadb3 mariadb-client chromium fonts-noto-core fonts-dejavu-core \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 git file ca-certificates tini nginx \
    && fc-cache -f && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/bin/node /usr/local/bin/node
RUN useradd -m -u 1000 -s /bin/bash frappe
COPY --from=build --chown=frappe:frappe /home/frappe/frappe-bench /home/frappe/frappe-bench
USER frappe
WORKDIR /home/frappe/frappe-bench/sites
ENV PATH=/home/frappe/frappe-bench/env/bin:$PATH
# PID 1 reaps exited processes (e.g. Chromium of finished PDF jobs) in every container started from this image
ENTRYPOINT ["/usr/bin/tini", "--"]
LABEL com.baronsystems.managed="true" com.baronsystems.role="frappe-image" com.baronsystems.profile="{profile}" \
      com.baronsystems.profile-revision="{rev}" com.baronsystems.profile-hash="{hash}" com.baronsystems.builder="{template}"
'''

# one application: its sources, Python package, JS dependencies, then its own assets (`frappe build --app`, as bench does
# after get-app). The command names only this application, so adding or changing a later one keeps this layer cached.
# An application without a public/ folder has no assets: Frappe's esbuild fails when asked for one (`--apps x`), so it is
# not called (a full build skips such applications the same way).
APP_LAYER = r'''COPY --chown=frappe:frappe apps/{name} ./apps/{name}
RUN set -eu; env/bin/pip install -e apps/{name}; \
    if [ -f apps/{name}/package.json ]; then cd apps/{name}; if [ -f yarn.lock ]; then yarn install --frozen-lockfile --non-interactive; else yarn install --non-interactive; fi; cd ../..; fi; \
    echo {name} >> sites/apps.txt; \
    if [ -d apps/{name}/{name}/public ]; then cd sites && ../env/bin/python -m frappe.utils.bench_helper frappe build --app {name} --production; fi'''
GIT_LAYER = "COPY --from=gitdirs --chown=frappe:frappe {name} ./apps/{name}/.git"
# baron-builder/4 (1.12.2): /3 plus yarn in the runtime image, so a dev site can build its applications' assets
# ("Build Assets": frappe build → yarn run production, and each app's own `yarn run build`). Same build stage as /3.
NODE_COPY = "COPY --from=build /usr/local/bin/node /usr/local/bin/node\n"
TEMPLATE_V4 = TEMPLATE_V3.replace(NODE_COPY, NODE_COPY + "COPY --from=build /usr/local/lib/node_modules/yarn /usr/local/lib/node_modules/yarn\n"
                                  "RUN ln -s ../lib/node_modules/yarn/bin/yarn.js /usr/local/bin/yarn\n", 1)
assert TEMPLATE_V4 != TEMPLATE_V3
TEMPLATES = {"baron-builder/2": TEMPLATE_V2, "baron-builder/3": TEMPLATE_V3, TEMPLATE_VERSION: TEMPLATE_V4}

# fixed verification run inside the built image (no network, read-only, non-root, no capabilities)
VERIFY_SCRIPT = r'''
import json, subprocess, sys, importlib, glob, os
def run(*a):
    try: return subprocess.run(a, capture_output=True, text=True, timeout=60).stdout.strip()
    except Exception as e: return "unavailable: %s" % type(e).__name__
apps = [l.strip() for l in open("apps.txt") if l.strip()]
versions = {}
for a in apps:
    m = importlib.import_module(a); versions[a] = getattr(m, "__version__", "?")
fonts = run("fc-list", ":lang=ar", "family")
print(json.dumps({
  "python": sys.version.split()[0], "apps": versions, "uid": os.getuid(),
  "chromium": run("chromium", "--version"), "node": run("node", "--version"), "mariadbDump": run("mariadb-dump", "--version"),
  "wkhtmltopdf": run("sh", "-c", "command -v wkhtmltopdf || true") or None,
  "arabicFonts": sorted(set(f.split(",")[0] for f in fonts.splitlines() if f)),
  "pip": sorted(run(os.path.join(sys.prefix, "bin", "pip"), "freeze", "--all").splitlines()),
  "dpkg": run("dpkg-query", "-W", "-f", "${Package}=${Version}\n", "chromium", "fonts-noto-core", "fonts-dejavu-core", "mariadb-client", "libmariadb3", "git", "tini", "file", "nginx").splitlines(),
  "compilers": [p for p in ("/usr/bin/gcc", "/usr/bin/cc", "/usr/bin/make") if os.path.exists(p)],
  "tini": os.path.exists("/usr/bin/tini"), "setpriv": os.path.exists("/usr/bin/setpriv"), "nginx": os.path.exists("/usr/sbin/nginx"),
  "assets": len(glob.glob("assets/*")),
}))
'''


def _build_dir(h):
    return BUILD_ROOT + "/" + h


def _read_json(path, limit=1 << 20):
    try:
        with open(path, "rb") as f:
            return json.loads(f.read(limit))
    except (OSError, ValueError):
        return None


def _write_json(path, doc, mode=0o600):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        os.write(fd, json.dumps(doc, sort_keys=True, indent=1).encode())
    finally:
        os.close(fd)
    os.chmod(tmp, mode)
    os.rename(tmp, path)


def _canon(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def load_profile(pid, rev):
    """Read and VERIFY a saved revision (same rules as the server-side verifier of 4c), then check every field the build
    uses against a strict grammar. Returns the revision dict."""
    path = "%s/%s/rev-%s.json" % (PROFILES_DIR, pid, rev)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise Refused("not-found", EX_POLICY, "profile revision not found on this server")
    if not stat.S_ISREG(st.st_mode) or st.st_size > 1 << 20:
        raise Refused("policy", EX_POLICY, "profile revision is not a regular file")
    r = _read_json(path)
    if not isinstance(r, dict):
        raise Refused("policy", EX_POLICY, "profile revision is not valid JSON")
    p = []
    hi = r.get("hashInput") or {}
    if r.get("schema") != 1 or r.get("profileId") != pid or str(r.get("revision")) != rev:
        p.append("identity")
    if hashlib.sha256(_canon(hi).encode()).hexdigest() != r.get("hash"):
        p.append("hash")
    fw = r.get("framework") or {}
    apps = r.get("apps") or []
    b = r.get("builder") or {}
    hb = hi.get("builder") or {}
    if (hi.get("framework") or {}).get("commit") != fw.get("commit"):
        p.append("hashInput.framework")
    if [(a.get("name"), a.get("commit")) for a in apps] != [(a.get("name"), a.get("commit")) for a in hi.get("apps") or []]:
        p.append("hashInput.apps")
    if hb.get("baseImageDigest") != b.get("baseImageDigest") or hb.get("nodeTarballSha256") != (b.get("nodeTarball") or {}).get("sha256") or hb.get("version") != b.get("version"):
        p.append("hashInput.builder")
    if hi.get("runtime") != r.get("runtime"):
        p.append("hashInput.runtime")
    if p:
        raise Refused("integrity", EX_POLICY, "profile revision failed verification: " + ", ".join(p))
    # strict grammar for everything that reaches the template / git
    if not _git_url_ok(fw.get("repoUrl")) or not COMMIT.fullmatch(str(fw.get("commit", ""))):
        raise Refused("policy", EX_POLICY, "framework repository or commit is invalid")
    names = ["frappe"]
    for a in apps:
        if not APP_NAME.fullmatch(str(a.get("name", ""))) or not _git_url_ok(a.get("repoUrl")) or not COMMIT.fullmatch(str(a.get("commit", ""))):
            raise Refused("policy", EX_POLICY, "app entry is invalid: %s" % str(a.get("name"))[:40])
        if a.get("auth") not in ("none", "deployKey") or (a.get("auth") == "deployKey" and not APP_ID.fullmatch(str(a.get("appId", "")))):
            raise Refused("policy", EX_POLICY, "app %s: invalid access mode" % a["name"])
        if a["name"] in names:
            raise Refused("policy", EX_POLICY, "app %s listed twice" % a["name"])
        names.append(a["name"])
    if (r.get("runtime") or {}).get("python") != "3.14" or b.get("baseImage") != "python:3.14-slim-trixie":
        raise Refused("policy", EX_POLICY, "this builder supports Python 3.14 (python:3.14-slim-trixie) only")
    if b.get("version") not in TEMPLATE_VERSIONS:
        raise Refused("policy", EX_POLICY, "profile was resolved for builder %s; this helper builds %s" % (str(b.get("version"))[:40], " or ".join(TEMPLATE_VERSIONS)))
    nt = b.get("nodeTarball") or {}
    m = NODE_FILE.fullmatch(str(nt.get("file", "")))
    if not DIGEST.fullmatch(str(b.get("baseImageDigest", ""))) or not SHA256.fullmatch(str(nt.get("sha256", ""))) or not m or m.group(2) != "x64":
        raise Refused("policy", EX_POLICY, "builder pins are invalid (digest / Node tarball, linux-x64 only)")
    if not SHA256.fullmatch(str(r.get("hash", ""))):
        raise Refused("policy", EX_POLICY, "invalid profile hash")
    return r


def render_dockerfile(r, sources):
    nt = r["builder"]["nodeTarball"]
    node_version = NODE_FILE.fullmatch(nt["file"]).group(1)
    names = ["frappe"] + [a["name"] for a in r["apps"]]
    version = r["builder"]["version"]
    return TEMPLATES[version].format(
        template=version, profile=r["profileId"], rev=r["revision"], hash=r["hash"],
        base="%s/python:3.14-slim-trixie@%s" % (sources["registry"], r["builder"]["baseImageDigest"]),
        pypi=sources["pypi"], npm=sources["npm"], debian=sources["debian"],
        node_url="%s/v%s/%s" % (sources["nodeDist"], node_version, nt["file"]), node_sha256=nt["sha256"],
        pip_editables="".join(" -e apps/%s" % n for n in names), apps=" ".join(names),
        app_layers="\n".join(APP_LAYER.format(name=n) for n in names), git_layers="\n".join(GIT_LAYER.format(name=n) for n in names),
    )


def _disk_ok():
    probe = ROOT + "/var/lib/docker" if not ROOT else BUILD_ROOT
    try:
        st = os.statvfs(probe if os.path.exists(probe) else "/")
        free = st.f_bavail * st.f_frsize
    except OSError:
        free = 0
    avail = 0
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    avail = int(line.split()[1]) * 1024
    except OSError:
        pass
    return free, avail


def _status(h):
    st = _read_json(_build_dir(h) + "/status.json") or {}
    return st


def _set_status(h, **kw):
    st = _status(h)
    st.update(kw, updatedAt=_now_iso())
    _write_json(_build_dir(h) + "/status.json", st, 0o644)


def _unit(h):
    return "baron-build-" + h


def _unit_active(h):
    if ROOT:  # unprivileged tests: units listed in the environment count as running
        return h in os.environ.get("BARON_HELPER_TEST_UNITS", "").split(",")
    p = subprocess.run([SYSTEMCTL, "is-active", "--quiet", _unit(h) + ".service"], stdin=subprocess.DEVNULL, close_fds=True)
    return p.returncode == 0


def _image_exists(h, full_hash):
    rc, o, _ = docker(["image", "inspect", "--format", "{{json .Config.Labels}}", "baron/frappe:" + h], READ_TIMEOUT)
    if rc != 0:
        return False
    try:
        return (json.loads(o) or {}).get("com.baronsystems.profile-hash") == full_hash
    except ValueError:
        return False


def v_build_start(cfg, uid, pos, opts, audit):
    pid, rev, registry, node_dist, pypi, npm, debian, buildkit = pos
    for u, label in ((registry, "image registry"),):
        problem = registry_host_problem(u)
        if problem:
            raise Refused("policy", EX_POLICY, "%s: %s" % (label, problem))
    r = load_profile(pid, rev)
    h = r["hash"][:12]
    audit.set(profile=pid, rev=rev, hash12=h)
    sources = {"registry": registry, "nodeDist": node_dist, "pypi": pypi, "npm": npm, "debian": debian, "buildkit": buildkit}
    allow, problems = source_exceptions(sources)
    if problems:
        raise Refused("policy", EX_POLICY, "; ".join(problems))
    os.makedirs(BUILD_ROOT, mode=0o700, exist_ok=True)
    # one start at a time: two developers pressing Build for the same revision must not prepare the same directory
    lock = os.open(BUILD_ROOT + "/.start.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        return _build_start_locked(pid, rev, r, h, sources, allow, uid)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        os.close(lock)


def _build_start_locked(pid, rev, r, h, sources, allow, uid):
    if _image_exists(h, r["hash"]):
        out({"ok": True, "hash12": h, "state": "exists", "image": "baron/frappe:" + h})
        return 0
    if _unit_active(h):
        raise Refused("busy", EX_BUSY, "a build of this profile is already running")
    free, avail = _disk_ok()
    if free < MIN_FREE_DISK:
        raise Refused("resources", EX_POLICY, "not enough free disk for a build: %.1f GiB free, %d GiB needed" % (free / 1024 ** 3, MIN_FREE_DISK // 1024 ** 3))
    if avail and avail < MIN_AVAILABLE_RAM:
        raise Refused("resources", EX_POLICY, "not enough available memory for a build: %d MiB available, %d MiB needed" % (avail // 1024 ** 2, MIN_AVAILABLE_RAM // 1024 ** 2))
    d = _build_dir(h)
    if os.path.lexists(d):
        subprocess.run(["/bin/rm", "-rf", "--", d], stdin=subprocess.DEVNULL, close_fds=True)
    os.mkdir(d, 0o700)
    spec = {"profile": r, "sources": sources, "allow": allow, "requestedBy": uid, "requestedAt": _now_iso()}
    _write_json(d + "/spec.json", spec)
    _write_json(d + "/status.json", {"hash12": h, "hash": r["hash"], "profile": pid, "rev": int(rev), "state": "queued", "step": "queued",
                                     "startedAt": _now_iso()}, 0o644)
    if ROOT:  # unprivileged tests: run synchronously
        p = subprocess.run([HELPER_PATH, "build-run", h], env=dict(os.environ), stdin=subprocess.DEVNULL, close_fds=True)
        out({"ok": p.returncode == 0, "hash12": h, "state": _status(h).get("state")})
        return 0
    cmd = [SYSTEMD_RUN, "--unit=" + _unit(h), "--description=Baron image build " + h, "--collect", "--quiet",
           "--property=KillMode=mixed", "--property=TimeoutStopSec=60", "--property=RuntimeMaxSec=%d" % BUILD_TIMEOUT,
           "--setenv=LC_ALL=C", "--", HELPER_PATH, "build-run", h]
    p = subprocess.run(cmd, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, close_fds=True)
    if p.returncode != 0:
        _set_status(h, state="failed", step="start", message=p.stdout.decode("utf-8", "replace")[-400:])
        raise Refused("start-failed", EX_INTERNAL, "could not start the build unit")
    out({"ok": True, "hash12": h, "state": "started", "unit": _unit(h)})


class _Cancelled(Exception):
    pass


def _log_open(h):
    fd = os.open(_build_dir(h) + "/build.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
    return os.fdopen(fd, "a", buffering=1, encoding="utf-8", errors="replace")


_children = []


def _run_logged(log, argv, env, timeout, cwd="/"):
    log.write("$ %s\n" % " ".join(argv))
    log.flush()
    p = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, close_fds=True, start_new_session=True)
    _children.append(p)
    try:
        return p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        raise Refused("timeout", EX_INTERNAL, "%s timed out" % os.path.basename(argv[0]))
    finally:
        _children.remove(p)


def _git_env(home, key=None):
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": home, "XDG_CONFIG_HOME": home, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false", "SSH_ASKPASS": "/bin/false"}
    if key:
        env["GIT_SSH_COMMAND"] = ("%s -F /dev/null -i %s -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o PasswordAuthentication=no "
                                  "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=%s -o GlobalKnownHostsFile=/dev/null "
                                  "-o ClearAllForwardings=yes -o ConnectTimeout=20 -o LogLevel=ERROR") % (SSH, key, GIT_KNOWN_HOSTS)
    return env


def _fetch(log, d, name, url, commit, key):
    dest = "%s/src/apps/%s" % (d, name)
    os.makedirs(dest, mode=0o755)
    env = _git_env(d + "/home", key)
    proto = ["-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "protocol.ssh.allow=always", "-c", "credential.helper=",
             "-c", "core.askPass=/bin/false", "-c", "core.hooksPath=/dev/null", "-c", "submodule.recurse=false"]
    if ROOT:
        proto += ["-c", "protocol.file.allow=always"]
    for argv in (["init", "-q", dest], ["-C", dest, "fetch", "-q", "--depth", "1", "--no-tags", url, commit], ["-C", dest, "checkout", "-q", "--detach", "FETCH_HEAD"]):
        if _run_logged(log, [GIT] + proto + argv, env, 900) != 0:
            raise Refused("fetch", EX_INTERNAL, "could not fetch %s at %s" % (name, commit[:12]))
    head = subprocess.run([GIT] + proto + ["-C", dest, "rev-parse", "HEAD"], env=env, capture_output=True, timeout=60).stdout.decode().strip()
    if head != commit:
        raise Refused("fetch", EX_INTERNAL, "%s: fetched commit %s, expected %s" % (name, head[:12], commit[:12]))


# Private addresses a build may reach ONLY when a developer configured a source there (registry, mirror, index):
# that exact address and TCP port. Loopback, link-local (cloud metadata), multicast/reserved, the build subnet and the
# server's own addresses are never allowed.
PRIVATE_SOURCE_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")


def _resolve4(host):
    if ROOT:  # unprivileged tests: a fixed map instead of DNS
        return json.loads(os.environ.get("BARON_HELPER_TEST_DNS", "{}")).get(host, [])
    try:
        return sorted(set(i[4][0] for i in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)))
    except (OSError, UnicodeError):
        return []  # unresolvable: the build fails later with a clear download error


def _own_addresses():
    if ROOT:
        return set(json.loads(os.environ.get("BARON_HELPER_TEST_OWN", "[]")))
    ip = "/usr/sbin/ip" if os.path.exists("/usr/sbin/ip") else "/usr/bin/ip"
    p = subprocess.run([ip, "-4", "-o", "addr", "show"], stdin=subprocess.DEVNULL, capture_output=True, timeout=10, close_fds=True)
    return set(re.findall(r"inet ([0-9.]+)/", p.stdout.decode()))


def source_exceptions(sources):
    """→ ([[ip, port], …] to allow, [problems]) for the configured sources that resolve to denied ranges."""
    own = _own_addresses()
    allow, problems = set(), []
    for key in ("registry", "buildkit", "nodeDist", "pypi", "npm", "debian"):
        v = sources[key]
        hostport = v.split("://", 1)[1].split("/", 1)[0] if "://" in v else v.split("/", 1)[0]
        host, _, port = hostport.partition(":")
        if key == "buildkit" and "." not in host and host != "localhost":
            continue  # Docker Hub short form (moby/buildkit)
        for ip in _resolve4(host):
            a = ipaddress.ip_address(ip)
            if not any(a in ipaddress.ip_network(n) for n in DENIED_NETS):
                continue
            if ip in own or a in ipaddress.ip_network(BUILD_SUBNET) or not any(a in ipaddress.ip_network(n) for n in PRIVATE_SOURCE_NETS):
                problems.append("source %s (%s) resolves to %s, which builds may never reach" % (key, host, ip))
            else:
                allow.add((ip, int(port or 443)))
    return [list(x) for x in sorted(allow)], problems


def _ensure_network(log, allow=(), env=None):
    rc, o, _ = docker(["network", "inspect", "--format", "{{.EnableIPv6}} {{range .IPAM.Config}}{{.Subnet}} {{end}}", BUILD_NETWORK], READ_TIMEOUT, env=env)
    if rc != 0:
        rc, o, e = docker(["network", "create", "--driver", "bridge", "--ipv6=false", "--subnet", BUILD_SUBNET,
                           "--opt", "com.docker.network.bridge.name=" + BUILD_BRIDGE,
                           "--label", "com.baronsystems.managed=true", "--label", "com.baronsystems.role=build-network", BUILD_NETWORK], CHANGE_TIMEOUT, env=env)
        if rc != 0:
            raise Refused("network", EX_INTERNAL, "could not create the build network: " + (o + e).decode("utf-8", "replace")[-200:])
    elif o.decode().split() != ["false", BUILD_SUBNET]:
        raise Refused("network", EX_POLICY, "the network %s exists with unexpected settings (%s); remove it so Baron can recreate it"
                      % (BUILD_NETWORK, o.decode().strip()[:100]))
    if ROOT:
        log.write("firewall: skipped in test root (allowed sources: %s)\n" % (["%s:%d" % (i, p) for i, p in allow] or "none"))
        return
    ipt = lambda *a: subprocess.run([IPTABLES, "-w"] + list(a), stdin=subprocess.DEVNULL, capture_output=True, timeout=30, close_fds=True)
    ipt("-N", BUILD_CHAIN)  # exists already after the first build; rules are added idempotently, never flushed (other builds may run)
    for net in DENIED_NETS:
        for rule in (["-d", net, "-m", "limit", "--limit", "30/min", "-j", "LOG", "--log-prefix", "BARON-BUILD-DROP "], ["-d", net, "-j", "DROP"]):
            if ipt("-C", BUILD_CHAIN, *rule).returncode != 0 and ipt("-A", BUILD_CHAIN, *rule).returncode != 0:
                raise Refused("network", EX_INTERNAL, "could not install the build firewall (%s)" % net)
    for ip, port in allow:
        rule = ["-d", ip + "/32", "-p", "tcp", "--dport", str(port), "-j", "RETURN"]
        if ipt("-C", BUILD_CHAIN, *rule).returncode != 0 and ipt("-I", BUILD_CHAIN, "1", *rule).returncode != 0:
            raise Refused("network", EX_INTERNAL, "could not allow the configured source %s:%d" % (ip, port))
    for chain, target in (("DOCKER-USER", BUILD_CHAIN), ("INPUT", "DROP")):
        if ipt("-C", chain, "-s", BUILD_SUBNET, "-j", target).returncode != 0:
            r = ipt("-I", chain, "-s", BUILD_SUBNET, "-j", target)
            if r.returncode != 0:
                raise Refused("network", EX_INTERNAL, "could not install the build firewall (%s)" % chain)
    log.write("firewall: %s → public internet only (denied: %s; the server itself; no IPv6)%s\n" % (
        BUILD_SUBNET, ", ".join(DENIED_NETS), "; allowed configured sources: " + ", ".join("%s:%d" % (i, p) for i, p in allow) if allow else ""))


def _scratch_config(build=None):
    """A fresh, empty, root-only DOCKER_CONFIG for one call or one build: buildx writes state there (e.g. .token_seed),
    and /etc/baron/docker-config must stay empty. Removed by the caller (_rm) after use. A build's directory is named
    after it, so the next start of that revision removes what a killed run could not."""
    d = run_dir("dockercfg") + "/" + ("build-" + build if build else secrets.token_hex(8))
    if build:
        _rm(d)
    os.mkdir(d, 0o700)
    return d


def _rm(path):
    subprocess.run(["/bin/rm", "-rf", "--", path], stdin=subprocess.DEVNULL, close_fds=True)


def _buildx_env(cfgdir):
    return dict(DOCKER_ENV, DOCKER_CONFIG=cfgdir, BUILDX_CONFIG=BUILDX_CONFIG)


def _ensure_builder(log, buildkit_ref, cfgdir):
    os.makedirs(BUILDX_CONFIG, mode=0o700, exist_ok=True)
    env = _buildx_env(cfgdir)
    rc, _, _ = docker(["buildx", "inspect", BUILDER], READ_TIMEOUT, env=env)
    if rc == 0:
        return
    problem = registry_host_problem(buildkit_ref)
    if problem:
        raise Refused("policy", EX_POLICY, "BuildKit image: " + problem)
    rc, o, e = docker(["buildx", "imagetools", "inspect", buildkit_ref, "--format", "{{.Manifest.Digest}}"], 120, env=env)
    digest = o.decode().strip()
    if rc != 0 or not DIGEST.fullmatch(digest):
        raise Refused("builder", EX_INTERNAL, "could not resolve the BuildKit image %s" % buildkit_ref)
    image = buildkit_ref.rsplit(":", 1)[0] + "@" + digest
    if _run_logged(log, [DOCKER, "buildx", "create", "--name", BUILDER, "--driver", "docker-container", "--driver-opt", "network=" + BUILD_NETWORK,
                         "--driver-opt", "image=" + image, "--buildkitd-flags", "--oci-worker-gc=true"], env, 300) != 0:
        raise Refused("builder", EX_INTERNAL, "could not create the BuildKit builder")
    if _run_logged(log, [DOCKER, "buildx", "inspect", "--bootstrap", BUILDER], env, 600) != 0:
        raise Refused("builder", EX_INTERNAL, "the BuildKit builder did not start")


def _builder_info(cfgdir):
    rc, o, _ = docker(["buildx", "inspect", BUILDER], READ_TIMEOUT, env=_buildx_env(cfgdir))
    text = o.decode("utf-8", "replace")
    info = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip() in ("Driver", "Driver Options", "BuildKit version", "BuildKit daemon flags"):
                info[k.strip()] = v.strip()
    return info


def v_build_run(cfg, uid, pos, opts, audit):
    h = pos[0]
    if os.environ.get("SUDO_UID") is not None or (not ROOT and not os.environ.get("INVOCATION_ID")):
        raise Refused("caller", EX_POLICY, "build-run is started by build-start only")
    d = _build_dir(h)
    spec = _read_json(d + "/spec.json")
    if not isinstance(spec, dict):
        raise Refused("not-found", EX_POLICY, "no build prepared for " + h)
    r, sources = spec["profile"], spec["sources"]
    r = load_profile(r["profileId"], str(r["revision"]))  # verify again (the file is on disk, not trusted from spec)
    audit.set(profile=r["profileId"], rev=r["revision"], hash12=h)
    t0 = time.time()
    timings = {}
    cancelled = []

    def on_term(*_):
        # systemctl stop (build-cancel): end the client processes at once. A stopped buildx client closes its BuildKit
        # session, which cancels the solve and its RUN processes; git is simply interrupted. Cleanup runs in `finally`.
        cancelled.append(1)
        for c in list(_children):
            try:
                os.killpg(c.pid, signal.SIGKILL)
            except OSError:
                pass

    signal.signal(signal.SIGTERM, on_term)
    log = _log_open(h)
    keys = []
    cfgdir = _scratch_config(h)
    denv = dict(DOCKER_ENV, DOCKER_CONFIG=cfgdir)
    try:
        log.write("Baron image build %s — profile %s rev %s — %s\n" % (h, r["profileId"], r["revision"], _now_iso()))
        # 1. sources (root-only directory; private apps with a COPY of their deploy key, removed afterwards)
        _set_status(h, state="fetching", step="fetch sources")
        os.makedirs(d + "/home", mode=0o700)
        repos = [("frappe", r["framework"]["repoUrl"], r["framework"]["commit"], None)] + [
            (a["name"], a["repoUrl"], a["commit"], a.get("appId") if a.get("auth") == "deployKey" else None) for a in r["apps"]]
        for name, url, commit, app_id in repos:
            if cancelled:
                raise _Cancelled()
            key = None
            if app_id:
                key = d + "/home/key-" + app_id
                with os.fdopen(os.open(DEPLOY_DIR + "/" + app_id, os.O_RDONLY | os.O_NOFOLLOW), "rb") as src, \
                        os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as dst:
                    dst.write(src.read())
                keys.append(key)
            _fetch(log, d, name, url, commit, key)
            log.write("fetched %s @ %s\n" % (name, commit))
        for k in keys:
            os.unlink(k)
        keys = []
        timings["fetch"] = round(time.time() - t0)
        # 2. network + builder
        _set_status(h, state="building", step="prepare builder")
        _ensure_network(log, [tuple(x) for x in spec.get("allow", [])], denv)
        _ensure_builder(log, sources["buildkit"], cfgdir)
        # 3. build
        layered = r["builder"]["version"] != "baron-builder/2"
        if layered:  # git metadata as its own build context (see TEMPLATE_V3)
            os.makedirs(d + "/git", mode=0o755)
            for name, *_ in repos:
                os.rename("%s/src/apps/%s/.git" % (d, name), "%s/git/%s" % (d, name))
        with open(d + "/Dockerfile", "w") as f:
            f.write(render_dockerfile(r, sources))
        _set_status(h, state="building", step="build image")
        t1 = time.time()
        rc = _run_logged(log, [DOCKER, "buildx", "build", "--builder", BUILDER, "--load", "--progress=plain", "--provenance=false", "--sbom=false",
                               "--network", "default", "-t", "baron/frappe:" + h, "-f", d + "/Dockerfile"]
                         + (["--build-context", "gitdirs=" + d + "/git"] if layered else []) + [d + "/src"], _buildx_env(cfgdir), BUILD_TIMEOUT)
        if cancelled:
            raise _Cancelled()
        if rc != 0:
            raise Refused("build", EX_INTERNAL, "docker build failed (see the build log)")
        timings["build"] = round(time.time() - t1)
        # 4. verify inside the image: no network, read-only, non-root, no capabilities
        _set_status(h, state="verifying", step="verify image")
        rc, o, e = docker(["run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp", "--user", "1000:1000", "--cap-drop", "ALL",
                           "--security-opt", "no-new-privileges", "--entrypoint", "python", "baron/frappe:" + h, "-c", VERIFY_SCRIPT], 300, env=denv)
        try:
            ver = json.loads(o.decode().strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise Refused("verify", EX_INTERNAL, "image verification failed: " + (o + e).decode("utf-8", "replace")[-300:])
        problems = []
        if not ver.get("python", "").startswith("3.14."):
            problems.append("python %s" % ver.get("python"))
        if ver.get("uid") != 1000:
            problems.append("runs as uid %s" % ver.get("uid"))
        if ver.get("wkhtmltopdf"):
            problems.append("wkhtmltopdf present")
        if not str(ver.get("chromium", "")).startswith("Chromium "):
            problems.append("chromium missing")
        if ver.get("compilers"):
            problems.append("compilers in the runtime image")
        if not ver.get("arabicFonts"):
            problems.append("Arabic fonts missing")
        for tool in ("tini", "setpriv", "nginx"):
            if not ver.get(tool):
                problems.append(tool + " missing")
        if set(ver.get("apps", {})) != set(n for n, *_ in repos):
            problems.append("apps importable: %s" % sorted(ver.get("apps", {})))
        if problems:
            raise Refused("verify", EX_INTERNAL, "image verification failed: " + "; ".join(problems))
        rc, o, _ = docker(["image", "inspect", "--format", "{{.Id}} {{.Size}}", "baron/frappe:" + h], READ_TIMEOUT)
        image_id, size = (o.decode().split() + ["", "0"])[:2]
        manifest = {
            "schema": 1, "image": "baron/frappe:" + h, "imageId": image_id, "sizeBytes": int(size or 0), "builder": r["builder"]["version"],
            "helper": VERSION, "profile": {"id": r["profileId"], "revision": r["revision"], "hash": r["hash"]},
            "sources": sources, "base": {"image": "python:3.14-slim-trixie", "digest": r["builder"]["baseImageDigest"]},
            "node": {"file": r["builder"]["nodeTarball"]["file"], "sha256": r["builder"]["nodeTarball"]["sha256"]}, "yarn": "1.22.22",
            "commits": {name: commit for name, _u, commit, _k in repos}, "verify": ver, "buildkit": _builder_info(cfgdir),
            "network": {"subnet": BUILD_SUBNET, "ipv6": False, "allowedSources": ["%s:%d" % (i, p) for i, p in spec.get("allow", [])],
                        "policy": "public internet only; private, loopback, link-local, CGNAT, multicast and the server denied"},
            "lockfiles": {n: _sha256_file("%s/src/apps/%s/yarn.lock" % (d, n)) for n, *_ in repos if os.path.exists("%s/src/apps/%s/yarn.lock" % (d, n))},
            "reproducible": False,
            "note": "Python dependencies are resolved at build time (not locked); rebuilding the same profile may yield newer patch versions.",
            "timings": dict(timings, total=round(time.time() - t0)), "builtAt": _now_iso(),
        }
        _write_json(d + "/manifest.json", manifest, 0o644)
        _set_status(h, state="done", step="done", image="baron/frappe:" + h, finishedAt=_now_iso())
        log.write("DONE baron/frappe:%s in %ss\n" % (h, manifest["timings"]["total"]))
        audit.set(result_state="done")
        return 0
    except _Cancelled:
        _set_status(h, state="cancelled", step="cancelled", finishedAt=_now_iso())
        log.write("CANCELLED\n")
        return 0
    except Refused as e:
        if cancelled:
            _set_status(h, state="cancelled", step="cancelled", finishedAt=_now_iso())
            log.write("CANCELLED\n")
            return 0
        _set_status(h, state="failed", message=e.message, finishedAt=_now_iso())
        log.write("FAILED: %s\n" % e.message)
        raise
    finally:
        for k in keys:
            try:
                os.unlink(k)
            except OSError:
                pass
        for sub in ("src", "git", "home"):
            _rm(d + "/" + sub)
        _rm(cfgdir)
        try:
            os.unlink(d + "/spec.json")
        except OSError:
            pass
        log.close()


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def v_build_status(cfg, uid, pos, opts, audit):
    h = pos[0]
    st = _status(h)
    if not st:
        raise Refused("not-found", EX_POLICY, "no build " + h)
    st["unitActive"] = _unit_active(h)
    if st.get("state") in ("queued", "fetching", "building", "verifying") and not st["unitActive"] and not ROOT:
        st["state"], st["message"] = "failed", "the build unit is no longer running (server restarted or the unit was killed)"
    man = _read_json(_build_dir(h) + "/manifest.json")
    out(dict(st, ok=True, manifest=man))


def v_build_log(cfg, uid, pos, opts, audit):
    h = pos[0]
    path = _build_dir(h) + "/build.log"
    deadline = time.monotonic() + STREAM_MAX_SECONDS
    pos_ = 0
    checks = 0
    while True:
        try:
            with open(path, "rb") as f:
                f.seek(pos_)
                chunk = f.read(1 << 20)
        except FileNotFoundError:
            chunk = b""
        if chunk:
            pos_ += len(chunk)
            sys.stdout.write(chunk.decode("utf-8", "replace"))
            sys.stdout.flush()
            continue
        if not opts.get("--follow") or _status(h).get("state") in FINAL_STATES or time.monotonic() > deadline:
            return 0
        checks += 1
        if checks % 5 == 0 and not _unit_active(h):  # the unit died (server restart, killed): nothing more will come
            time.sleep(1)
            if _status(h).get("state") not in FINAL_STATES and not _unit_active(h):
                sys.stdout.write("\n[baron] the build unit is no longer running\n")
                return 0
        r, _, _ = select.select([0], [], [], 1.0)
        if r and not os.read(0, 4096):
            return 0  # client went away


def v_build_cancel(cfg, uid, pos, opts, audit):
    h = pos[0]
    st = _status(h)
    if not st:
        raise Refused("not-found", EX_POLICY, "no build " + h)
    if st.get("state") in FINAL_STATES:
        out({"ok": True, "state": st.get("state"), "note": "nothing to cancel"})
        return 0
    if not ROOT:
        subprocess.run([SYSTEMCTL, "stop", _unit(h) + ".service"], stdin=subprocess.DEVNULL, capture_output=True, timeout=120, close_fds=True)
    for _ in range(60):
        if _status(h).get("state") in FINAL_STATES:
            break
        time.sleep(0.5)
    st = _status(h)
    if st.get("state") not in FINAL_STATES:
        _set_status(h, state="cancelled", step="cancelled", finishedAt=_now_iso())
    for sub in ("src", "home"):
        subprocess.run(["/bin/rm", "-rf", "--", _build_dir(h) + "/" + sub], stdin=subprocess.DEVNULL, close_fds=True)
    out({"ok": True, "state": _status(h).get("state")})


def v_builder_prune(cfg, uid, pos, opts, audit):
    """Explicit only: free the BuildKit cache of baron-builder. Images and manifests are kept."""
    cfgdir = _scratch_config()
    try:
        rc, o, e = docker(["buildx", "prune", "--builder", BUILDER, "--all", "--force"], 600, env=_buildx_env(cfgdir))
    finally:
        _rm(cfgdir)
    sys.stdout.write((o + e).decode("utf-8", "replace")[-2000:])
    return 0 if rc == 0 else EX_INTERNAL


# ---------------------------------------------------------------- Phase 4e: sites
# A site = one Docker Compose project "baron-<slug>" rendered from the template below, from one Baron image
# (baron/frappe:<hash12>, builder baron-builder/2). Everything about a site is root-owned under /var/lib/baron: the
# caller chooses only validated values (name, image, mode, tier, apps); compose files are never accepted from anyone.
SITES_ROOT = ROOT + "/var/lib/baron/sites"
SITE_BACKUPS = ROOT + "/var/lib/baron/backups"
# a transient unit works on the site in these states (update, rollback, restore, Phase 9 maintenance)
JOB_STATES = ("updating", "rolling-back", "restoring", "maintaining")
# Phase 9: temporary sites of a restore drill (created and removed by the extension in one plan)
DRILL_RE = re.compile(r"drill-[a-z0-9]{1,20}\.baron-drill\.local")


def _is_drill(site):
    return bool(DRILL_RE.fullmatch(site or ""))
MARIADB_DIR = ROOT + "/var/lib/baron/mariadb"
STATE_PATH = ROOT + "/var/lib/baron/state.json"
SITE_POOL = "10.210.0.0/16"  # /27 per site; 10.210.255.0/24 is the build network
SITE_PORTS = range(18000, 19000)  # frontend published on 127.0.0.1 only (opened through an SSH tunnel)
SHARED_DB = "baron-mariadb"
REDIS_IMAGE = "redis:7.4-alpine"
MARIADB_IMAGE = "mariadb:11.8"
BENCH = "/home/frappe/frappe-bench"
# per tier: gunicorn workers, memory limits (MiB) and the estimate used by the free-memory check
TIERS = {
    "small": {"workers": 2, "backend": 768, "worker": 640, "db": 1024, "buffer": "256M", "estimate": {"economy": 1100, "isolated": 1500}},
    "medium": {"workers": 4, "backend": 1280, "worker": 768, "db": 1536, "buffer": "512M", "estimate": {"economy": 1600, "isolated": 2100}},
    "large": {"workers": 8, "backend": 2304, "worker": 1024, "db": 2048, "buffer": "1G", "estimate": {"economy": 2800, "isolated": 3300}},
}
SITE_RESERVE = 256 * 1024 ** 2

RE.update({
    # the final domain (lowercase, at least one dot); it is also the Frappe site name and cannot change later
    "site": re.compile(r"(?=.{4,63}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"),
    "mode": re.compile(r"economy|isolated"),
    "tier": re.compile(r"small|medium|large"),
    "apps": re.compile(r"none|[a-z][a-z0-9_]{1,62}(?:,[a-z][a-z0-9_]{1,62}){0,19}"),
})

VERBS.update({
    "site-list": ("read", [], {}),
    "site-status": ("read", ["site"], {}),
    "site-log": ("read", ["site"], {"--follow": None}),
    "site-create": ("change", ["site", "hash12", "mode", "tier", "apps", "registry"], {}),  # stdin: {"adminPassword": …}
    "site-run": ("internal", ["site"], {}),
    "site-start": ("change", ["site"], {}),
    "site-stop": ("change", ["site"], {}),
    "site-restart": ("change", ["site"], {}),
    "site-remove": ("destructive", ["site"], {"--delete-data": None}),
})


def _slug(site):
    return site.replace(".", "-")


def _site_dir(site):
    return "%s/%s" % (SITES_ROOT, _slug(site))


def _site(site):
    return _read_json(_site_dir(site) + "/site.json")


def _set_site(name, **kw):
    doc = _site(name) or {}
    doc.update(kw, updatedAt=_now_iso())
    _write_json(_site_dir(name) + "/site.json", doc, 0o644)
    return doc


def _site_unit(site):
    return "baron-site-" + _slug(site)


def _unit_running(unit):
    if ROOT:
        return unit in os.environ.get("BARON_HELPER_TEST_UNITS", "").split(",")
    return subprocess.run([SYSTEMCTL, "is-active", "--quiet", unit + ".service"], stdin=subprocess.DEVNULL, close_fds=True).returncode == 0


class _Lock:
    def __init__(self, path):
        self.path = path

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *_):
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)


def _compose(site, args, timeout=CHANGE_TIMEOUT, env=None):
    d = _site_dir(site)
    return docker(["compose", "-p", "baron-" + _slug(site), "-f", d + "/compose.yaml", "--project-directory", d] + args, timeout, env=env)


def _secret():
    return secrets.token_hex(24)


def _allocate(site):
    """Subnet /27 and local port for a new site, recorded in state.json (under the sites lock)."""
    st = _read_json(STATE_PATH) or {}
    sites = st.setdefault("sites", {})
    used_nets = {v["subnet"] for v in sites.values()}
    rc, o, _ = docker(["network", "ls", "-q"], READ_TIMEOUT)
    ids = o.decode().split()
    if ids:
        rc, o, _ = docker(["network", "inspect", "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}"] + ids, READ_TIMEOUT)
        for s in o.decode().split():
            used_nets.add(s)
    existing = [ipaddress.ip_network(n, strict=False) for n in used_nets if ":" not in n]
    build = ipaddress.ip_network(BUILD_SUBNET)
    subnet = next((n for n in ipaddress.ip_network(SITE_POOL).subnets(new_prefix=27)
                   if not n.overlaps(build) and not any(n.overlaps(e) for e in existing)), None)
    used_ports = {v["port"] for v in sites.values()}
    port = next((p for p in SITE_PORTS if p not in used_ports and _port_free(p)), None)
    if subnet is None or port is None:
        raise Refused("resources", EX_POLICY, "no free site network or port left on this server")
    sites[site] = {"subnet": str(subnet), "port": port}
    _write_json(STATE_PATH, st, 0o600)
    return str(subnet), port


def _release(site):
    st = _read_json(STATE_PATH) or {}
    if st.get("sites", {}).pop(site, None) is not None:
        _write_json(STATE_PATH, st, 0o600)


def _port_free(port):
    if ROOT:
        return True
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _image_apps(h):
    """Apps inside a Baron image built by this template version (labels checked; apps.txt read offline)."""
    rc, o, _ = docker(["image", "inspect", "--format", "{{json .Config.Labels}}", "baron/frappe:" + h], READ_TIMEOUT)
    if rc != 0:
        raise Refused("not-found", EX_POLICY, "image baron/frappe:%s does not exist on this server (build it first)" % h)
    labels = json.loads(o or b"{}") or {}
    if labels.get("com.baronsystems.role") != "frappe-image" or labels.get("com.baronsystems.profile-hash", "")[:12] != h:
        raise Refused("policy", EX_POLICY, "baron/frappe:%s is not a Baron image" % h)
    if labels.get("com.baronsystems.builder") not in TEMPLATE_VERSIONS:
        raise Refused("policy", EX_POLICY, "baron/frappe:%s was built by %s; sites need %s (new profile revision, then Build Image)"
                      % (h, labels.get("com.baronsystems.builder"), " or ".join(TEMPLATE_VERSIONS)))
    rc, o, _ = docker(["run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                       "--entrypoint", "cat", "baron/frappe:" + h, BENCH + "/sites/apps.txt"], 120)
    apps = [a.strip() for a in o.decode().splitlines() if a.strip()]
    if rc != 0 or "frappe" not in apps or not all(APP_NAME.fullmatch(a) for a in apps):
        raise Refused("policy", EX_POLICY, "could not read the applications of baron/frappe:" + h)
    return apps


def _pin(registry, image, log):
    """Pull <registry>/<image> and return its repo digest (compose then uses the digest, never a moving tag).
    <registry> points at the official images (docker.io/library or a mirror of it); an image of another namespace
    (cloudflare/cloudflared) lives next to "library", not inside it."""
    if "/" in image.split(":", 1)[0] and registry.endswith("/library"):
        registry = registry[: -len("/library")]
    ref = "%s/%s" % (registry, image)
    if _run_logged(log, [DOCKER, "pull", "-q", ref], DOCKER_ENV, 900) != 0:
        raise Refused("pull", EX_INTERNAL, "could not pull " + ref)
    rc, o, _ = docker(["image", "inspect", "--format", "{{range .RepoDigests}}{{println .}}{{end}}", ref], READ_TIMEOUT)
    repo = ref.rsplit(":", 1)[0]
    # Docker records Docker Hub digests under the short name (redis@sha256:…): keep the full reference we pulled
    digests = [d.split("@", 1)[1] for d in o.decode().split() if re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", d)]
    if rc != 0 or not digests:
        raise Refused("pull", EX_INTERNAL, "no digest for " + ref)
    return repo + "@" + digests[0]


NGINX_CONF = r'''# Rendered by baron-helper for {site} — do not edit.
worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events {{ worker_connections 1024; }}
http {{
  include /etc/nginx/mime.types;
  default_type application/octet-stream;
  access_log /dev/stdout;
  client_body_temp_path /tmp/nginx-body; proxy_temp_path /tmp/nginx-proxy; fastcgi_temp_path /tmp/nginx-fcgi;
  uwsgi_temp_path /tmp/nginx-uwsgi; scgi_temp_path /tmp/nginx-scgi;
  client_max_body_size 50m;
  sendfile on; keepalive_timeout 65; server_tokens off;
  # behind the Baron proxy (Phase 5) the original scheme comes from Caddy; directly (SSH tunnel) it is this request's
  map $http_x_forwarded_proto $baron_proto {{ default $http_x_forwarded_proto; "" $scheme; }}
  # Docker's DNS on every request (cached 10 s): a restarted backend may get another address, and an address resolved
  # once at start would answer 502 until the frontend restarts
  resolver 127.0.0.11 valid=10s ipv6=off;
  server {{
    listen 8080;
    server_name _;
    root {bench}/sites;
    proxy_buffer_size 128k; proxy_buffers 4 256k; proxy_busy_buffers_size 256k;
    add_header X-Frame-Options "SAMEORIGIN";
    add_header X-Content-Type-Options nosniff;
    location /assets {{ try_files $uri =404; add_header Cache-Control "max-age=31536000"; }}
    location ~ ^/protected/(.*) {{ internal; try_files /{site}/$1 =404; }}
    location /socket.io {{
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
      proxy_set_header X-Frappe-Site-Name {site};
      proxy_set_header Origin $scheme://$http_host;
      proxy_set_header Host $host;
      set $baron_ws http://websocket:9000;
      proxy_pass $baron_ws;
    }}
    location / {{
      rewrite ^(.+)/$ $1 permanent;
      rewrite ^(.+)/index\.html$ $1 permanent;
      rewrite ^(.+)\.html$ $1 permanent;
      location ~ ^/files/.*\.(htm|html|svg|xml) {{ add_header Content-disposition "attachment"; try_files /{site}/public/$uri @webserver; }}
      try_files /{site}/public/$uri @webserver;
    }}
    location @webserver {{
      proxy_http_version 1.1;
      proxy_set_header X-Forwarded-For $remote_addr;
      proxy_set_header X-Forwarded-Proto $baron_proto;
      proxy_set_header X-Frappe-Site-Name {site};
      proxy_set_header Host $host;
      proxy_set_header X-Use-X-Accel-Redirect True;
      proxy_read_timeout 120;
      proxy_redirect off;
      set $baron_backend http://backend:8000;
      proxy_pass $baron_backend;
    }}
  }}
}}
'''

COMPOSE = r'''# Rendered by baron-helper ({template}) for {site} — do not edit. Mode {mode}, tier {tier}.
name: baron-{slug}
x-app: &app
  image: baron/frappe:{h}
  restart: unless-stopped
  user: "1000:1000"
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  networks: [site]
  volumes:
    - sites:{bench}/sites
    - logs:{bench}/logs
  labels: &labels
    com.baronsystems.managed: "true"
    com.baronsystems.site: "{site}"
x-svc: &svc
  restart: unless-stopped
  security_opt: ["no-new-privileges:true"]
  networks: [site]
  labels: *labels
services:
  backend:
    <<: *app
    command: ["gunicorn", "-b", "0.0.0.0:8000", "-w", "{workers}", "--timeout", "120", "--graceful-timeout", "30",
              "--max-requests", "5000", "--max-requests-jitter", "500", "--preload", "frappe.app:application"]
    mem_limit: {mem_backend}m
  websocket:
    <<: *app
    command: ["node", "{bench}/apps/frappe/socketio.js"]
    working_dir: {bench}
    mem_limit: 256m
  worker:
    <<: *app
    command: ["python", "-m", "frappe.utils.bench_helper", "frappe", "worker", "--queue", "short,default,long"]
    mem_limit: {mem_worker}m
  scheduler:
    <<: *app
    command: ["python", "-m", "frappe.utils.bench_helper", "frappe", "schedule"]
    mem_limit: 384m
  frontend:
    <<: *app
    command: ["nginx", "-e", "/dev/stderr", "-c", "/etc/baron/nginx.conf", "-g", "daemon off;"]
    volumes:
      - sites:{bench}/sites:ro
      - ./nginx.conf:/etc/baron/nginx.conf:ro
    ports: ["127.0.0.1:{port}:8080"]
    depends_on: [backend, websocket]
    mem_limit: 128m
  redis-cache:
    <<: *svc
    image: {redis}
    command: ["redis-server", "--maxmemory", "128mb", "--maxmemory-policy", "allkeys-lru", "--save", "", "--appendonly", "no"]
    mem_limit: 192m
  redis-queue:
    <<: *svc
    image: {redis}
    command: ["redis-server", "--appendonly", "yes", "--maxmemory-policy", "noeviction"]
    volumes: [redis-queue:/data]
    mem_limit: 192m
{db}networks:
  site:
    driver: bridge
    ipam:
      config: [{{subnet: "{subnet}"}}]
    labels: *labels
volumes:
  sites: {{labels: *labels}}
  logs: {{labels: *labels}}
  redis-queue: {{labels: *labels}}
{db_volume}'''

COMPOSE_DB = r'''  db:
    <<: *svc
    image: {mariadb}
    environment:
      MARIADB_ROOT_PASSWORD_FILE: /run/secrets/db_root
    command: ["--character-set-server=utf8mb4", "--collation-server=utf8mb4_unicode_ci", "--skip-character-set-client-handshake",
              "--innodb-buffer-pool-size={buffer}"]
    volumes:
      - db:/var/lib/mysql
      - ./secrets/db_root_password:/run/secrets/db_root:ro
    mem_limit: {mem_db}m
'''

SHARED_DB_COMPOSE = r'''# Rendered by baron-helper — shared MariaDB for Economy sites. Do not edit.
name: baron-mariadb
services:
  db:
    image: {mariadb}
    container_name: baron-mariadb
    restart: unless-stopped
    security_opt: ["no-new-privileges:true"]
    environment:
      MARIADB_ROOT_PASSWORD_FILE: /run/secrets/db_root
    command: ["--character-set-server=utf8mb4", "--collation-server=utf8mb4_unicode_ci", "--skip-character-set-client-handshake",
              "--innodb-buffer-pool-size=512M"]
    volumes:
      - data:/var/lib/mysql
      - ./secrets/root_password:/run/secrets/db_root:ro
    mem_limit: 1536m
    labels:
      com.baronsystems.managed: "true"
      com.baronsystems.role: "shared-mariadb"
volumes:
  data:
    labels:
      com.baronsystems.managed: "true"
'''

# Runs once inside a throw-away container of the site image: common config + new site + apps. The database and its user
# already exist (created by the helper); this container gets ONLY the site's own database password, never a MariaDB root
# password — application code runs here (install hooks). Secrets come from a root-written file mounted read-only (never
# on a command line); the file is deleted by the helper afterwards.
SITE_SETUP_SCRIPT = r'''
import json, os, sys
cfg = json.load(open("/run/baron/setup.json"))
os.chdir("/home/frappe/frappe-bench/sites")
common = {"db_host": "db", "db_port": 3306, "redis_cache": "redis://redis-cache:6379", "redis_queue": "redis://redis-queue:6379",
          "redis_socketio": "redis://redis-queue:6379", "socketio_port": 9000, "default_site": cfg["site"],
          "webserver_port": 8000}
json.dump(common, open("common_site_config.json", "w"), indent=1)
import frappe
from frappe.installer import _new_site
frappe.init(cfg["site"], new_site=True)
_new_site(cfg["dbName"], cfg["site"], admin_password=cfg["admin"], install_apps=cfg["apps"], db_type="mariadb", db_host="db",
          db_user=cfg["dbName"], db_password=cfg["dbPassword"], setup_db=False)
print("@@SITE@@ created")
'''


def _site_estimate(mode, tier):
    return TIERS[tier]["estimate"][mode] * 1024 ** 2


def v_site_list(cfg, uid, pos, opts, audit):
    sites = []
    if os.path.isdir(SITES_ROOT):
        for slug in sorted(os.listdir(SITES_ROOT)):
            doc = _read_json("%s/%s/site.json" % (SITES_ROOT, slug))
            if isinstance(doc, dict):
                doc["unitActive"] = _unit_running(_site_unit(doc["site"]))
                sites.append(doc)
    out({"ok": True, "sites": sites})


def v_site_status(cfg, uid, pos, opts, audit):
    site = pos[0]
    doc = _site(site)
    if not doc:
        raise Refused("not-found", EX_POLICY, "no site " + site)
    doc["unitActive"] = _unit_running(_site_unit(site))
    if doc.get("state") == "creating" and not doc["unitActive"] and not ROOT:
        doc["state"], doc["message"] = "failed", "the creation unit is no longer running (server restarted or the unit was killed)"
    if doc.get("state") in JOB_STATES and not doc["unitActive"] and not ROOT:
        doc["state"], doc["message"] = "update-failed", "the %s unit is no longer running (server restarted or the unit was killed)" % doc["state"]
    has_compose = os.path.exists(_site_dir(site) + "/compose.yaml")
    rc, o, _ = _compose(site, ["ps", "-a", "--format", "json"], READ_TIMEOUT) if doc.get("state") != "removed" and has_compose else (1, b"", b"")
    text = o.decode().strip()
    try:
        rows = json.loads(text) if text.startswith("[") else [json.loads(l) for l in text.splitlines() if l.strip()]
    except ValueError:
        rows = []
    services = []
    for c in rows:
        services.append({k: c.get(k) for k in ("Service", "Name", "ID", "State", "Status", "Health", "ExitCode")})
    doc["services"] = services
    out(dict(doc, ok=True))


def v_site_log(cfg, uid, pos, opts, audit):
    site = pos[0]
    if not _site(site):
        raise Refused("not-found", EX_POLICY, "no site " + site)
    doc0 = _site(site) or {}
    path = _site_dir(site) + ("/update.log" if doc0.get("jobStartedAt") else "/create.log")
    pos_, checks = 0, 0
    deadline = time.monotonic() + STREAM_MAX_SECONDS
    while True:
        try:
            with open(path, "rb") as f:
                f.seek(pos_)
                chunk = f.read(1 << 20)
        except FileNotFoundError:
            chunk = b""
        if chunk:
            pos_ += len(chunk)
            sys.stdout.write(chunk.decode("utf-8", "replace"))
            sys.stdout.flush()
            continue
        if not opts.get("--follow") or (_site(site) or {}).get("state") not in (("creating",) + JOB_STATES) or time.monotonic() > deadline:
            return 0
        checks += 1
        if checks % 5 == 0 and not _unit_running(_site_unit(site)):
            time.sleep(1)
            if (_site(site) or {}).get("state") in (("creating",) + JOB_STATES) and not _unit_running(_site_unit(site)):
                sys.stdout.write("\n[baron] the site's job unit is no longer running\n")
                return 0
        r, _, _ = select.select([0], [], [], 1.0)
        if r and not os.read(0, 4096):
            return 0


def _read_admin_password():
    data = b""
    while len(data) < 4096:
        r, _, _ = select.select([0], [], [], 10.0)
        if not r:
            break
        chunk = os.read(0, 4096)
        if not chunk:
            break
        data += chunk
    try:
        pw = json.loads(data.decode()).get("adminPassword")
    except (ValueError, UnicodeDecodeError, AttributeError):
        pw = None
    if not isinstance(pw, str) or not 8 <= len(pw) <= 128 or not all(0x20 <= ord(ch) < 0x7f for ch in pw):
        raise Refused("bad-argument", EX_USAGE, "the Administrator password must be 8–128 printable ASCII characters (sent on stdin)")
    return pw


def v_site_create(cfg, uid, pos, opts, audit):
    site, h, mode, tier, apps_arg, registry = pos
    audit.set(site=site, hash12=h, mode=mode, tier=tier)
    problem = registry_host_problem(registry)
    if problem:
        raise Refused("policy", EX_POLICY, "image registry: " + problem)
    admin = _read_admin_password()
    image_apps = _image_apps(h)
    apps = [] if apps_arg == "none" else apps_arg.split(",")
    for a in apps:
        if a == "frappe" or a not in image_apps or apps.count(a) > 1:
            raise Refused("policy", EX_POLICY, "app %s cannot be installed from baron/frappe:%s (available: %s)"
                          % (a, h, ", ".join(x for x in image_apps if x != "frappe") or "none"))
    with _Lock(SITES_ROOT + "/.lock"):
        if os.path.lexists(_site_dir(site)):
            raise Refused("exists", EX_POLICY, "a site named %s already exists on this server" % site)
        _, avail = _disk_ok()
        need = _site_estimate(mode, tier) + SITE_RESERVE + (0 if mode == "isolated" or _shared_db_exists() else 1536 * 1024 ** 2)
        if avail and avail < need:
            raise Refused("resources", EX_POLICY, "not enough available memory for this site: %d MiB available, about %d MiB needed (%s, %s)"
                          % (avail // 1024 ** 2, need // 1024 ** 2, mode, tier))
        free, _ = _disk_ok()
        if free < 5 * 1024 ** 3:
            raise Refused("resources", EX_POLICY, "not enough free disk for a site: %.1f GiB free, 5 GiB needed" % (free / 1024 ** 3))
        subnet, port = _allocate(site)
        d = _site_dir(site)
        os.makedirs(d + "/secrets", mode=0o700)
        os.chmod(d, 0o700)
        _write_json(d + "/secrets/setup-admin.json", {"admin": admin}, 0o600)
        _set_site(site, site=site, slug=_slug(site), image="baron/frappe:" + h, hash12=h, mode=mode, tier=tier, apps=apps,
                  registry=registry, subnet=subnet, port=port, state="creating", step="queued", createdBy=uid, createdAt=_now_iso(),
                  project="baron-" + _slug(site), template=TEMPLATE_VERSION)
    if ROOT:
        p = subprocess.run([HELPER_PATH, "site-run", site], env=dict(os.environ), stdin=subprocess.DEVNULL, close_fds=True)
        out({"ok": p.returncode == 0, "site": site, "state": (_site(site) or {}).get("state")})
        return 0
    cmd = [SYSTEMD_RUN, "--unit=" + _site_unit(site), "--description=Baron site " + site, "--collect", "--quiet",
           "--property=KillMode=mixed", "--property=TimeoutStopSec=60", "--property=RuntimeMaxSec=3600",
           "--setenv=LC_ALL=C", "--", HELPER_PATH, "site-run", site]
    p = subprocess.run(cmd, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, close_fds=True)
    if p.returncode != 0:
        _set_site(site, state="failed", message="could not start the creation unit: " + p.stdout.decode("utf-8", "replace")[-300:])
        raise Refused("start-failed", EX_INTERNAL, "could not start the site creation unit")
    out({"ok": True, "site": site, "state": "creating", "port": port, "unit": _site_unit(site)})


def _shared_db_exists():
    return docker(["container", "inspect", SHARED_DB], READ_TIMEOUT)[0] == 0


def _db_ready(container, log, seconds=180):
    """mariadb-admin ping over TCP answers 'alive' without credentials ('Access denied' also means the server is up). TCP,
    because on first start the image runs a temporary init server without networking that answers on the socket."""
    for _ in range(seconds // 2):
        rc, o, e = docker(["exec", container, "mariadb-admin", "ping", "--protocol=tcp", "-h", "127.0.0.1", "--connect-timeout=2"], READ_TIMEOUT)
        if b"alive" in o + e or (b"Access denied" in o + e):
            return
        time.sleep(2)
    raise Refused("db", EX_INTERNAL, "MariaDB did not become ready")


def _sql(container, root_pw, sql):
    """Run SQL as MariaDB root inside a database container: the password through the environment, the SQL (which may
    contain the new user's password) on stdin — neither appears on a command line."""
    p = subprocess.run([DOCKER, "exec", "-i", "-e", "MYSQL_PWD", container, "mariadb", "-uroot"], input=sql.encode(),
                       env=dict(DOCKER_ENV, MYSQL_PWD=root_pw), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=CHANGE_TIMEOUT,
                       close_fds=True, cwd="/")
    if p.returncode != 0:
        raise Refused("db", EX_INTERNAL, "database setup failed: " + p.stdout.decode("utf-8", "replace").strip()[-200:])


def _create_site_db(container, root_pw):
    """The site's own database and user (privileges on that database only), like Frappe would create them."""
    name, pw = "_" + secrets.token_hex(8), _secret()
    _sql(container, root_pw, "CREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"
                             "CREATE USER '%s'@'%%' IDENTIFIED BY '%s';\n"
                             "GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%%';\nFLUSH PRIVILEGES;\n" % (name, name, pw, name, name))
    return name, pw


def _write_once(path, render, mode=0o644):
    """Write a generated file unless a non-empty one exists. The content (which may pull and pin an image) is produced
    BEFORE the file is created, and the file appears atomically: a failed pull never leaves an empty file behind."""
    try:
        if os.path.getsize(path) > 0:
            return
    except OSError:
        pass
    text = render()
    tmp = path + ".tmp"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode), "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.rename(tmp, path)


def _ensure_shared_db(registry, log):
    os.makedirs(MARIADB_DIR + "/secrets", mode=0o700, exist_ok=True)
    pw = MARIADB_DIR + "/secrets/root_password"
    if not os.path.exists(pw):
        with os.fdopen(os.open(pw, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as f:
            f.write(_secret())
    _write_once(MARIADB_DIR + "/compose.yaml", lambda: SHARED_DB_COMPOSE.format(mariadb=_pin(registry, MARIADB_IMAGE, log)))
    if _run_logged(log, [DOCKER, "compose", "-p", "baron-mariadb", "-f", MARIADB_DIR + "/compose.yaml", "--project-directory", MARIADB_DIR,
                         "up", "-d"], DOCKER_ENV, 600) != 0:
        raise Refused("db", EX_INTERNAL, "could not start the shared MariaDB")
    _db_ready(SHARED_DB, log)
    return open(pw).read().strip()


def _render_site(doc, redis, mariadb):
    t = TIERS[doc["tier"]]
    db = ""
    if doc["mode"] == "isolated":
        db = COMPOSE_DB.format(mariadb=mariadb, buffer=t["buffer"], mem_db=t["db"])
    return _dev_compose(COMPOSE.format(template=TEMPLATE_VERSION, site=doc["site"], slug=doc["slug"], mode=doc["mode"], tier=doc["tier"], h=doc["hash12"],
                          bench=BENCH, workers=t["workers"], mem_backend=t["backend"], mem_worker=t["worker"], port=doc["port"], redis=redis,
                          db=db, subnet=doc["subnet"], db_volume="  db: {labels: *labels}\n" if doc["mode"] == "isolated" else ""), doc)


def v_site_run(cfg, uid, pos, opts, audit):
    site = pos[0]
    if os.environ.get("SUDO_UID") is not None or (not ROOT and not os.environ.get("INVOCATION_ID")):
        raise Refused("caller", EX_POLICY, "site-run is started by site-create only")
    doc = _site(site)
    if doc and doc.get("state") in JOB_STATES:
        d = _site_dir(site)
        audit.set(site=site, job=doc["state"])
        log = os.fdopen(os.open(d + "/update.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640), "a", buffering=1,
                        encoding="utf-8", errors="replace")
        log.write("\n===== %s %s — %s\n" % (doc["state"], site, _now_iso()))
        try:
            return {"updating": _update_run, "rolling-back": _rollback_run, "restoring": _restore_run, "maintaining": _maint_run}[doc["state"]](site, doc, d, log)
        finally:
            log.close()
    if not doc or doc.get("state") != "creating":
        raise Refused("not-found", EX_POLICY, "no site being created: " + site)
    d = _site_dir(site)
    audit.set(site=site)
    fd = os.open(d + "/create.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
    log = os.fdopen(fd, "a", buffering=1, encoding="utf-8", errors="replace")
    setup = run_dir("site-setup") + "/" + secrets.token_hex(8) + ".json"

    def on_term(*_):
        for c in list(_children):
            try:
                os.killpg(c.pid, signal.SIGKILL)
            except OSError:
                pass
        raise _Cancelled()

    signal.signal(signal.SIGTERM, on_term)
    t0 = time.time()
    try:
        log.write("Baron site %s — %s, %s, image %s — %s\n" % (site, doc["mode"], doc["tier"], doc["image"], _now_iso()))
        _set_site(site, step="pull images")
        redis = _pin(doc["registry"], REDIS_IMAGE, log)
        mariadb = _pin(doc["registry"], MARIADB_IMAGE, log)
        with open(d + "/nginx.conf", "w") as f:
            f.write(NGINX_CONF.format(site=site, bench=BENCH))
        os.chmod(d + "/nginx.conf", 0o644)
        if doc["mode"] == "isolated":
            pw = d + "/secrets/db_root_password"
            with os.fdopen(os.open(pw, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as f:
                f.write(_secret())
        with open(d + "/compose.yaml", "w") as f:
            f.write(_render_site(doc, redis, mariadb))
        _set_site(site, step="start services", images={"redis": redis, "mariadb": mariadb})
        services = ["redis-cache", "redis-queue"] + (["db"] if doc["mode"] == "isolated" else [])
        if _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", d + "/compose.yaml", "--project-directory", d, "up", "-d"] + services,
                       DOCKER_ENV, 600) != 0:
            raise Refused("compose", EX_INTERNAL, "could not start the site services")
        if doc["mode"] == "economy":
            _set_site(site, step="shared database")
            db_root = _ensure_shared_db(doc["registry"], log)
            rc, o, e = docker(["network", "connect", "--alias", "db", doc["project"] + "_site", SHARED_DB], CHANGE_TIMEOUT)
            if rc != 0 and b"already exists" not in o + e:
                raise Refused("network", EX_INTERNAL, "could not connect the shared MariaDB to the site network")
        else:
            db_root = open(d + "/secrets/db_root_password").read().strip()
            _db_ready(doc["project"] + "-db-1", log)
        _set_site(site, step="create database")
        db_name, db_pw = _create_site_db(SHARED_DB if doc["mode"] == "economy" else doc["project"] + "-db-1", db_root)
        del db_root
        _set_site(site, step="create site", dbName=db_name)
        admin = (_read_json(d + "/secrets/setup-admin.json") or {}).get("admin")
        with os.fdopen(os.open(setup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as f:
            json.dump({"site": site, "dbName": db_name, "dbPassword": db_pw, "admin": admin, "apps": doc["apps"]}, f)
        os.chown(setup, 1000, 1000) if not ROOT else None
        os.chmod(setup, 0o400)
        if _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", d + "/compose.yaml", "--project-directory", d, "run", "--rm", "--no-deps",
                             "-T", "-v", setup + ":/run/baron/setup.json:ro", "backend", "python", "-c", SITE_SETUP_SCRIPT], DOCKER_ENV, 1800) != 0:
            raise Refused("create", EX_INTERNAL, "Frappe could not create the site (see the creation log)")
        _set_site(site, step="start site")
        if _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", d + "/compose.yaml", "--project-directory", d, "up", "-d"],
                       DOCKER_ENV, 600) != 0:
            raise Refused("compose", EX_INTERNAL, "could not start the site")
        _set_site(site, step="health check")
        ok = False
        for _ in range(60):
            rc, o, _ = _compose(site, ["exec", "-T", "backend", "python", "-c",
                                       "import urllib.request as u; print(u.urlopen(u.Request('http://frontend:8080/api/method/ping', "
                                       "headers={'Host': '%s'}), timeout=10).read().decode())" % site], READ_TIMEOUT)
            if rc == 0 and b"pong" in o:
                ok = True
                break
            time.sleep(3)
        if not ok:
            raise Refused("health", EX_INTERNAL, "the site does not answer /api/method/ping")
        # Frappe creates a site with its scheduler OFF: without this, queued e-mails, auto-repeat and every scheduled job
        # never run (found in 1.0.0 testing; sites created before can use "Scheduler On")
        _set_site(site, step="enable the scheduler")
        if _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", d + "/compose.yaml", "--project-directory", d, "exec", "-T", "backend",
                             "python", "-m", "frappe.utils.bench_helper", "frappe", "--site", site, "enable-scheduler"], DOCKER_ENV, 300) != 0:
            raise Refused("create", EX_INTERNAL, "the site was created but its scheduler could not be enabled")
        _set_site(site, state="ready", step="done", message="", createdIn=round(time.time() - t0), finishedAt=_now_iso())
        log.write("DONE %s in %ss — open it with Open Site (SSH tunnel to 127.0.0.1:%s)\n" % (site, round(time.time() - t0), doc["port"]))
        return 0
    except _Cancelled:
        _set_site(site, state="failed", step="cancelled", message="creation cancelled", finishedAt=_now_iso())
        log.write("CANCELLED\n")
        return 0
    except Refused as e:
        _set_site(site, state="failed", message=e.message, finishedAt=_now_iso())
        log.write("FAILED: %s\n" % e.message)
        raise
    finally:
        _rm(setup)
        _rm(d + "/secrets/setup-admin.json")
        log.close()


def _site_ready(site):
    doc = _site(site)
    if not doc:
        raise Refused("not-found", EX_POLICY, "no site " + site)
    if doc.get("state") in (("creating",) + JOB_STATES) and _unit_running(_site_unit(site)):
        raise Refused("busy", EX_BUSY, "the site is busy (%s)" % doc.get("state"))
    return doc


def v_site_action(action):
    def handler(cfg, uid, pos, opts, audit):
        site = pos[0]
        doc = _site_ready(site)
        if doc.get("state") != "ready":
            raise Refused("policy", EX_POLICY, "the site is %s; %s needs a ready site" % (doc.get("state"), action))
        audit.set(site=site)
        if doc["mode"] == "economy" and action != "stop":
            docker(["start", SHARED_DB], CHANGE_TIMEOUT)
        rc, o, e = _compose(site, [action], 300)
        sys.stdout.write((o + e).decode("utf-8", "replace")[-2000:])
        out({"ok": rc == 0, "site": site, "action": action})
        return 0 if rc == 0 else EX_INTERNAL
    return handler


def _site_config(site):
    """The site's own site_config.json, read from its volume by a throw-away container (works when the site is stopped)."""
    rc, o, _ = _compose(site, ["run", "--rm", "--no-deps", "-T", "--entrypoint", "cat", "backend", "%s/sites/%s/site_config.json" % (BENCH, site)], 300)
    try:
        return json.loads(o.decode()) if rc == 0 else {}
    except ValueError:
        return {}


def v_site_remove(cfg, uid, pos, opts, audit):
    """A ready site: backup first (kept in /var/lib/baron/backups/<slug>/), then containers and network are removed; the
    data volumes are kept. --delete-data also removes the volumes and the site's database and database user (also for a
    site removed earlier with its data kept, or one whose creation failed)."""
    site = pos[0]
    delete = bool(opts.get("--delete-data"))
    audit.set(site=site, deleteData=delete)
    with _Lock(SITES_ROOT + "/.lock"):
        doc = _site(site)
        if not doc:
            raise Refused("not-found", EX_POLICY, "no site " + site)
        if doc.get("state") == "removed" and not delete:
            raise Refused("policy", EX_POLICY, "the site was already removed (data kept); use --delete-data to delete its data")
        if _unit_running(_site_unit(site)):
            subprocess.run([SYSTEMCTL, "stop", _site_unit(site) + ".service"], stdin=subprocess.DEVNULL, capture_output=True, timeout=120, close_fds=True)
            doc = _site(site)
        if not os.path.exists(_site_dir(site) + "/compose.yaml"):  # failed before anything was started: only the record exists
            _release(site)
            _rm(_site_dir(site))
            out({"ok": True, "site": site, "backup": None, "dataDeleted": True})
            return 0
        backup = None
        drill = _is_drill(site)  # Phase 9: a restore-drill site is thrown away completely (no backup of it, never offsite)
        if doc.get("state") == "ready" and not drill:
            os.makedirs("%s/%s" % (SITE_BACKUPS, doc["slug"]), mode=0o700, exist_ok=True)
            with open(_site_dir(site) + "/backup.log", "a") as blog:
                try:
                    backup = _backup_site(doc, "pre-remove", blog)
                except Refused as e:
                    raise Refused("backup", EX_INTERNAL, "the backup before removal failed; nothing was removed: " + e.message)
                _offsite_after_backup(doc, os.path.basename(backup), blog)  # Phase 9: best effort, never blocks the removal
        _unschedule(doc)
        if doc.get("domain"):
            _drop_domain(doc)
            doc = _set_site(site, domain=None)
        site_cfg = _site_config(site) if delete and doc["mode"] == "economy" and not doc.get("dbName") else {}
        if doc["mode"] == "economy":
            docker(["network", "disconnect", "-f", doc["project"] + "_site", SHARED_DB], CHANGE_TIMEOUT)
            name = site_cfg.get("db_name") or doc.get("dbName")
            user = site_cfg.get("db_user") or name
            if delete and re.fullmatch(r"_[0-9a-f]{16}", str(name)) and re.fullmatch(r"_[0-9a-f]{16}", str(user)) and _shared_db_exists():
                env = dict(DOCKER_ENV, MYSQL_PWD=open(MARIADB_DIR + "/secrets/root_password").read().strip())
                rc, o, e = docker(["exec", "-e", "MYSQL_PWD", SHARED_DB, "mariadb", "-uroot", "-e",
                                   "DROP DATABASE IF EXISTS `%s`; DROP USER IF EXISTS '%s'@'%%';" % (name, user)], CHANGE_TIMEOUT, env=env)
                if rc != 0:
                    raise Refused("db", EX_INTERNAL, "could not drop the site database: " + (o + e).decode("utf-8", "replace")[-200:])
        rc, o, e = _compose(site, ["down", "--remove-orphans"] + (["-v"] if delete else []), 600)
        if rc != 0:
            raise Refused("compose", EX_INTERNAL, "could not remove the site containers: " + (o + e).decode("utf-8", "replace")[-300:])
        _release(site)
        if delete:
            _rm(_site_dir(site))
            if drill:
                _rm("%s/%s" % (SITE_BACKUPS, doc["slug"]))
        else:
            _set_site(site, state="removed", step="removed", message="containers removed; data volumes kept", removedAt=_now_iso())
    out({"ok": True, "site": site, "backup": backup, "dataDeleted": delete})


# ---------------------------------------------------------------- Phase 5: domains and HTTPS (Caddy)
# One Caddy container per server ("baron-proxy") is the only thing publishing 80/443. It joins a site's network only
# while that site has a domain and proxies to the site's own frontend container. Every Caddy file is rendered here.
PROXY_DIR = ROOT + "/var/lib/baron/proxy"
PROXY = "baron-proxy"
CADDY_IMAGE = "caddy:2.10-alpine"

RE.update({
    "tls": re.compile(r"auto|internal"),
    "email": re.compile(r"(?=.{3,254}$)[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"),
})

VERBS.update({
    "proxy-status": ("read", [], {}),
    "site-domain": ("change", ["site", "tls", "registry"], {"--www": None, "--email": "email"}),
    "site-domain-remove": ("change", ["site"], {}),
})

PROXY_COMPOSE = r'''# Rendered by baron-helper — the server's reverse proxy for site domains (Phase 5). Do not edit.
name: baron-proxy
services:
  caddy:
    image: {caddy}
    container_name: baron-proxy
    restart: unless-stopped
    ports: ["80:80", "443:443"]
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    security_opt: ["no-new-privileges:true"]
    volumes:
      - ./caddy:/etc/caddy:ro
      - data:/data
      - config:/config
    mem_limit: 256m
    labels:
      com.baronsystems.managed: "true"
      com.baronsystems.role: "proxy"
volumes:
  data: {{labels: {{com.baronsystems.managed: "true"}}}}
  config: {{labels: {{com.baronsystems.managed: "true"}}}}
'''

CADDY_MAIN = '''# Rendered by baron-helper — do not edit. One file per site domain in sites/.
{{
{email}}}
import /etc/caddy/sites/*.caddy
'''

CADDY_SITE = '''# Rendered by baron-helper for {site} — do not edit.
{site} {{
{tls}  encode zstd gzip
  reverse_proxy {upstream}:8080
}}
{www}'''

CADDY_WWW = '''www.{site} {{
{tls}  redir https://{site}{{uri}} permanent
}}
'''


def _proxy_exists():
    return docker(["container", "inspect", PROXY], READ_TIMEOUT)[0] == 0


def _ports_busy():
    """Ports 80/443 taken by something other than the Baron proxy (nginx, Apache, another container…)."""
    if ROOT:
        return json.loads(os.environ.get("BARON_HELPER_TEST_BUSY_PORTS", "[]"))
    busy = []
    for port in (80, 443):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", port))
        except OSError:
            p = subprocess.run(["/usr/bin/ss", "-ltnpH", "sport = :%d" % port], capture_output=True, timeout=10, close_fds=True)
            who = re.findall(r'users:\(\("([^"]+)"', p.stdout.decode())
            busy.append({"port": port, "by": sorted(set(who)) or ["unknown"]})
        finally:
            s.close()
    return busy


def _ufw():
    """→ None (no ufw / inactive) or {"active": True, "allows80", "allows443"} — reported, never changed."""
    if ROOT or not os.path.exists("/usr/sbin/ufw"):
        return None
    p = subprocess.run(["/usr/sbin/ufw", "status"], capture_output=True, timeout=20, close_fds=True)
    text = p.stdout.decode()
    if "Status: active" not in text:
        return None
    allows = lambda port: bool(re.search(r"^(%d(/tcp)?|80,443/tcp|Nginx Full|Apache Full|WWW Full)\s+ALLOW" % port, text, re.M))
    return {"active": True, "allows80": allows(80), "allows443": allows(443)}


def _caddy(args, timeout=60):
    return docker(["exec", PROXY, "caddy"] + args, timeout)


def _ensure_proxy(registry, email, log):
    os.makedirs(PROXY_DIR + "/caddy/sites", mode=0o755, exist_ok=True)
    os.chmod(PROXY_DIR, 0o755)
    main = CADDY_MAIN.format(email=("  email %s\n" % email) if email else "")
    with open(PROXY_DIR + "/caddy/Caddyfile", "w") as f:
        f.write(main)
    if _proxy_exists():
        docker(["start", PROXY], CHANGE_TIMEOUT)
        return
    busy = _ports_busy()
    if busy:
        raise Refused("ports", EX_POLICY, "ports needed for HTTPS are in use: %s. Baron never stops other services; free the ports "
                      "(or move that service) and try again" % "; ".join("%d by %s" % (b["port"], ", ".join(b["by"])) for b in busy))
    _write_once(PROXY_DIR + "/compose.yaml", lambda: PROXY_COMPOSE.format(caddy=_pin(registry, CADDY_IMAGE, log)))
    rc, o, e = docker(["compose", "-p", "baron-proxy", "-f", PROXY_DIR + "/compose.yaml", "--project-directory", PROXY_DIR, "up", "-d"], 600)
    if rc != 0:
        raise Refused("proxy", EX_INTERNAL, "could not start the proxy: " + (o + e).decode("utf-8", "replace")[-300:])
    for _ in range(30):
        if _caddy(["version"])[0] == 0:
            return
        time.sleep(1)
    raise Refused("proxy", EX_INTERNAL, "the proxy did not start")


def _reload_proxy():
    rc, o, e = _caddy(["validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"])
    if rc != 0:
        return "invalid configuration: " + (o + e).decode("utf-8", "replace").strip()[-300:]
    rc, o, e = _caddy(["reload", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"])
    return None if rc == 0 else "reload failed: " + (o + e).decode("utf-8", "replace").strip()[-300:]


def _set_host_name(doc, value):
    return _compose(doc["site"], ["exec", "-T", "backend", "python", "-m", "frappe.utils.bench_helper", "frappe", "--site", doc["site"],
                                  "set-config", "host_name", value], 120)


def _rewrite_nginx(doc):
    """Sites created before Phase 5 get the current nginx configuration (forwarded scheme), then the frontend reloads it."""
    with open(_site_dir(doc["site"]) + "/nginx.conf", "w") as f:
        f.write(NGINX_CONF.format(site=doc["site"], bench=BENCH))
    _compose(doc["site"], ["exec", "-T", "frontend", "nginx", "-e", "/dev/stderr", "-c", "/etc/baron/nginx.conf", "-s", "reload"], 60)


def v_site_domain(cfg, uid, pos, opts, audit):
    site, tls, registry = pos
    www, email = bool(opts.get("--www")), opts.get("--email")
    audit.set(site=site, tls=tls, www=www)
    problem = registry_host_problem(registry)
    if problem:
        raise Refused("policy", EX_POLICY, "image registry: " + problem)
    with _Lock(SITES_ROOT + "/.lock"):
        doc = _site_ready(site)
        if doc.get("state") != "ready":
            raise Refused("policy", EX_POLICY, "the site is %s; a domain needs a ready site" % doc.get("state"))
        os.makedirs(PROXY_DIR, mode=0o755, exist_ok=True)
        log = os.fdopen(os.open(PROXY_DIR + "/proxy.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600), "a", buffering=1)
        try:
            _ensure_proxy(registry, email, log)
        finally:
            log.close()
        rc, o, e = docker(["network", "connect", doc["project"] + "_site", PROXY], CHANGE_TIMEOUT)
        if rc != 0 and b"already exists" not in o + e:
            raise Refused("network", EX_INTERNAL, "could not connect the proxy to the site network")
        path = "%s/caddy/sites/%s.caddy" % (PROXY_DIR, _slug(site))
        old = open(path).read() if os.path.exists(path) else None
        t = "  tls internal\n" if tls == "internal" else ""
        with open(path, "w") as f:
            f.write(CADDY_SITE.format(site=site, tls=t, upstream=doc["project"] + "-frontend-1",
                                      www=CADDY_WWW.format(site=site, tls=t) if www else ""))
        os.chmod(path, 0o644)
        err = _reload_proxy()
        if err:
            if old is None:
                os.unlink(path)
            else:
                with open(path, "w") as f:
                    f.write(old)
            _reload_proxy()
            raise Refused("proxy", EX_INTERNAL, "the proxy refused the new configuration (previous one kept): " + err)
        _rewrite_nginx(doc)
        rc, o, e = _set_host_name(doc, "https://" + site)
        if rc != 0:
            raise Refused("site", EX_INTERNAL, "domain active, but host_name could not be set: " + (o + e).decode("utf-8", "replace")[-200:])
        _set_site(site, domain={"name": site, "www": www, "tls": tls, "since": _now_iso()})
    out({"ok": True, "site": site, "domain": site, "www": www, "tls": tls, "url": "https://" + site})


def _drop_domain(doc):
    if (doc.get("domain") or {}).get("via") == "tunnel":
        docker(["network", "disconnect", "-f", doc["project"] + "_site", "baron-tunnel"], CHANGE_TIMEOUT)
        return
    path = "%s/caddy/sites/%s.caddy" % (PROXY_DIR, doc["slug"])
    if os.path.exists(path):
        os.unlink(path)
    if _proxy_exists():
        _reload_proxy()
        docker(["network", "disconnect", "-f", doc["project"] + "_site", PROXY], CHANGE_TIMEOUT)


def v_site_domain_remove(cfg, uid, pos, opts, audit):
    site = pos[0]
    audit.set(site=site)
    with _Lock(SITES_ROOT + "/.lock"):
        doc = _site_ready(site)
        if not doc.get("domain"):
            raise Refused("policy", EX_POLICY, "the site has no domain")
        _drop_domain(doc)
        if doc.get("state") == "ready":
            _set_host_name(doc, "")
        _set_site(site, domain=None)
    out({"ok": True, "site": site, "domain": None})


def _certificate(name):
    """The certificate the proxy actually serves for a name (issuer, expiry) — read with openssl on the server."""
    if ROOT:
        return {"name": name, "issuer": "test", "notAfter": "2027-01-01T00:00:00Z"}
    p = subprocess.run(["/usr/bin/openssl", "s_client", "-connect", "127.0.0.1:443", "-servername", name], input=b"",
                       capture_output=True, timeout=20, close_fds=True)
    q = subprocess.run(["/usr/bin/openssl", "x509", "-noout", "-issuer", "-enddate"], input=p.stdout, capture_output=True, timeout=20, close_fds=True)
    text = q.stdout.decode("utf-8", "replace")
    issuer = re.search(r"^issuer=(.*)$", text, re.M)
    end = re.search(r"^notAfter=(.*)$", text, re.M)
    return {"name": name, "issuer": issuer.group(1).strip() if issuer else None, "notAfter": end.group(1).strip() if end else None}


def v_proxy_status(cfg, uid, pos, opts, audit):
    running = False
    if _proxy_exists():
        rc, o, _ = docker(["container", "inspect", "--format", "{{.State.Running}}", PROXY], READ_TIMEOUT)
        running = o.decode().strip() == "true"
    domains = []
    if os.path.isdir(SITES_ROOT):
        for slug in sorted(os.listdir(SITES_ROOT)):
            doc = _read_json("%s/%s/site.json" % (SITES_ROOT, slug))
            if isinstance(doc, dict) and doc.get("domain"):
                d = dict(doc["domain"], site=doc["site"])
                if running and d.get("via") != "tunnel":
                    d["certificate"] = _certificate(doc["site"])
                domains.append(d)
    addrs = []
    if not ROOT:
        p = subprocess.run(["/usr/sbin/ip" if os.path.exists("/usr/sbin/ip") else "/usr/bin/ip", "-o", "addr", "show", "scope", "global"],
                           capture_output=True, timeout=10, close_fds=True)
        # the server's own interfaces only: Docker bridges (docker0, br-*, baron-build0, veth*) are not reachable from outside
        addrs = [a for dev, a in re.findall(r"^\d+:\s+(\S+)\s+inet6? ([0-9a-f.:]+)/", p.stdout.decode(), re.M)
                 if not re.match(r"(docker\d*|br-[0-9a-f]+|baron-build\d*|veth\w*)$", dev)]
        addrs.sort(key=lambda a: ":" in a)  # IPv4 first
    else:
        addrs = json.loads(os.environ.get("BARON_HELPER_TEST_OWN", "[]"))
    out({"ok": True, "proxy": {"exists": _proxy_exists(), "running": running}, "tunnel": {"exists": _tunnel_exists(), "running": _tunnel_running()},
         "portsBusy": [] if running else _ports_busy(),
         "ufw": _ufw(), "addresses": addrs, "domains": domains})


# ---------------------------------------------------------------- Phase 6: updates, rollback, size, unused images
# Update = pre-update backup → stop ALL app containers → migrate with the NEW image → refresh assets from it → swap →
# health check. A failed migrate leaves the site STOPPED ("update-failed"): the old code never runs on a half-migrated
# database. Rollback (explicit) restores the pre-update backup and the previous image. No root password ever enters a
# site container: the helper recreates the database and imports the dump with the site's own credentials.
APP_SERVICES = ["backend", "websocket", "worker", "scheduler", "frontend"]

VERBS.update({
    "site-update": ("change", ["site", "hash12"], {}),
    "site-rollback": ("destructive", ["site"], {}),
    "site-resize": ("change", ["site", "tier"], {}),
    "images-unused": ("read", [], {}),
})

VERSION_SCRIPT = r'''
import importlib, json
apps = [l.strip() for l in open("/home/frappe/frappe-bench/sites/apps.txt") if l.strip()]
print(json.dumps({a: str(getattr(importlib.import_module(a), "__version__", "0")) for a in apps}))
'''


def _image_versions(h):
    _image_apps(h)  # existence, label and template checks
    rc, o, _ = docker(["run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                       "--user", "1000:1000", "--entrypoint", "python", "baron/frappe:" + h, "-c", VERSION_SCRIPT], 120)
    try:
        v = json.loads(o.decode().strip().splitlines()[-1])
        return {str(k): str(x) for k, x in v.items()}
    except (ValueError, IndexError):
        raise Refused("policy", EX_POLICY, "could not read the application versions of baron/frappe:" + h)


def _vkey(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4]) or (0,)


def _site_db(doc):
    """(container, root password file) of the site's database server."""
    if doc["mode"] == "economy":
        return SHARED_DB, MARIADB_DIR + "/secrets/root_password"
    return doc["project"] + "-db-1", _site_dir(doc["site"]) + "/secrets/db_root_password"


def _volume_bytes(name):
    rc, o, _ = docker(["volume", "inspect", "--format", "{{.Mountpoint}}", name], READ_TIMEOUT)
    path = o.decode().strip()
    if rc != 0 or not path or ROOT:
        return 0
    p = subprocess.run(["/usr/bin/du", "-sb", path], capture_output=True, timeout=600, close_fds=True)
    try:
        return int(p.stdout.split()[0])
    except (IndexError, ValueError):
        return 0


def _db_bytes(doc, db_name):
    container, pwf = _site_db(doc)
    if ROOT or not db_name:
        return 0
    p = subprocess.run([DOCKER, "exec", "-i", "-e", "MYSQL_PWD", container, "mariadb", "-uroot", "-N"],
                       input=("SELECT COALESCE(SUM(data_length + index_length), 0) FROM information_schema.tables WHERE table_schema = '%s';" % db_name).encode(),
                       env=dict(DOCKER_ENV, MYSQL_PWD=open(pwf).read().strip()), capture_output=True, timeout=CHANGE_TIMEOUT, close_fds=True)
    try:
        return int(p.stdout.decode().split()[0])
    except (IndexError, ValueError):
        return 0


def _start_job(site, state, step, **kw):
    _set_site(site, state=state, step=step, message="", jobStartedAt=_now_iso(), **kw)
    if ROOT:
        p = subprocess.run([HELPER_PATH, "site-run", site], env=dict(os.environ), stdin=subprocess.DEVNULL, close_fds=True)
        return {"ok": p.returncode == 0, "site": site, "state": (_site(site) or {}).get("state")}
    cmd = [SYSTEMD_RUN, "--unit=" + _site_unit(site), "--description=Baron site %s (%s)" % (site, state), "--collect", "--quiet",
           "--property=KillMode=mixed", "--property=TimeoutStopSec=120", "--property=RuntimeMaxSec=14400",
           "--setenv=LC_ALL=C", "--", HELPER_PATH, "site-run", site]
    p = subprocess.run(cmd, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, close_fds=True)
    if p.returncode != 0:
        _set_site(site, state="ready" if state in ("updating", "restoring", "maintaining") else "update-failed", message="could not start the job unit")
        raise Refused("start-failed", EX_INTERNAL, "could not start the job unit")
    return {"ok": True, "site": site, "state": state, "unit": _site_unit(site)}


def v_site_update(cfg, uid, pos, opts, audit):
    site, h = pos
    audit.set(site=site, hash12=h)
    with _Lock(SITES_ROOT + "/.lock"):
        doc = _site_ready(site)
        if doc.get("state") not in ("ready", "update-failed"):
            raise Refused("policy", EX_POLICY, "the site is %s; only a ready site (or one whose update failed) can be updated" % doc.get("state"))
        if h == doc["hash12"]:
            raise Refused("policy", EX_POLICY, "the site already runs baron/frappe:" + h)
        new = _image_versions(h)
        installed = ["frappe"] + list(doc.get("apps") or [])
        missing = [a for a in installed if a not in new]
        if missing:
            raise Refused("policy", EX_POLICY, "baron/frappe:%s does not contain %s, which the site uses" % (h, ", ".join(missing)))
        old = _image_versions(doc["hash12"]) if doc.get("state") == "ready" else {}
        older = _version_problem(installed, old, new, bool(opts.get("--allow-version-label")))
        if older:
            raise Refused("policy", EX_POLICY, "this would be a downgrade (%s); Frappe cannot migrate backwards — use Rollback Update%s"
                          % (older, "" if opts.get("--allow-version-label") else "; for a version-number correction of frappe only, use the version-label override"))
        db_name = doc.get("dbName") or _site_config(site).get("db_name")
        need = 2 * (_volume_bytes(doc["project"] + "_sites") + _db_bytes(doc, db_name)) + 2 * 1024 ** 3
        free, _ = _disk_ok()
        if free < need:
            raise Refused("resources", EX_POLICY, "not enough free disk for the pre-update backup: %.1f GiB free, about %.1f GiB needed"
                          % (free / 1024 ** 3, need / 1024 ** 3))
        res = _start_job(site, "updating", "queued", target=h, fromVersions=old, toVersions=new, dbName=db_name)
    out(res)


def v_site_rollback(cfg, uid, pos, opts, audit):
    site = pos[0]
    audit.set(site=site)
    with _Lock(SITES_ROOT + "/.lock"):
        doc = _site_ready(site)
        prev = doc.get("previous") or {}
        if doc.get("state") not in ("ready", "update-failed") or not prev.get("backup") or not prev.get("hash12"):
            raise Refused("policy", EX_POLICY, "nothing to roll back: the site has no pre-update backup")
        if not os.path.isdir(prev["backup"]):
            raise Refused("policy", EX_POLICY, "the pre-update backup is missing on the server: " + prev["backup"])
        _image_apps(prev["hash12"])
        res = _start_job(site, "rolling-back", "queued")
    out(res)


def _refresh_assets(doc, h, log):
    """The sites volume hides the image's sites/assets: replace the volume's assets with the image's (old ones deleted)."""
    rc, o, e = docker(["run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "1000:1000",
                       "-v", doc["project"] + "_sites:/vol", "--entrypoint", "sh", "baron/frappe:" + h, "-c",
                       "rm -rf /vol/assets && cp -a %s/sites/assets /vol/assets && cp %s/sites/apps.txt /vol/apps.txt" % (BENCH, BENCH)], 900)
    if rc != 0:
        raise Refused("assets", EX_INTERNAL, "could not refresh the assets: " + (o + e).decode("utf-8", "replace")[-200:])
    log.write("assets refreshed from baron/frappe:%s\n" % h)


def _render_for(doc, h, redis=None, mariadb=None):
    d = dict(doc, hash12=h)
    imgs = doc.get("images") or {}
    return _render_site(d, redis or imgs.get("redis"), mariadb or imgs.get("mariadb"))


def _health(doc):
    for _ in range(60):
        rc, o, _ = _compose(doc["site"], ["exec", "-T", "backend", "python", "-c",
                                          "import urllib.request as u, urllib.error as e\n"
                                          "try: print(u.urlopen(u.Request('http://frontend:8080/api/method/ping', headers={'Host': '%s'}), timeout=10).read().decode())\n"
                                          "except e.HTTPError as x: print('HTTP%%d' %% x.code)" % doc["site"]], READ_TIMEOUT)
        if rc == 0 and b"pong" in o:
            return
        # Phase 9: in maintenance mode Frappe answers every request with 503 — it is up (the mode is the user's choice)
        if rc == 0 and b"HTTP503" in o and (_site(doc["site"]) or {}).get("maintenanceMode"):
            return
        time.sleep(3)
    raise Refused("health", EX_INTERNAL, "the site does not answer /api/method/ping")


def _update_run(site, doc, d, log):
    h, t0 = doc["target"], time.time()
    old_h = doc["hash12"]
    backup = None
    try:
        _set_site(site, step="pre-update backup")
        if doc["mode"] == "economy":
            docker(["start", SHARED_DB], CHANGE_TIMEOUT)
        _compose(site, ["up", "-d"], 600)
        backup = _backup_site(doc, "pre-update", log)
    except Refused as e:  # nothing changed yet: the site keeps running its current image
        _set_site(site, state="ready", step="done", message="update not started: " + e.message, target=None)
        log.write("UPDATE NOT STARTED: %s\n" % e.message)
        raise
    _set_site(site, previous={"hash12": old_h, "backup": backup, "at": _now_iso()})
    try:
        _set_site(site, step="stop the site (maintenance)")
        _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", d + "/compose.yaml", "--project-directory", d, "stop"] + APP_SERVICES, DOCKER_ENV, 600)
        nxt = d + "/compose.next.yaml"
        with open(nxt, "w") as f:
            f.write(_render_for(doc, h))
        _set_site(site, step="migrate (new image)")
        if _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", nxt, "--project-directory", d, "run", "--rm", "--no-deps", "-T", "backend",
                             "python", "-m", "frappe.utils.bench_helper", "frappe", "--site", site, "migrate"], DOCKER_ENV, 7200) != 0:
            raise Refused("migrate", EX_INTERNAL, "migrate failed with the new image (see the log); the site stays stopped — "
                                                  "use Rollback Update, or update again with a fixed image")
        _set_site(site, step="refresh assets")
        _refresh_assets(doc, h, log)
        _set_site(site, step="start the new version")
        os.rename(nxt, d + "/compose.yaml")
        with open(d + "/nginx.conf", "w") as f:
            f.write(NGINX_CONF.format(site=site, bench=BENCH))
        if _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", d + "/compose.yaml", "--project-directory", d, "up", "-d", "--remove-orphans"],
                       DOCKER_ENV, 600) != 0:
            raise Refused("compose", EX_INTERNAL, "could not start the new version")
        _set_site(site, step="health check", hash12=h, image="baron/frappe:" + h)
        _health(dict(doc, hash12=h))
        _set_site(site, state="ready", step="done", target=None, message="", updatedIn=round(time.time() - t0), finishedAt=_now_iso())
        log.write("UPDATED %s: baron/frappe:%s → baron/frappe:%s in %ss (pre-update backup %s)\n" % (site, old_h, h, round(time.time() - t0), backup))
        return 0
    except Refused as e:
        _set_site(site, state="update-failed", message=e.message, finishedAt=_now_iso())
        log.write("UPDATE FAILED: %s\n" % e.message)
        raise


def _rollback_run(site, doc, d, log):
    prev, t0 = doc["previous"], time.time()
    h, backup = prev["hash12"], prev["backup"]
    try:
        _restore_into(doc, backup, h, log)
        _set_site(site, step="start the previous version")
        _refresh_assets(doc, h, log)
        with open(d + "/compose.yaml", "w") as f:
            f.write(_render_for(doc, h))
        if _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", d + "/compose.yaml", "--project-directory", d, "up", "-d", "--remove-orphans"],
                       DOCKER_ENV, 600) != 0:
            raise Refused("compose", EX_INTERNAL, "could not start the previous version")
        _set_site(site, step="health check", hash12=h, image="baron/frappe:" + h)
        _health(dict(doc, hash12=h))
        _set_site(site, state="ready", step="done", message="rolled back to baron/frappe:%s from %s" % (h, os.path.basename(backup)),
                  previous=None, target=None, rolledBackAt=_now_iso())
        log.write("ROLLED BACK %s to baron/frappe:%s in %ss\n" % (site, h, round(time.time() - t0)))
        return 0
    except Refused as e:
        _set_site(site, state="update-failed", message="rollback failed: " + e.message, finishedAt=_now_iso())
        log.write("ROLLBACK FAILED: %s\n" % e.message)
        raise


def v_site_resize(cfg, uid, pos, opts, audit):
    site, tier = pos
    audit.set(site=site, tier=tier)
    with _Lock(SITES_ROOT + "/.lock"):
        doc = _site_ready(site)
        if doc.get("state") != "ready":
            raise Refused("policy", EX_POLICY, "the site is %s; only a ready site can change size" % doc.get("state"))
        if tier == doc["tier"]:
            raise Refused("policy", EX_POLICY, "the site is already %s" % tier)
        _, avail = _disk_ok()
        grow = _site_estimate(doc["mode"], tier) - _site_estimate(doc["mode"], doc["tier"])
        if grow > 0 and avail and avail < grow + SITE_RESERVE:
            raise Refused("resources", EX_POLICY, "not enough available memory for %s: %d MiB available, about %d MiB more needed"
                          % (tier, avail // 1024 ** 2, (grow + SITE_RESERVE) // 1024 ** 2))
        d = _site_dir(site)
        with open(d + "/compose.yaml", "w") as f:
            f.write(_render_for(dict(doc, tier=tier), doc["hash12"]))
        rc, o, e = _compose(site, ["up", "-d", "--remove-orphans"], 600)
        if rc != 0:
            with open(d + "/compose.yaml", "w") as f:
                f.write(_render_for(doc, doc["hash12"]))
            _compose(site, ["up", "-d", "--remove-orphans"], 600)
            raise Refused("compose", EX_INTERNAL, "could not apply the new size (previous size restored): " + (o + e).decode("utf-8", "replace")[-200:])
        _set_site(site, tier=tier)
        _health(doc)
    out({"ok": True, "site": site, "tier": tier})


def _protected_images():
    """baron/frappe tags a site runs, targets, or needs for a rollback — never offered for removal."""
    keep = set()
    if os.path.isdir(SITES_ROOT):
        for slug in os.listdir(SITES_ROOT):
            doc = _read_json("%s/%s/site.json" % (SITES_ROOT, slug))
            if isinstance(doc, dict) and doc.get("state") != "removed":
                keep.update(x for x in (doc.get("hash12"), doc.get("target"), (doc.get("previous") or {}).get("hash12")) if x)
            elif isinstance(doc, dict):
                keep.add(doc.get("hash12"))  # data kept: its image too
    return keep


def _latest_builds():
    """hash12 of the latest revision of every saved profile (just built; kept for new sites)."""
    out_ = set()
    if os.path.isdir(PROFILES_DIR):
        for pid in os.listdir(PROFILES_DIR):
            revs = sorted((int(m.group(1)) for m in (re.fullmatch(r"rev-(\d+)\.json", f) for f in os.listdir(PROFILES_DIR + "/" + pid)) if m), reverse=True)
            if revs:
                r = _read_json("%s/%s/rev-%d.json" % (PROFILES_DIR, pid, revs[0]))
                if isinstance(r, dict) and isinstance(r.get("hash"), str):
                    out_.add(r["hash"][:12])
    return out_


def v_images_unused(cfg, uid, pos, opts, audit):
    rc, o, _ = docker(["image", "ls", "--no-trunc", "--format", "{{json .}}", "baron/frappe"], READ_TIMEOUT)
    keep, latest = _protected_images(), _latest_builds()
    images = []
    for line in o.decode().splitlines():
        try:
            i = json.loads(line)
        except ValueError:
            continue
        tag = i.get("Tag", "")
        images.append({"id": i.get("ID"), "tag": tag, "size": i.get("Size"), "created": i.get("CreatedSince"),
                       "usedBySite": tag in keep, "latestBuild": tag in latest, "removable": tag not in keep and tag not in latest})
    out({"ok": True, "images": images})


# ---------------------------------------------------------------- Phase 7: backups and restore
# Every backup = one directory /var/lib/baron/backups/<slug>/<UTC>-<kind>/ with Frappe's own files and a manifest
# (sha256 + size of every file, image, app versions). Scheduled backups run from a systemd timer on the server and are
# the only ones retention deletes. Restore = pre-restore backup → stop → database recreated by the helper + dump imported
# with the SITE's credentials → files → migrate with the site's current image → start. No root password in a container.
UPLOADS = ROOT + "/var/lib/baron/uploads"
UNIT_DIR = ROOT + "/etc/systemd/system"
BACKUP_KINDS = ("manual", "scheduled", "pre-update", "pre-remove", "pre-restore", "uploaded", "pre-maint")

RE.update({
    "backup": re.compile(r"[0-9]{8}-[0-9]{6}-(manual|scheduled|pre-update|pre-remove|pre-restore|uploaded|pre-maint)"),
    "bfile": re.compile(r"[0-9]{8}_[0-9]{6}-[a-z0-9_-]{1,80}-(database\.sql\.gz|files\.tar|private-files\.tar|site_config_backup\.json)|manifest\.json"),
    "upload": re.compile(r"[0-9a-f]{16}"),
    "chunk": re.compile(r"[0-9]{1,6}"),
    "hour": re.compile(r"[01][0-9]|2[0-3]|off"),
    "keep": re.compile(r"[0-9]{1,3}"),
    "bkind": re.compile(r"manual|scheduled"),
})

VERBS.update({
    "backup-list": ("read", ["site"], {}),
    "backup-now": ("change", ["site"], {}),
    "backup-run": ("internal", ["site", "bkind"], {}),
    "backup-schedule": ("change", ["site", "hour", "keep", "keep"], {}),
    "backup-verify": ("read", ["site", "backup"], {}),
    "backup-read": ("read", ["site", "backup", "bfile"], {}),
    "backup-upload": ("change", ["site", "upload", "bfile", "chunk"], {}),  # stdin: base64 of the chunk
    "backup-upload-finish": ("change", ["site", "upload"], {}),
    "site-restore": ("destructive", ["site", "backup"], {"--allow-version-label": None}),
    "backup-delete": ("destructive", ["site", "backup"], {}),
})
VERBS["site-update"] = ("change", ["site", "hash12"], {"--allow-version-label": None})


def _backup_dir(doc, bid):
    return "%s/%s/%s" % (SITE_BACKUPS, doc["slug"], bid)


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_manifest(dest, doc, kind, versions=None):
    files = [{"name": f, "size": os.path.getsize(dest + "/" + f), "sha256": _sha256(dest + "/" + f)}
             for f in sorted(os.listdir(dest)) if f != "manifest.json" and not f.startswith(".")]
    if versions is None:
        try:
            versions = _image_versions(doc["hash12"])
        except Refused:
            versions = {}
    installed = ["frappe"] + list(doc.get("apps") or [])
    man = {"schema": 1, "site": doc["site"], "kind": kind, "createdAt": _now_iso(), "image": doc["hash12"],
           "versions": {a: v for a, v in versions.items() if a in installed}, "installedApps": installed,
           "mode": doc["mode"], "helper": VERSION, "files": files}
    # Phase 9: the profile revision the image was built from (repositories, branches, commits — no secrets), so the site
    # can be rebuilt on a NEW server from an offsite backup alone
    bm = _read_json(_build_dir(doc["hash12"]) + "/manifest.json") or {}
    prof = bm.get("profile") or {}
    if RE["profile"].fullmatch(str(prof.get("id", ""))) and str(prof.get("revision", "")).isdigit():
        man["profile"] = prof
        # a copied image (Phase 10) brings its revision in its build manifest when the profile is not saved here
        rev = _read_json("%s/%s/rev-%s.json" % (PROFILES_DIR, prof["id"], prof["revision"])) or bm.get("profileRevision")
        if isinstance(rev, dict) and rev.get("hash") == prof.get("hash"):
            man["profileRevision"] = rev
    _write_json(dest + "/manifest.json", man, 0o600)
    return man


def _backup_site(doc, kind, log):
    """frappe backup --with-files (running site: exec; stopped: a throw-away container), copied off the site's volume to
    /var/lib/baron/backups/<slug>/<UTC>-<kind>/ with a manifest; the copy inside the site is then deleted (no double space)."""
    site, proj = doc["site"], doc["project"]
    rc, o, _ = _compose(site, ["ps", "-q", "--status", "running", "backend"], READ_TIMEOUT)
    running = rc == 0 and o.strip()
    if doc["mode"] == "economy":
        docker(["start", SHARED_DB], CHANGE_TIMEOUT)
    else:
        _compose(site, ["up", "-d", "db"], 300)
    cmd = ["python", "-m", "frappe.utils.bench_helper", "frappe", "--site", site, "backup", "--with-files"]
    rc, o, e = _compose(site, (["exec", "-T", "backend"] if running else ["run", "--rm", "--no-deps", "-T", "backend"]) + cmd, 3600)
    log.write((o + e).decode("utf-8", "replace")[-1500:] + "\n")
    if rc != 0:
        raise Refused("backup", EX_INTERNAL, "backup failed: " + (o + e).decode("utf-8", "replace").strip()[-200:])
    dest = "%s/%s/%s-%s" % (SITE_BACKUPS, doc["slug"], time.strftime("%Y%m%d-%H%M%S", time.gmtime()), kind)
    os.makedirs(dest, mode=0o700)
    tmp = dest + "/.all"
    os.makedirs(tmp, mode=0o700)
    src = "%s/sites/%s/private/backups" % (BENCH, site)
    tar = subprocess.Popen([DOCKER, "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "1000:1000",
                            "-v", proj + "_sites:" + BENCH + "/sites", "--entrypoint", "tar", doc["image"], "-C", src, "-cf", "-", "."],
                           env=DOCKER_ENV, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
    x = subprocess.run(["/bin/tar", "-x", "-C", tmp, "--no-same-owner", "--no-same-permissions"], stdin=tar.stdout, capture_output=True, timeout=3600, close_fds=True)
    tar.wait()
    files = sorted(f for f in os.listdir(tmp) if RE["bfile"].fullmatch(f))
    stamps = sorted({f.split("-", 1)[0] for f in files if f.endswith("-database.sql.gz")})
    if tar.returncode != 0 or x.returncode != 0 or not stamps:
        _rm(dest)
        raise Refused("backup", EX_INTERNAL, "could not copy the backup off the site")
    newest = [f for f in files if f.startswith(stamps[-1] + "-")]
    for f in newest:
        os.rename(tmp + "/" + f, dest + "/" + f)
    _rm(tmp)
    for f in os.listdir(dest):
        os.chmod(dest + "/" + f, 0o600)
    docker(["run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "1000:1000",
            "-v", proj + "_sites:" + BENCH + "/sites", "--entrypoint", "sh", doc["image"], "-c", "rm -f %s/%s-*" % (src, stamps[-1])], 300)
    man = _write_manifest(dest, doc, kind)
    log.write("backup → %s (%s; %d MiB)\n" % (dest, ", ".join(f["name"] for f in man["files"]), sum(f["size"] for f in man["files"]) // 1024 ** 2))
    return dest


def _list_backups(doc):
    base = "%s/%s" % (SITE_BACKUPS, doc["slug"])
    out_ = []
    if os.path.isdir(base):
        for bid in sorted(os.listdir(base), reverse=True):
            if not RE["backup"].fullmatch(bid):
                continue
            man = _read_json("%s/%s/manifest.json" % (base, bid)) or {}
            files = man.get("files") or [{"name": f, "size": os.path.getsize("%s/%s/%s" % (base, bid, f))} for f in sorted(os.listdir(base + "/" + bid))]
            out_.append({"id": bid, "kind": bid.split("-", 2)[2], "createdAt": man.get("createdAt"), "image": man.get("image"),
                         "versions": man.get("versions"), "size": sum(f.get("size", 0) for f in files), "files": [f["name"] for f in files],
                         "manifest": bool(man)})
    return out_


def v_backup_list(cfg, uid, pos, opts, audit):
    doc = _site(pos[0])
    if not doc:
        raise Refused("not-found", EX_POLICY, "no site " + pos[0])
    out({"ok": True, "site": doc["site"], "schedule": doc.get("backupSchedule"), "backups": _list_backups(doc),
         "last": doc.get("lastBackup"), "lastError": doc.get("lastBackupError")})


def _backup_unit(doc):
    return "baron-site-%s-backup" % doc["slug"]


def v_backup_now(cfg, uid, pos, opts, audit):
    site = pos[0]
    audit.set(site=site)
    doc = _site_ready(site)
    if doc.get("state") != "ready":
        raise Refused("policy", EX_POLICY, "the site is %s; a backup needs a ready site" % doc.get("state"))
    if ROOT:
        p = subprocess.run([HELPER_PATH, "backup-run", site, "manual"], env=dict(os.environ), stdin=subprocess.DEVNULL, capture_output=True, close_fds=True)
        sys.stdout.write(p.stdout.decode())
        return p.returncode
    if _unit_running(_backup_unit(doc)):
        raise Refused("busy", EX_BUSY, "a backup of this site is already running")
    p = subprocess.run([SYSTEMD_RUN, "--unit=" + _backup_unit(doc) + "-now", "--description=Baron backup " + site, "--collect", "--quiet", "--wait",
                        "--property=RuntimeMaxSec=7200", "--setenv=LC_ALL=C", "--", HELPER_PATH, "backup-run", site, "manual"],
                       env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=7300, close_fds=True)
    last = _list_backups(_site(site))
    if p.returncode != 0 or not last:
        raise Refused("backup", EX_INTERNAL, "the backup failed (see the backup log)")
    out({"ok": True, "site": site, "backup": last[0]})


def _retention(doc, keep_daily, keep_weekly, log):
    """Delete old SCHEDULED backups only: keep the newest keep_daily, plus the newest of each of the last keep_weekly weeks."""
    sched = [b for b in _list_backups(doc) if b["kind"] == "scheduled"]  # newest first
    keep = {b["id"] for b in sched[:keep_daily]}
    weeks = []
    for b in sched:
        wk = time.strptime(b["id"][:8], "%Y%m%d")
        key = time.strftime("%G-%V", wk)
        if key not in [w for w, _ in weeks]:
            weeks.append((key, b["id"]))
    keep.update(bid for _, bid in weeks[:keep_weekly])
    for b in sched:
        if b["id"] not in keep:
            _rm(_backup_dir(doc, b["id"]))
            log.write("retention: deleted %s\n" % b["id"])


def v_backup_run(cfg, uid, pos, opts, audit):
    site, kind = pos
    if os.environ.get("SUDO_UID") is not None or (not ROOT and not os.environ.get("INVOCATION_ID")):
        raise Refused("caller", EX_POLICY, "backup-run is started by backup-now or the backup timer only")
    audit.set(site=site, kind=kind)
    doc = _site(site)
    if not doc or doc.get("state") != "ready":
        raise Refused("policy", EX_POLICY, "no ready site %s (nothing backed up)" % site)
    os.makedirs("%s/%s" % (SITE_BACKUPS, doc["slug"]), mode=0o700, exist_ok=True)
    log = os.fdopen(os.open(_site_dir(site) + "/backup.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640), "a", buffering=1,
                    encoding="utf-8", errors="replace")
    try:
        with _Lock("%s/%s/.lock" % (SITE_BACKUPS, doc["slug"])):
            log.write("\n===== %s backup %s — %s\n" % (kind, site, _now_iso()))
            free, _ = _disk_ok()
            if free < 2 * 1024 ** 3:
                raise Refused("resources", EX_POLICY, "not enough free disk for a backup: %.1f GiB free" % (free / 1024 ** 3))
            dest = _backup_site(doc, kind, log)
            if kind == "scheduled":
                s = doc.get("backupSchedule") or {}
                _retention(doc, int(s.get("keepDaily", 7)), int(s.get("keepWeekly", 4)), log)
            _set_site(site, lastBackup={"id": os.path.basename(dest), "at": _now_iso(), "kind": kind})
        _offsite_after_backup(_site(site), os.path.basename(dest), log)  # Phase 9: outside the lock; failures are recorded
        out({"ok": True, "site": site, "backup": os.path.basename(dest)})
        return 0
    except Refused as e:
        log.write("BACKUP FAILED: %s\n" % e.message)
        _set_site(site, lastBackupError={"at": _now_iso(), "message": e.message, "kind": kind})
        raise
    finally:
        log.close()


BACKUP_SERVICE = '''# Managed by Baron Server Manager — scheduled backup of {site}. Do not edit.
[Unit]
Description=Baron scheduled backup of {site}
After=docker.service

[Service]
Type=oneshot
ExecStart={helper} backup-run {site} scheduled
'''

BACKUP_TIMER = '''# Managed by Baron Server Manager — scheduled backup of {site}. Do not edit.
[Unit]
Description=Baron scheduled backup of {site} (daily {hour}:00)

[Timer]
OnCalendar=*-*-* {hour}:00:00
Persistent=true
RandomizedDelaySec=300

[Install]
WantedBy=timers.target
'''


def _systemctl(*a):
    if ROOT:
        return 0
    return subprocess.run([SYSTEMCTL] + list(a), stdin=subprocess.DEVNULL, capture_output=True, timeout=60, close_fds=True).returncode


def _unschedule(doc):
    unit = _backup_unit(doc)
    _systemctl("disable", "--now", unit + ".timer")
    for ext in (".timer", ".service"):
        try:
            os.unlink("%s/%s%s" % (UNIT_DIR, unit, ext))
        except FileNotFoundError:
            pass
    _systemctl("daemon-reload")


def v_backup_schedule(cfg, uid, pos, opts, audit):
    site, hour, keep_daily, keep_weekly = pos
    audit.set(site=site, hour=hour)
    with _Lock(SITES_ROOT + "/.lock"):
        doc = _site_ready(site)
        if doc.get("state") not in ("ready", "update-failed"):
            raise Refused("policy", EX_POLICY, "the site is %s" % doc.get("state"))
        if hour == "off":
            _unschedule(doc)
            _set_site(site, backupSchedule=None)
            out({"ok": True, "site": site, "schedule": None})
            return 0
        kd, kw = int(keep_daily), int(keep_weekly)
        if kd < 1 or kd > 365 or kw > 104:
            raise Refused("bad-argument", EX_USAGE, "keep 1–365 daily and 0–104 weekly backups")
        unit = _backup_unit(doc)
        os.makedirs(UNIT_DIR, exist_ok=True)
        for ext, text in ((".service", BACKUP_SERVICE), (".timer", BACKUP_TIMER)):
            path = "%s/%s%s" % (UNIT_DIR, unit, ext)
            with open(path + ".tmp", "w") as f:
                f.write(text.format(site=site, helper=HELPER_PATH, hour=hour))
            os.chmod(path + ".tmp", 0o644)
            os.rename(path + ".tmp", path)
        if _systemctl("daemon-reload") != 0 or _systemctl("enable", "--now", unit + ".timer") != 0:
            raise Refused("schedule", EX_INTERNAL, "could not enable the backup timer")
        sched = {"hour": hour, "keepDaily": kd, "keepWeekly": kw, "timer": unit + ".timer"}
        _set_site(site, backupSchedule=sched)
    out({"ok": True, "site": site, "schedule": sched})


def _verify(dest):
    """→ list of problems (empty = intact): manifest checksums and sizes, gzip test, tar listing."""
    man = _read_json(dest + "/manifest.json")
    if not isinstance(man, dict) or not isinstance(man.get("files"), list):
        return ["no manifest (a backup made before Baron 0.10)"]
    problems = []
    for f in man["files"]:
        name = str(f.get("name", ""))
        path = dest + "/" + name
        if not RE["bfile"].fullmatch(name) or not os.path.isfile(path):
            problems.append("%s: missing" % name)
            continue
        if os.path.getsize(path) != f.get("size") or _sha256(path) != f.get("sha256"):
            problems.append("%s: checksum mismatch" % name)
            continue
        if name.endswith(".gz") and subprocess.run(["/bin/gzip", "-t", path], capture_output=True, timeout=3600).returncode != 0:
            problems.append("%s: not a valid gzip file" % name)
        if name.endswith(".tar") and subprocess.run(["/bin/tar", "-tf", path], capture_output=True, timeout=3600).returncode != 0:
            problems.append("%s: not a valid tar file" % name)
    if not any(str(f.get("name", "")).endswith("-database.sql.gz") for f in man["files"]):
        problems.append("no database dump")
    return problems


def _backup_ready(site, bid):
    doc = _site(site)
    if not doc:
        raise Refused("not-found", EX_POLICY, "no site " + site)
    dest = _backup_dir(doc, bid)
    if not os.path.isdir(dest):
        raise Refused("not-found", EX_POLICY, "no backup %s of %s" % (bid, site))
    return doc, dest


def v_backup_verify(cfg, uid, pos, opts, audit):
    doc, dest = _backup_ready(*pos)
    problems = _verify(dest)
    out({"ok": True, "site": doc["site"], "backup": pos[1], "intact": not problems, "problems": problems})


def v_backup_read(cfg, uid, pos, opts, audit):
    """Stream one backup file as base64 lines (the extension decodes them line by line)."""
    doc, dest = _backup_ready(pos[0], pos[1])
    path = dest + "/" + pos[2]
    if not os.path.isfile(path) or os.path.islink(path):
        raise Refused("not-found", EX_POLICY, "no file %s in %s" % (pos[2], pos[1]))
    import base64
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(3 * 65536), b""):
            sys.stdout.write(base64.b64encode(chunk).decode() + "\n")
    sys.stdout.flush()
    return 0


def v_backup_upload(cfg, uid, pos, opts, audit):
    """One chunk (base64 on stdin, ≤ 16 MiB) of one file of an upload; chunks must arrive in order."""
    import base64
    site, up, name, chunk = pos
    doc = _site(site)
    if not doc:
        raise Refused("not-found", EX_POLICY, "no site " + site)
    d = "%s/%s/%s" % (UPLOADS, doc["slug"], up)
    base = os.path.dirname(d)
    if os.path.isdir(base):  # interrupted uploads are discarded after 24 hours
        for other in os.listdir(base):
            if other != up and time.time() - os.path.getmtime(base + "/" + other) > 24 * 3600:
                _rm(base + "/" + other)
    os.makedirs(d, mode=0o700, exist_ok=True)
    prog = _read_json(d + "/.progress") or {}
    if int(chunk) != prog.get(name, 0):
        raise Refused("bad-argument", EX_USAGE, "chunk %s of %s out of order (expected %d)" % (chunk, name, prog.get(name, 0)))
    data = b""
    while len(data) < 23 * 1024 * 1024:
        r, _, _ = select.select([0], [], [], 30.0)
        if not r:
            break
        c = os.read(0, 1 << 20)
        if not c:
            break
        data += c
    try:
        raw = base64.b64decode(data, validate=False)
    except ValueError:
        raise Refused("bad-argument", EX_USAGE, "chunk is not base64")
    total = sum(os.path.getsize(d + "/" + f) for f in os.listdir(d) if not f.startswith(".")) + len(raw)
    if total > 200 * 1024 ** 3:
        raise Refused("resources", EX_POLICY, "upload too large")
    with open(d + "/" + name, "ab") as f:
        f.write(raw)
    prog[name] = int(chunk) + 1
    _write_json(d + "/.progress", prog, 0o600)
    out({"ok": True, "file": name, "chunk": int(chunk), "bytes": len(raw)})


def v_backup_upload_finish(cfg, uid, pos, opts, audit):
    site, up = pos
    doc = _site(site)
    if not doc:
        raise Refused("not-found", EX_POLICY, "no site " + site)
    d = "%s/%s/%s" % (UPLOADS, doc["slug"], up)
    try:
        if not os.path.isdir(d):
            raise Refused("not-found", EX_POLICY, "no upload " + up)
        problems = _verify(d)
        names = {str(f.get("name")) for f in ((_read_json(d + "/manifest.json") or {}).get("files") or [])}
        extra = sorted(f for f in os.listdir(d) if not f.startswith(".") and f != "manifest.json" and f not in names)
        if extra:
            problems.append("files not in the manifest: " + ", ".join(extra))
        if problems:
            raise Refused("upload", EX_POLICY, "the uploaded backup is not intact: " + "; ".join(problems))
        dest = "%s/%s/%s-uploaded" % (SITE_BACKUPS, doc["slug"], time.strftime("%Y%m%d-%H%M%S", time.gmtime()))
        os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
        os.rename(d, dest)
        os.unlink(dest + "/.progress")
        man = _read_json(dest + "/manifest.json")
        man["uploadedAt"], man["kind"] = _now_iso(), "uploaded"
        _write_json(dest + "/manifest.json", man, 0o600)
        out({"ok": True, "site": site, "backup": os.path.basename(dest), "from": man.get("site")})
        return 0
    finally:
        _rm(d)


def v_backup_delete(cfg, uid, pos, opts, audit):
    site, bid = pos
    audit.set(site=site, backup=bid)
    doc, dest = _backup_ready(site, bid)
    if os.path.basename((doc.get("previous") or {}).get("backup") or "") == bid:
        raise Refused("policy", EX_POLICY, "this backup is needed for Rollback Update of %s; it can be deleted after the rollback or the next update" % site)
    if doc.get("restoreFrom") == bid and doc.get("state") == "restoring":
        raise Refused("busy", EX_BUSY, "this backup is being restored")
    _rm(dest)
    out({"ok": True, "site": site, "deleted": bid})


def _restore_into(doc, backup, h, log):
    """Stop the app containers, recreate the database (root, SQL on stdin) and import the dump with the SITE's own
    credentials (password through the environment), then replace public/private files (paths renamed to this site)."""
    site, d = doc["site"], _site_dir(doc["site"])
    files = sorted(os.listdir(backup))
    sql = [f for f in files if f.endswith("-database.sql.gz")]
    if not sql:
        raise Refused("restore", EX_INTERNAL, "the backup has no database dump")
    cfg_ = _site_config(site)
    db_name, db_user, db_pw = cfg_.get("db_name"), cfg_.get("db_user") or cfg_.get("db_name"), cfg_.get("db_password")
    if not (db_name and db_pw and re.fullmatch(r"_[0-9a-f]{16}", str(db_name)) and re.fullmatch(r"_[0-9a-f]{16}", str(db_user))):
        raise Refused("restore", EX_INTERNAL, "the site configuration has no usable database credentials")
    _set_site(site, step="stop the site")
    _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", d + "/compose.yaml", "--project-directory", d, "stop"] + APP_SERVICES, DOCKER_ENV, 600)
    if doc["mode"] == "economy":
        docker(["start", SHARED_DB], CHANGE_TIMEOUT)
    else:
        _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", d + "/compose.yaml", "--project-directory", d, "up", "-d", "db"], DOCKER_ENV, 600)
    container, pwf = _site_db(doc)
    _db_ready(container, log)
    _set_site(site, step="restore the database")
    _sql(container, open(pwf).read().strip(), "DROP DATABASE IF EXISTS `%s`;\nCREATE DATABASE `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"
                                             "GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%%';\nFLUSH PRIVILEGES;\n" % (db_name, db_name, db_name, db_user))
    with open(backup + "/" + sql[0], "rb") as dump:
        gz = subprocess.Popen(["/bin/gzip", "-dc"], stdin=dump, stdout=subprocess.PIPE, close_fds=True)
        imp = subprocess.run([DOCKER, "exec", "-i", "-e", "MYSQL_PWD", container, "mariadb", "-u" + db_user, db_name], stdin=gz.stdout,
                             env=dict(DOCKER_ENV, MYSQL_PWD=db_pw), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=7200, close_fds=True)
        gz.wait()
    if imp.returncode != 0 or gz.returncode != 0:
        raise Refused("restore", EX_INTERNAL, "database import failed: " + imp.stdout.decode("utf-8", "replace").strip()[-200:])
    log.write("database restored from %s\n" % sql[0])
    _set_site(site, step="restore the files")
    for kind, folder in (("private-files", "private/files"), ("files", "public/files")):
        tar = [f for f in files if f.endswith("-%s.tar" % kind) and (kind == "private-files" or not f.endswith("-private-files.tar"))]
        if not tar:
            continue
        with open(backup + "/" + tar[0], "rb") as tf:
            p = subprocess.run([DOCKER, "run", "--rm", "-i", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                                "--user", "1000:1000", "-v", doc["project"] + "_sites:/vol", "--entrypoint", "sh", "baron/frappe:" + h, "-c",
                                "rm -rf '/vol/%s/%s' && tar -x -C /vol --no-same-owner --transform 's,^\\(\\./\\)\\?[^/]*/,%s/,'" % (site, folder, site)],
                               stdin=tf, env=DOCKER_ENV, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=7200, close_fds=True)
        if p.returncode != 0:
            raise Refused("restore", EX_INTERNAL, "restoring %s failed: %s" % (folder, p.stdout.decode("utf-8", "replace").strip()[-200:]))
        log.write("%s restored from %s\n" % (folder, tar[0]))
    _restore_encryption_key(doc, backup, files, h, log)


FERNET_KEY = re.compile(r"[A-Za-z0-9_-]{43}=")
SET_KEY_SCRIPT = r'''import json, os, sys
p = "/vol/%s/site_config.json" % sys.argv[1]
c = json.load(open(p))
c["encryption_key"] = sys.stdin.read().strip()
t = p + ".baron-tmp"
with open(t, "w") as f:
    json.dump(c, f, indent=1)
os.chmod(t, os.stat(p).st_mode & 0o777)
os.replace(t, p)
'''


def _restore_encryption_key(doc, backup, files, h, log):
    """1.12.0: the restored data is encrypted with the key of the site that made the backup (another site, another
    server, or a plain Frappe backup). Its encryption_key — and nothing else from site_config_backup.json — becomes the
    site's, so saved passwords (email accounts, integrations) still decrypt. Sent on stdin, never logged."""
    site = doc["site"]
    sc = [f for f in files if f.endswith("-site_config_backup.json")]
    old = _read_json(backup + "/" + sc[0]) if sc else None
    key = str((old or {}).get("encryption_key") or "") if isinstance(old, dict) else ""
    if not FERNET_KEY.fullmatch(key):
        log.write("encryption key: none in the backup; the site keeps its own\n")
        return
    if _site_config(site).get("encryption_key") == key:
        log.write("encryption key: unchanged (same as the site's)\n")
        return
    p = subprocess.run([DOCKER, "run", "--rm", "-i", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                        "--user", "1000:1000", "-v", doc["project"] + "_sites:/vol", "--entrypoint", "python", "baron/frappe:" + h,
                        "-c", SET_KEY_SCRIPT, site], input=key.encode(), env=DOCKER_ENV, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=300, close_fds=True)
    if p.returncode != 0:
        raise Refused("restore", EX_INTERNAL, "could not set the encryption key from the backup: " + p.stdout.decode("utf-8", "replace").strip()[-200:])
    log.write("encryption key: taken from the backup (it was made by another site), so saved passwords still decrypt\n")


def _version_problem(installed, backup_versions, image_versions, allow_label):
    """None, or why the backup/image is from a NEWER code than the target. --allow-version-label lets frappe alone be
    'newer' (a version-number correction such as 16.23.0 → 16.19.0); never another app."""
    newer = [(a, backup_versions[a], image_versions[a]) for a in installed
             if a in backup_versions and a in image_versions and _vkey(backup_versions[a]) > _vkey(image_versions[a])]
    if not newer:
        return None
    if allow_label and all(a == "frappe" for a, _, _ in newer):
        return None
    return "; ".join("%s %s → %s" % x for x in newer)


def v_site_restore(cfg, uid, pos, opts, audit):
    site, bid = pos
    allow = bool(opts.get("--allow-version-label"))
    audit.set(site=site, backup=bid, allowVersionLabel=allow)
    with _Lock(SITES_ROOT + "/.lock"):
        doc = _site_ready(site)
        if doc.get("state") not in ("ready", "update-failed"):
            raise Refused("policy", EX_POLICY, "the site is %s" % doc.get("state"))
        doc, dest = _backup_ready(site, bid)
        problems = _verify(dest)
        if problems and problems != ["no manifest (a backup made before Baron 0.10)"]:
            raise Refused("policy", EX_POLICY, "the backup is not intact: " + "; ".join(problems))
        man = _read_json(dest + "/manifest.json") or {}
        foreign = sorted(set(man.get("installedApps") or []) - set(["frappe"] + list(doc.get("apps") or [])))  # since 1.7.1
        if foreign:
            raise Refused("policy", EX_POLICY, "the backup contains applications this site does not have (%s); restore it into a site with them"
                          % ", ".join(foreign))
        vp = _version_problem(["frappe"] + list(doc.get("apps") or []), man.get("versions") or {}, _image_versions(doc["hash12"]), allow)
        if vp:
            raise Refused("policy", EX_POLICY, "the backup comes from NEWER code than the site runs (%s): update the site first%s"
                          % (vp, "" if allow else "; for a version-number correction of frappe only, use the version-label override"))
        res = _start_job(site, "restoring", "queued", restoreFrom=bid)
    out(res)


def _restore_run(site, doc, d, log):
    bid, t0 = doc["restoreFrom"], time.time()
    try:
        _set_site(site, step="pre-restore backup")
        pre = _backup_site(doc, "pre-restore", log)
    except Refused as e:  # nothing changed yet
        _set_site(site, state="ready", step="done", message="restore not started: " + e.message, restoreFrom=None)
        log.write("RESTORE NOT STARTED: %s\n" % e.message)
        raise
    try:
        _restore_into(doc, _backup_dir(doc, bid), doc["hash12"], log)
        _set_site(site, step="migrate")
        if _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", d + "/compose.yaml", "--project-directory", d, "run", "--rm", "--no-deps", "-T",
                             "backend", "python", "-m", "frappe.utils.bench_helper", "frappe", "--site", site, "migrate"], DOCKER_ENV, 7200) != 0:
            raise Refused("migrate", EX_INTERNAL, "migrate after the restore failed (see the log); the site stays stopped — restore %s to go back"
                          % os.path.basename(pre))
        _set_site(site, step="start")
        if _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", d + "/compose.yaml", "--project-directory", d, "up", "-d", "--remove-orphans"],
                       DOCKER_ENV, 600) != 0:
            raise Refused("compose", EX_INTERNAL, "could not start the site")
        _health(doc)
        if doc.get("staging"):  # Phase 10: the restored database brought its scheduler setting back — never on a staging copy
            _staging_apply(site, log)
        _set_site(site, state="ready", step="done", message="restored from %s (previous state kept as %s)" % (bid, os.path.basename(pre)),
                  restoreFrom=None, restoredAt=_now_iso())
        log.write("RESTORED %s from %s in %ss (pre-restore backup %s)\n" % (site, bid, round(time.time() - t0), pre))
        return 0
    except Refused as e:
        _set_site(site, state="update-failed", message="restore failed: " + e.message, finishedAt=_now_iso())
        log.write("RESTORE FAILED: %s\n" % e.message)
        raise



# ---------------------------------------------------------------- Phase 8: monitoring and logs (read-only)
# One snapshot per call: host figures from /proc and statvfs, per-container state and `docker stats`, the sites' Baron
# state. Nothing runs permanently on the server; alerts are evaluated by the extension while it is connected.
PROC = ROOT + "/proc" if ROOT else "/proc"
APPLOG_MAX = 4 * 1024 * 1024

RE.update({
    "lines": re.compile(r"[1-9][0-9]{0,4}"),
    "service": re.compile(r"backend|websocket|worker|scheduler|frontend|redis-cache|redis-queue|db"),
    "applog": re.compile(r"(bench|site)/[a-z][a-z0-9_-]{0,60}\.log(\.[1-9])?"),
})

VERBS.update({
    "monitor": ("read", [], {"--certs": None}),
    "site-logs": ("read", ["site", "lines"], {"--service": "service", "--since": "since", "--follow": None}),
    "site-applog": ("read", ["site"], {"--file": "applog", "--lines": "lines"}),
})


def _cpu_sample():
    with open(PROC + "/stat") as f:
        lines = f.read().splitlines()
    v = [int(x) for x in lines[0].split()[1:9]]
    return sum(v), v[3] + v[4], sum(1 for l in lines if re.match(r"cpu\d+ ", l))


def _meminfo():
    m = {}
    with open(PROC + "/meminfo") as f:
        for line in f:
            k, _, rest = line.partition(":")
            try:
                m[k] = int(rest.split()[0]) * 1024
            except (IndexError, ValueError):
                pass
    return m


def _disk(path):
    try:
        st = os.statvfs(path)
    except OSError:
        return None
    total, free, avail = st.f_blocks * st.f_frsize, st.f_bfree * st.f_frsize, st.f_bavail * st.f_frsize
    used = total - free
    return {"path": path[len(ROOT):] or "/", "total": total, "used": used, "avail": avail,
            "percent": round(100.0 * used / (used + avail), 1) if used + avail else 0.0}


def _bytes(text):
    m = re.fullmatch(r"\s*([0-9.]+)\s*([KMGTP]?i?B)?\s*", text or "")
    if not m:
        return 0
    mult = {"B": 1, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12, "KIB": 1024, "MIB": 1024 ** 2, "GIB": 1024 ** 3, "TIB": 1024 ** 4}
    return int(float(m.group(1)) * mult.get((m.group(2) or "B").upper(), 1))


def _host():
    t1, i1, ncpu = _cpu_sample()
    time.sleep(0.5)
    t2, i2, _ = _cpu_sample()
    cpu = round(100.0 * (1 - (i2 - i1) / (t2 - t1)), 1) if t2 > t1 else 0.0
    m = _meminfo()
    with open(PROC + "/loadavg") as f:
        load = [float(x) for x in f.read().split()[:3]]
    with open(PROC + "/uptime") as f:
        uptime = int(float(f.read().split()[0]))
    rc, o, _ = docker(["info", "--format", "{{.DockerRootDir}}"], READ_TIMEOUT)
    droot = o.decode().strip() if rc == 0 and o.decode().strip().startswith("/") else "/var/lib/docker"
    disks = [_disk(ROOT + "/" if ROOT else "/")]
    d2 = _disk(ROOT + droot) if os.path.isdir(ROOT + droot) else None
    if d2 and os.stat(ROOT + droot).st_dev != os.stat(ROOT + "/").st_dev:
        disks.append(d2)
    return {"cpuPercent": max(0.0, cpu), "cpus": ncpu, "load": load, "uptime": uptime,
            "memTotal": m.get("MemTotal", 0), "memAvailable": m.get("MemAvailable", 0),
            "swapTotal": m.get("SwapTotal", 0), "swapFree": m.get("SwapFree", 0), "disks": [d for d in disks if d]}


def _containers():
    rc, raw, _ = docker(["ps", "-aq", "--no-trunc"], READ_TIMEOUT)
    ids = [i for i in raw.decode().split() if RE["id"].fullmatch(i)]
    if not ids:
        return []
    rc, o, _ = docker(["container", "inspect", "--"] + ids, READ_TIMEOUT)
    try:
        docs = json.loads(o.decode() or "[]")
    except ValueError:
        docs = []
    rc, o, _ = docker(["stats", "--no-stream", "--no-trunc", "--format", "{{json .}}"], 60)
    stats = {}
    for line in o.decode("utf-8", "replace").splitlines():
        try:
            s = json.loads(line)
        except ValueError:
            continue
        used, _, limit = (s.get("MemUsage") or "").partition("/")
        stats[s.get("ID", "")] = {"cpuPercent": float((s.get("CPUPerc") or "0").rstrip("%") or 0), "mem": _bytes(used)}
    result = []
    for d in docs if isinstance(docs, list) else []:
        st, cfg, hc = d.get("State") or {}, d.get("Config") or {}, d.get("HostConfig") or {}
        labels = cfg.get("Labels") or {}
        cid = d.get("Id", "")
        s = stats.get(cid) or next((v for k, v in stats.items() if k and cid.startswith(k)), None)
        result.append({
            "id": cid[:12], "name": (d.get("Name") or "").lstrip("/"), "site": labels.get("com.baronsystems.site"),
            "service": labels.get("com.docker.compose.service"), "role": labels.get("com.baronsystems.role"),
            "state": st.get("Status") or ("running" if st.get("Running") else "exited"), "running": bool(st.get("Running")),
            "restarting": bool(st.get("Restarting")), "oomKilled": bool(st.get("OOMKilled")), "exitCode": st.get("ExitCode"),
            "health": (st.get("Health") or {}).get("Status"), "startedAt": st.get("StartedAt"), "finishedAt": st.get("FinishedAt"),
            "restartCount": d.get("RestartCount", 0), "memLimit": hc.get("Memory") or 0,
            "cpuPercent": s["cpuPercent"] if s else None, "mem": s["mem"] if s else None,
        })
    return result


def _newest_backup(doc):
    base = "%s/%s" % (SITE_BACKUPS, doc.get("slug") or _slug(doc["site"]))
    try:
        ids = sorted(b for b in os.listdir(base) if RE["backup"].fullmatch(b))
    except OSError:
        return None
    if not ids:
        return None
    b = ids[-1]
    return {"id": b, "at": "%s-%s-%sT%s:%s:%sZ" % (b[0:4], b[4:6], b[6:8], b[9:11], b[11:13], b[13:15])}


def v_monitor(cfg, uid, pos, opts, audit):
    sites = []
    offsite_on = os.path.isfile(ROOT + "/var/lib/baron/offsite/config.json")
    proxy_running = False
    if opts.get("--certs") and _proxy_exists():
        rc, o, _ = docker(["container", "inspect", "--format", "{{.State.Running}}", PROXY], READ_TIMEOUT)
        proxy_running = o.decode().strip() == "true"
    if os.path.isdir(SITES_ROOT):
        for slug in sorted(os.listdir(SITES_ROOT)):
            doc = _read_json("%s/%s/site.json" % (SITES_ROOT, slug))
            if not isinstance(doc, dict) or doc.get("state") == "removed":
                continue
            s = {k: doc.get(k) for k in ("site", "state", "mode", "tier", "message", "lastBackup", "lastBackupError", "backupSchedule", "createdAt")}
            s["domain"] = (doc.get("domain") or {}).get("name") if isinstance(doc.get("domain"), dict) else None
            s["domainVia"] = (doc.get("domain") or {}).get("via", "proxy") if s["domain"] else None
            s["newestBackup"] = _newest_backup(doc)
            if doc.get("tier") in TIERS and doc.get("mode") in ("economy", "isolated"):
                s["estimate"] = _site_estimate(doc["mode"], doc["tier"])
            if s["domain"] and proxy_running and s["domainVia"] != "tunnel":
                s["certificate"] = _certificate(doc["site"])
            if offsite_on and not _is_drill(doc.get("site")):  # Phase 9
                st = doc.get("offsite") or {}
                s["offsite"] = {"lastSent": st.get("lastSent"), "lastError": st.get("lastError"),
                                "pending": len([b for b in _list_backups(doc) if b["id"] not in set(st.get("sent") or [])])}
            sites.append(s)
    out({"ok": True, "at": _now_iso(), "host": _host(), "containers": _containers(), "sites": sites, "offsite": bool(offsite_on)})


def v_site_logs(cfg, uid, pos, opts, audit):
    site, lines = pos
    doc = _site(site)
    if not doc or not os.path.exists(_site_dir(site) + "/compose.yaml"):
        raise Refused("not-found", EX_POLICY, "no site " + site)
    d = _site_dir(site)
    args = ["compose", "-p", "baron-" + _slug(site), "-f", d + "/compose.yaml", "--project-directory", d, "logs", "--timestamps", "--no-color",
            "--tail", lines]
    if "--since" in opts:
        args += ["--since", opts["--since"]]
    follow = bool(opts.get("--follow"))
    if follow:
        args += ["--follow"]
    if "--service" in opts:
        args += [opts["--service"]]
    return stream(args, max_seconds=STREAM_MAX_SECONDS if follow else CHANGE_TIMEOUT, watch_stdin=follow)


def _volume_path(name):
    rc, o, _ = docker(["volume", "inspect", "--format", "{{.Mountpoint}}", name], READ_TIMEOUT)
    path = o.decode().strip()
    if rc != 0 or not path.startswith("/"):
        return None
    return ROOT + path


def _open_dir(base, parts):
    """Walk base/parts without following symlinks: the files belong to the container user, so a link must never lead root
    elsewhere."""
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for p in parts:
            nfd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nfd
    except OSError:
        os.close(fd)
        raise
    return fd


def _applog_dirs(doc):
    proj = doc.get("project") or "baron-" + _slug(doc["site"])
    return {"bench": (_volume_path(proj + "_logs"), []), "site": (_volume_path(proj + "_sites"), [doc["site"], "logs"])}


def v_site_applog(cfg, uid, pos, opts, audit):
    doc = _site(pos[0])
    if not doc or doc.get("state") == "removed":
        raise Refused("not-found", EX_POLICY, "no site " + pos[0])
    dirs = _applog_dirs(doc)
    if "--file" not in opts:
        files = []
        for where, (base, parts) in dirs.items():
            if not base:
                continue
            try:
                fd = _open_dir(base, parts)
            except OSError:
                continue
            try:
                for e in os.scandir(fd):
                    if e.is_file(follow_symlinks=False) and RE["applog"].fullmatch(where + "/" + e.name):
                        st = e.stat(follow_symlinks=False)
                        files.append({"file": where + "/" + e.name, "size": st.st_size,
                                      "modified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime))})
            finally:
                os.close(fd)
        out({"ok": True, "site": doc["site"], "files": sorted(files, key=lambda f: f["file"])})
        return 0
    where, name = opts["--file"].split("/", 1)
    base, parts = dirs[where]
    try:
        fd = _open_dir(base, parts) if base else None
        if fd is None:
            raise OSError
        try:
            f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        finally:
            os.close(fd)
    except OSError:
        raise Refused("not-found", EX_POLICY, "no log file " + opts["--file"])
    try:
        st = os.fstat(f)
        if not stat.S_ISREG(st.st_mode):
            raise Refused("policy", EX_POLICY, "not a regular file")
        start = max(0, st.st_size - APPLOG_MAX)
        os.lseek(f, start, os.SEEK_SET)
        data = b""
        while len(data) < APPLOG_MAX:
            chunk = os.read(f, 1 << 20)
            if not chunk:
                break
            data += chunk
    finally:
        os.close(f)
    text = data.decode("utf-8", "replace").splitlines()
    if start > 0 and text:
        text = text[1:]  # first line is cut
    n = int(opts.get("--lines", "500"))
    sys.stdout.write("\n".join(text[-n:]) + ("\n" if text else ""))
    sys.stdout.flush()
    return 0


# ---------------------------------------------------------------- 0.11.0: Cloudflare Tunnel (servers without public reachability)
# One cloudflared container per server ("baron-tunnel"), started from the helper's template with a pinned image. It dials
# OUT to Cloudflare; no port is opened. Like the proxy, it joins only the networks of the sites published through it and
# reaches each site's own frontend. The tunnel token arrives on stdin and is kept in a root-only env file (needed to
# reconnect after a reboot); it is never on a command line or in a log. Ingress rules and DNS live in Cloudflare and are
# managed by the extension through the Cloudflare API from the user's computer.
TUNNEL_DIR = ROOT + "/var/lib/baron/tunnel"
TUNNEL = "baron-tunnel"
CLOUDFLARED_IMAGE = "cloudflare/cloudflared:2026.11.2"

VERBS.update({
    "tunnel-up": ("change", ["registry"], {}),  # stdin: {"token": …}
    "tunnel-down": ("change", [], {}),  # stops an UNUSED connector: no data is lost, the tunnel can be set up again
    "site-tunnel": ("change", ["site"], {}),
})

TUNNEL_COMPOSE = r'''# Rendered by baron-helper — Cloudflare Tunnel connector for site domains. Do not edit.
name: baron-tunnel
services:
  cloudflared:
    image: {image}
    container_name: baron-tunnel
    restart: unless-stopped
    command: ["tunnel", "--no-autoupdate", "--metrics", "127.0.0.1:20241", "run"]
    env_file: [./token.env]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 256m
    labels:
      com.baronsystems.managed: "true"
      com.baronsystems.role: "tunnel"
'''


def _tunnel_exists():
    rc, _, _ = docker(["container", "inspect", "--format", "{{.Id}}", TUNNEL], READ_TIMEOUT)
    return rc == 0


def _tunnel_running():
    rc, o, _ = docker(["container", "inspect", "--format", "{{.State.Running}}", TUNNEL], READ_TIMEOUT)
    return rc == 0 and o.decode().strip() == "true"


def _read_tunnel_token():
    data = b""
    while len(data) < 8192:
        r, _, _ = select.select([0], [], [], 10.0)
        if not r:
            break
        chunk = os.read(0, 8192)
        if not chunk:
            break
        data += chunk
    try:
        tok = json.loads(data.decode()).get("token")
    except (ValueError, UnicodeDecodeError, AttributeError):
        tok = None
    if not isinstance(tok, str) or not re.fullmatch(r"[A-Za-z0-9+/=_-]{50,4000}", tok):
        raise Refused("bad-argument", EX_USAGE, "the tunnel token (sent on stdin) is missing or malformed")
    return tok


def _tunnel_sites():
    out_ = []
    if os.path.isdir(SITES_ROOT):
        for slug in sorted(os.listdir(SITES_ROOT)):
            doc = _read_json("%s/%s/site.json" % (SITES_ROOT, slug))
            if isinstance(doc, dict) and isinstance(doc.get("domain"), dict) and doc["domain"].get("via") == "tunnel":
                out_.append(doc)
    return out_


def v_tunnel_up(cfg, uid, pos, opts, audit):
    registry = pos[0]
    problem = registry_host_problem(registry)
    if problem:
        raise Refused("policy", EX_POLICY, "image registry: " + problem)
    token = _read_tunnel_token()
    with _Lock(SITES_ROOT + "/.lock"):
        os.makedirs(TUNNEL_DIR, mode=0o700, exist_ok=True)
        os.chmod(TUNNEL_DIR, 0o700)
        env = TUNNEL_DIR + "/token.env"
        new = "TUNNEL_TOKEN=%s\n" % token
        same = os.path.exists(env) and open(env).read() == new
        fd = os.open(env + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, new.encode())
        finally:
            os.close(fd)
        os.rename(env + ".tmp", env)
        log = os.fdopen(os.open(TUNNEL_DIR + "/tunnel.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600), "a", buffering=1)
        try:
            _write_once(TUNNEL_DIR + "/compose.yaml", lambda: TUNNEL_COMPOSE.format(image=_pin(registry, CLOUDFLARED_IMAGE, log)))
        finally:
            log.close()
        if same and _tunnel_running():
            out({"ok": True, "tunnel": "running", "changed": False})
            return 0
        rc, o, e = docker(["compose", "-p", "baron-tunnel", "-f", TUNNEL_DIR + "/compose.yaml", "--project-directory", TUNNEL_DIR,
                           "up", "-d", "--force-recreate"], 600)
        if rc != 0:
            raise Refused("tunnel", EX_INTERNAL, "could not start the tunnel connector: " + (o + e).decode("utf-8", "replace")[-300:])
        for doc in _tunnel_sites():  # a recreated container must join the site networks again
            docker(["network", "connect", doc["project"] + "_site", TUNNEL], CHANGE_TIMEOUT)
    out({"ok": True, "tunnel": "running", "changed": True})


def v_site_tunnel(cfg, uid, pos, opts, audit):
    """Publish a ready site through the tunnel: the connector joins the site network; host_name = https://<site>."""
    site = pos[0]
    audit.set(site=site)
    with _Lock(SITES_ROOT + "/.lock"):
        doc = _site_ready(site)
        if doc.get("state") != "ready":
            raise Refused("policy", EX_POLICY, "the site is %s; a domain needs a ready site" % doc.get("state"))
        if doc.get("domain"):
            raise Refused("policy", EX_POLICY, "the site already has a domain; remove it first")
        if not _tunnel_running():
            raise Refused("policy", EX_POLICY, "the tunnel connector is not running (tunnel-up first)")
        rc, o, e = docker(["network", "connect", doc["project"] + "_site", TUNNEL], CHANGE_TIMEOUT)
        if rc != 0 and b"already exists" not in o + e:
            raise Refused("network", EX_INTERNAL, "could not connect the tunnel to the site network")
        _rewrite_nginx(doc)
        rc, o, e = _set_host_name(doc, "https://" + site)
        if rc != 0:
            docker(["network", "disconnect", "-f", doc["project"] + "_site", TUNNEL], CHANGE_TIMEOUT)
            raise Refused("site", EX_INTERNAL, "host_name could not be set: " + (o + e).decode("utf-8", "replace")[-200:])
        _set_site(site, domain={"name": site, "www": False, "tls": "cloudflare", "via": "tunnel", "since": _now_iso()})
    out({"ok": True, "site": site, "domain": site, "via": "tunnel", "upstream": "http://%s-frontend-1:8080" % doc["project"],
         "url": "https://" + site})


def v_tunnel_down(cfg, uid, pos, opts, audit):
    with _Lock(SITES_ROOT + "/.lock"):
        users = [d["site"] for d in _tunnel_sites()]
        if users:
            raise Refused("policy", EX_POLICY, "sites still use the tunnel: " + ", ".join(users))
        if os.path.exists(TUNNEL_DIR + "/compose.yaml"):
            docker(["compose", "-p", "baron-tunnel", "-f", TUNNEL_DIR + "/compose.yaml", "--project-directory", TUNNEL_DIR, "down"], 300)
        for f in ("token.env", "token.env.tmp"):
            try:
                os.unlink(TUNNEL_DIR + "/" + f)
            except FileNotFoundError:
                pass
    out({"ok": True, "tunnel": "removed"})



# ---------------------------------------------------------------- Phase 9: offsite backups, maintenance, applications
# Backup server ("vault") = a server with this same helper (Docker not needed). Site servers push ENCRYPTED backups over
# SSH with their own key; on the vault that key may ONLY run `sudo baron-helper vault-receive <its server id>`, which only
# ever ADDS a new backup: no read, no delete, no overwrite, no shell. The encryption key (one per vault) never reaches the
# vault: it lives on the site servers (root-only file) and in the extension (SecretStorage).
VAULT_CFG = ROOT + "/etc/baron/vault.json"
VAULT_DATA = ROOT + "/var/lib/baron/vault"
VAULT_HOME = ROOT + "/var/lib/baron/vault-home"
VAULT_USER = "baron-vault"
VAULT_SUDOERS = ROOT + "/etc/sudoers.d/baron-vault"
VAULT_HELPER = "/opt/baron/bin/baron-helper"  # the path sshd runs (also in test mode: the fake ssh maps it)
OFFSITE_DIR = ROOT + "/var/lib/baron/offsite"
SSH = (os.environ.get("BARON_HELPER_TEST_SSH", "") if ROOT else "") or "/usr/bin/ssh"
SSH_KEYGEN = "/usr/bin/ssh-keygen"
GPG = "/usr/bin/gpg"
VAULT_MAX = 200 * 1024 ** 3
BFILE_RE = RE["bfile"].pattern

RE.update({
    "hex64": re.compile(r"[0-9a-f]{64}"),
    "edpub": re.compile(r"AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}"),
    "label": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"),
    "vfile": re.compile(r"(?:%s)\.gpg|meta\.json" % BFILE_RE),
    "ufile": re.compile(r"(?:%s)(?:\.gpg)?" % BFILE_RE),
    "vhost": re.compile(r"(?!-)[A-Za-z0-9.-]{1,253}"),
    "vport": re.compile(r"[1-9][0-9]{0,4}"),
    "vkeep": re.compile(r"[1-9][0-9]{0,2}"),
    "scope": re.compile(r"all|" + RE["site"].pattern),
    "maint": re.compile(r"clear-cache|maintenance-on|maintenance-off|scheduler-on|scheduler-off"),
    "app": APP_NAME,
})
KNOWN_HOSTS_LINE = re.compile(r"(\[[A-Za-z0-9.-]{1,253}\]:[0-9]{1,5}|[A-Za-z0-9.-]{1,253}) "
                              r"(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|rsa-sha2-256|rsa-sha2-512|ssh-rsa) "
                              r"[A-Za-z0-9+/]{20,1200}={0,3}")

VERBS.update({
    # backup server
    "vault-init": ("change", [], {}),
    "vault-status": ("read", [], {}),
    "vault-authorize": ("change", ["uuid", "label", "edpub"], {}),
    "vault-revoke": ("change", ["uuid"], {}),
    "vault-list": ("read", ["uuid"], {}),
    "vault-verify": ("read", ["uuid", "site", "backup"], {}),
    "vault-read": ("read", ["uuid", "site", "backup", "vfile"], {}),
    "vault-delete": ("destructive", ["uuid", "site", "backup"], {}),
    "vault-retention": ("change", ["vkeep", "vkeep"], {}),
    "vault-receive": ("internal", ["uuid"], {}),  # only the baron-vault account, only through its forced command
    # site server
    "offsite-key": ("change", [], {}),
    "offsite-config": ("change", ["vhost", "vport", "label"], {}),  # stdin: {"knownHosts", "passphrase"}
    "offsite-status": ("read", [], {}),
    "offsite-test": ("read", [], {}),
    "offsite-push": ("change", ["scope"], {"--backup": "backup"}),
    "offsite-run": ("internal", ["scope"], {"--backup": "backup"}),
    "offsite-disable": ("change", [], {}),
    "backup-import": ("change", ["site", "upload"], {}),  # stdin: {"passphrase"} — an uploaded ENCRYPTED backup
    "backup-copy": ("change", ["site", "backup", "site"], {}),
    # maintenance and applications
    "site-check": ("read", ["site"], {}),
    "site-maint": ("change", ["site", "maint"], {}),
    "site-migrate": ("change", ["site"], {}),
    "site-app-install": ("change", ["site", "app"], {}),
    "site-app-uninstall": ("destructive", ["site", "app"], {}),
})
VERBS["backup-upload"] = ("change", ["site", "upload", "ufile", "chunk"], {})


def _atomic_text(path, text, mode):
    tmp = path + ".tmp"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode), "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.rename(tmp, path)


def _read_stdin_json(limit=65536, wait=10.0):
    data = b""
    while len(data) < limit:
        r, _, _ = select.select([0], [], [], wait)
        if not r:
            break
        chunk = os.read(0, 8192)
        if not chunk:
            break
        data += chunk
    try:
        doc = json.loads(data.decode())
    except (ValueError, UnicodeDecodeError):
        doc = None
    if not isinstance(doc, dict):
        raise Refused("bad-argument", EX_USAGE, "expected a JSON document on stdin")
    return doc


def _passphrase(doc):
    pw = doc.get("passphrase")
    if not isinstance(pw, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", pw):
        raise Refused("bad-argument", EX_USAGE, "the backup encryption key (sent on stdin) is missing or malformed")
    return pw


def _free(path):
    try:
        st = os.statvfs(path)
        return st.f_bavail * st.f_frsize, st.f_blocks * st.f_frsize
    except OSError:
        return 0, 0


# ---- backup server

def _vault_cfg(required=True):
    c = _read_json(VAULT_CFG)
    if not isinstance(c, dict) or c.get("schema") != 1 or not isinstance(c.get("servers"), dict):
        if required:
            raise Refused("not-ready", EX_POLICY, "this server is not prepared as a backup server (Prepare Backup Server)")
        return None
    return c


def _vault_keys(c):
    """authorized_keys of the baron-vault account (root-owned, the account cannot change it)."""
    lines = ["# Managed by Baron Server Manager. Each key may ONLY hand over new backups of its own server. Do not edit."]
    for sid in sorted(c["servers"]):
        lines.append('restrict,command="sudo -n %s vault-receive %s" ssh-ed25519 %s baron-offsite:%s' % (VAULT_HELPER, sid, c["servers"][sid]["pub"], sid))
    _atomic_text(VAULT_HOME + "/.ssh/authorized_keys", "\n".join(lines) + "\n", 0o644)


def v_vault_init(cfg, uid, pos, opts, audit):
    c = _vault_cfg(False) or {"schema": 1, "retention": {"daily": 30, "monthly": 12}, "servers": {}, "createdAt": _now_iso()}
    warnings = []
    if ROOT:
        vuid = os.geteuid()
    else:
        import pwd
        try:
            vuid = pwd.getpwnam(VAULT_USER).pw_uid
        except KeyError:
            p = subprocess.run(["/usr/sbin/useradd", "--system", "--user-group", "--home-dir", VAULT_HOME, "--no-create-home", "--shell", "/bin/sh",
                                "--comment", "Baron offsite backups (receive only)", VAULT_USER], capture_output=True, timeout=60, close_fds=True)
            if p.returncode != 0:
                raise Refused("vault", EX_INTERNAL, "could not create the %s account: %s" % (VAULT_USER, p.stderr.decode("utf-8", "replace").strip()[-200:]))
            vuid = pwd.getpwnam(VAULT_USER).pw_uid
        # "*" = no password but NOT locked: key login works with or without PAM; a password can never be used
        subprocess.run(["/usr/sbin/usermod", "-p", "*", VAULT_USER], capture_output=True, timeout=60, close_fds=True)
    for d, mode in ((os.path.dirname(VAULT_HOME), 0o755), (VAULT_HOME, 0o755), (VAULT_HOME + "/.ssh", 0o755), (VAULT_DATA, 0o700)):
        os.makedirs(d, mode=mode, exist_ok=True)
        os.chmod(d, mode)
        if not ROOT:
            os.chown(d, 0, 0)
    sudoers = ("# Managed by Baron Server Manager. The offsite account may only hand over new backups.\n"
               "Defaults:%s !requiretty\nDefaults:%s listpw=never\n%s ALL=(root) NOPASSWD: %s vault-receive *\n" % (VAULT_USER, VAULT_USER, VAULT_USER, VAULT_HELPER))
    if not ROOT:
        tmp = VAULT_SUDOERS + ".tmp"  # names with a dot are ignored by sudo until validated and renamed
        _atomic_text(tmp, sudoers, 0o440)
        if subprocess.run(["/usr/sbin/visudo", "-cf", tmp], capture_output=True, timeout=60, close_fds=True).returncode != 0:
            os.unlink(tmp)
            raise Refused("vault", EX_INTERNAL, "the sudoers rule for %s did not validate" % VAULT_USER)
        os.rename(tmp, VAULT_SUDOERS)
        p = subprocess.run(["/usr/sbin/sshd", "-T"], capture_output=True, timeout=60, close_fds=True)
        conf = p.stdout.decode("utf-8", "replace").lower().splitlines()
        for line in conf:
            k, _, v = line.partition(" ")
            if k in ("allowusers", "allowgroups") and VAULT_USER not in v.split():
                warnings.append("sshd_config %s does not include %s: offsite uploads will be refused until it does" % (k, VAULT_USER))
            if k == "pubkeyauthentication" and v.strip() == "no":
                warnings.append("sshd_config disables public-key login: offsite uploads cannot work")
    else:
        os.makedirs(os.path.dirname(VAULT_SUDOERS), exist_ok=True)
        _atomic_text(VAULT_SUDOERS, sudoers, 0o440)
    c["user"], c["uid"] = VAULT_USER, vuid
    _write_json(VAULT_CFG, c, 0o600)
    _vault_keys(c)
    free, total = _free(VAULT_DATA)
    out({"ok": True, "prepared": True, "user": VAULT_USER, "data": VAULT_DATA, "free": free, "total": total, "warnings": warnings})


def _vault_entries(sid, site):
    base = "%s/%s/%s" % (VAULT_DATA, sid, site)
    if not os.path.isdir(base):
        return []
    return sorted((b for b in os.listdir(base) if RE["backup"].fullmatch(b) and os.path.isfile("%s/%s/meta.json" % (base, b))), reverse=True)


def _bid_time(bid):
    try:
        return calendar.timegm(time.strptime(bid[:15], "%Y%m%d-%H%M%S"))
    except ValueError:
        return 0


def _vault_prune(c, sid, site, now=None):
    """Keep the newest backup of each of the last <daily> days and <monthly> months that have backups, the newest backup,
    and everything younger than a day. Returns the deleted ids."""
    r = c.get("retention") or {}
    daily, monthly = int(r.get("daily", 30)), int(r.get("monthly", 12))
    now = now or time.time()
    entries = _vault_entries(sid, site)
    keep, days, months = set(entries[:1]), [], []
    for bid in entries:  # newest first
        if bid[:8] not in days and len(days) < daily:
            days.append(bid[:8])
            keep.add(bid)
        if bid[:6] not in months and len(months) < monthly:
            months.append(bid[:6])
            keep.add(bid)
        if now - _bid_time(bid) < 86400:
            keep.add(bid)
    gone = [b for b in entries if b not in keep]
    for b in gone:
        _rm("%s/%s/%s/%s" % (VAULT_DATA, sid, site, b))
    return gone


def v_vault_receive(cfg, uid, pos, opts, audit):
    sid = pos[0]
    c = _vault_cfg()
    if sid not in c["servers"]:
        raise Refused("policy", EX_POLICY, "this server is not authorized on the backup server")
    audit.set(server=sid)
    inp = sys.stdin.buffer
    try:
        h = json.loads(inp.readline(4 << 20).decode())
    except (ValueError, UnicodeDecodeError):
        h = None
    if not isinstance(h, dict) or h.get("op") not in ("ping", "put"):
        raise Refused("bad-argument", EX_USAGE, "bad request")
    free, total = _free(VAULT_DATA)
    if h["op"] == "ping":
        out({"ok": True, "vault": VERSION, "name": c["servers"][sid].get("name"), "free": free, "total": total})
        return 0
    site, bid, files, meta = h.get("site"), h.get("backup"), h.get("files"), h.get("meta")
    if not (isinstance(site, str) and RE["site"].fullmatch(site) and isinstance(bid, str) and RE["backup"].fullmatch(bid)):
        raise Refused("bad-argument", EX_USAGE, "bad site or backup name")
    if not isinstance(files, list) or not 1 <= len(files) <= 12 or not isinstance(meta, dict) or len(json.dumps(meta)) > 2 << 20:
        raise Refused("bad-argument", EX_USAGE, "bad file list")
    names = []
    for f in files:
        if not (isinstance(f, dict) and isinstance(f.get("name"), str) and RE["vfile"].fullmatch(f["name"]) and f["name"] != "meta.json"
                and isinstance(f.get("size"), int) and 0 <= f["size"] <= VAULT_MAX and isinstance(f.get("sha256"), str) and RE["hex64"].fullmatch(f["sha256"])):
            raise Refused("bad-argument", EX_USAGE, "bad file entry")
        names.append(f["name"])
    size = sum(f["size"] for f in files)
    if len(set(names)) != len(names) or "manifest.json.gpg" not in names or not any(n.endswith("-database.sql.gz.gpg") for n in names) or size > VAULT_MAX:
        raise Refused("bad-argument", EX_USAGE, "incomplete backup")
    audit.set(site=site, backup=bid, bytes=size)
    base = "%s/%s/%s" % (VAULT_DATA, sid, site)
    dest = base + "/" + bid
    os.makedirs(base, mode=0o700, exist_ok=True)
    with _Lock("%s/%s/.lock" % (VAULT_DATA, sid)):
        if os.path.isdir(dest):
            out({"ok": True, "exists": True})  # never overwritten
            return 0
        if free < size + 1024 ** 3:
            raise Refused("resources", EX_POLICY, "the backup server has %.1f GiB free; %.1f GiB needed" % (free / 1024 ** 3, (size + 1024 ** 3) / 1024 ** 3))
        part = dest + ".partial"
        _rm(part)
        os.makedirs(part, mode=0o700)
        try:
            out({"ok": True, "send": True})
            for f in files:
                left, hs = f["size"], hashlib.sha256()
                with os.fdopen(os.open(part + "/" + f["name"], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as w:
                    while left:
                        chunk = inp.read(min(left, 1 << 20))
                        if not chunk:
                            raise Refused("transfer", EX_INTERNAL, "the connection closed during " + f["name"])
                        w.write(chunk)
                        hs.update(chunk)
                        left -= len(chunk)
                if hs.hexdigest() != f["sha256"]:
                    raise Refused("transfer", EX_INTERNAL, "checksum mismatch for " + f["name"])
            _write_json(part + "/meta.json", {"schema": 1, "server": sid, "site": site, "backup": bid, "receivedAt": _now_iso(), "files": files, "meta": meta}, 0o600)
            os.rename(part, dest)
        except BaseException:
            _rm(part)
            raise
        gone = _vault_prune(c, sid, site)
    out({"ok": True, "stored": True, "pruned": gone})
    return 0


def _vault_meta(sid, site, bid):
    path = "%s/%s/%s/%s/meta.json" % (VAULT_DATA, sid, site, bid)
    m = _read_json(path)
    if not isinstance(m, dict):
        raise Refused("not-found", EX_POLICY, "no offsite backup %s of %s" % (bid, site))
    return m


def v_vault_status(cfg, uid, pos, opts, audit):
    c = _vault_cfg(False)
    if not c:
        out({"ok": True, "prepared": False})
        return 0
    free, total = _free(VAULT_DATA)
    rows = []
    sids = set(c["servers"]) | {d for d in (os.listdir(VAULT_DATA) if os.path.isdir(VAULT_DATA) else []) if RE["uuid"].fullmatch(d)}
    for sid in sorted(sids):
        s = c["servers"].get(sid) or {}
        sites, count, size, newest = [], 0, 0, None
        base = "%s/%s" % (VAULT_DATA, sid)
        for site in sorted(os.listdir(base)) if os.path.isdir(base) else []:
            if not RE["site"].fullmatch(site):
                continue
            e = _vault_entries(sid, site)
            if not e:
                continue
            sites.append(site)
            count += len(e)
            for b in e:
                size += sum(f.get("size", 0) for f in (_read_json("%s/%s/%s/meta.json" % (base, site, b)) or {}).get("files", []))
            newest = max(newest or e[0], e[0])
        rows.append({"serverId": sid, "name": s.get("name"), "authorized": sid in c["servers"], "authorizedAt": s.get("authorizedAt"),
                     "sites": sites, "backups": count, "bytes": size, "newest": newest})
    out({"ok": True, "prepared": True, "version": VERSION, "free": free, "total": total, "retention": c.get("retention"), "servers": rows})
    return 0


def v_vault_authorize(cfg, uid, pos, opts, audit):
    sid, label, pub = pos
    audit.set(server=sid, name=label)
    c = _vault_cfg()
    c["servers"][sid] = {"name": label, "pub": pub, "authorizedAt": _now_iso()}
    _write_json(VAULT_CFG, c, 0o600)
    _vault_keys(c)
    out({"ok": True, "serverId": sid, "name": label, "authorized": True})


def v_vault_revoke(cfg, uid, pos, opts, audit):
    sid = pos[0]
    audit.set(server=sid)
    c = _vault_cfg()
    gone = c["servers"].pop(sid, None)
    _write_json(VAULT_CFG, c, 0o600)
    _vault_keys(c)
    out({"ok": True, "serverId": sid, "revoked": gone is not None, "dataKept": True})


def v_vault_list(cfg, uid, pos, opts, audit):
    sid = pos[0]
    _vault_cfg()
    rows = []
    base = "%s/%s" % (VAULT_DATA, sid)
    for site in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        if not RE["site"].fullmatch(site):
            continue
        for bid in _vault_entries(sid, site):
            m = _read_json("%s/%s/%s/meta.json" % (base, site, bid)) or {}
            mm = m.get("meta") or {}
            rows.append({"site": site, "backup": bid, "kind": bid.split("-", 2)[2], "createdAt": mm.get("createdAt"), "receivedAt": m.get("receivedAt"),
                         "size": sum(f.get("size", 0) for f in m.get("files", [])), "files": [f.get("name") for f in m.get("files", [])],
                         "versions": mm.get("versions"), "installedApps": mm.get("installedApps"), "mode": mm.get("mode"),
                         "image": mm.get("image"), "profile": mm.get("profile"), "hasProfile": isinstance(mm.get("profileRevision"), dict)})
    out({"ok": True, "serverId": sid, "backups": rows})


def v_vault_verify(cfg, uid, pos, opts, audit):
    sid, site, bid = pos
    _vault_cfg()
    m = _vault_meta(sid, site, bid)
    d = "%s/%s/%s/%s" % (VAULT_DATA, sid, site, bid)
    problems = []
    for f in m.get("files", []):
        p = d + "/" + str(f.get("name"))
        if not RE["vfile"].fullmatch(str(f.get("name"))) or not os.path.isfile(p):
            problems.append("%s: missing" % f.get("name"))
        elif os.path.getsize(p) != f.get("size") or _sha256(p) != f.get("sha256"):
            problems.append("%s: checksum mismatch" % f.get("name"))
    out({"ok": True, "site": site, "backup": bid, "intact": not problems, "problems": problems})


def v_vault_read(cfg, uid, pos, opts, audit):
    sid, site, bid, name = pos
    _vault_cfg()
    _vault_meta(sid, site, bid)
    path = "%s/%s/%s/%s/%s" % (VAULT_DATA, sid, site, bid, name)
    if not os.path.isfile(path) or os.path.islink(path):
        raise Refused("not-found", EX_POLICY, "no file %s in %s" % (name, bid))
    import base64
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(3 * 65536), b""):
            sys.stdout.write(base64.b64encode(chunk).decode() + "\n")
    sys.stdout.flush()
    return 0


def v_vault_delete(cfg, uid, pos, opts, audit):
    sid, site, bid = pos
    audit.set(server=sid, site=site, backup=bid)
    _vault_cfg()
    _vault_meta(sid, site, bid)
    with _Lock("%s/%s/.lock" % (VAULT_DATA, sid)):
        _rm("%s/%s/%s/%s" % (VAULT_DATA, sid, site, bid))
    out({"ok": True, "site": site, "deleted": bid})


def v_vault_retention(cfg, uid, pos, opts, audit):
    daily, monthly = int(pos[0]), int(pos[1])
    audit.set(daily=daily, monthly=monthly)
    c = _vault_cfg()
    c["retention"] = {"daily": daily, "monthly": monthly}
    _write_json(VAULT_CFG, c, 0o600)
    gone = 0
    for sid in sorted(os.listdir(VAULT_DATA)) if os.path.isdir(VAULT_DATA) else []:
        if RE["uuid"].fullmatch(sid):
            with _Lock("%s/%s/.lock" % (VAULT_DATA, sid)):
                for site in sorted(os.listdir(VAULT_DATA + "/" + sid)):
                    if RE["site"].fullmatch(site):
                        gone += len(_vault_prune(c, sid, site))
    out({"ok": True, "retention": c["retention"], "deleted": gone})


# ---- site server: sending

def _offsite_cfg(required=True):
    o = _read_json(OFFSITE_DIR + "/config.json")
    ok = isinstance(o, dict) and all(os.path.isfile(OFFSITE_DIR + "/" + f) for f in ("id_ed25519", "known_hosts", "passphrase"))
    if not ok:
        if required:
            raise Refused("not-ready", EX_POLICY, "offsite backups are not set up on this server (Enable Offsite Backups)")
        return None
    return o


def _ssh_vault(o):
    return [SSH, "-F", "/dev/null", "-i", OFFSITE_DIR + "/id_ed25519", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + OFFSITE_DIR + "/known_hosts", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=4", "-o", "LogLevel=ERROR",
            "-p", str(o["port"]), "%s@%s" % (VAULT_USER, o["host"]), "vault-receive"]


def _vault_reply(text, stderr=b""):
    for line in reversed(text.decode("utf-8", "replace").strip().splitlines()):
        try:
            r = json.loads(line)
            if isinstance(r, dict):
                return r
        except ValueError:
            continue
    err = stderr.decode("utf-8", "replace").strip()
    if "Permission denied" in err:
        err = "the backup server refused this server's key (authorize it again from the extension)"
    elif "Host key verification failed" in err or "REMOTE HOST IDENTIFICATION HAS CHANGED" in err:
        err = "the backup server's host key does not match the pinned key"
    return {"ok": False, "message": err[-300:] or "no answer from the backup server"}


def _offsite_ping(o):
    try:
        p = subprocess.run(_ssh_vault(o), input=b'{"op":"ping"}\n', capture_output=True, timeout=90, close_fds=True)
    except subprocess.TimeoutExpired:
        return {"ok": False, "message": "the backup server did not answer in 90 s"}
    return _vault_reply(p.stdout, p.stderr)


def v_offsite_key(cfg, uid, pos, opts, audit):
    os.makedirs(OFFSITE_DIR, mode=0o700, exist_ok=True)
    os.chmod(OFFSITE_DIR, 0o700)
    key = OFFSITE_DIR + "/id_ed25519"
    if not os.path.isfile(key):
        p = subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "baron-offsite:" + cfg["serverId"], "-f", key],
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=60, close_fds=True)
        if p.returncode != 0:
            raise Refused("offsite", EX_INTERNAL, "could not create the offsite key")
    parts = open(key + ".pub").read().split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519" or not RE["edpub"].fullmatch(parts[1]):
        raise Refused("integrity", EX_INTERNAL, "unexpected offsite public key")
    out({"ok": True, "serverId": cfg["serverId"], "pub": parts[1]})


def v_offsite_config(cfg, uid, pos, opts, audit):
    host, port, label = pos
    audit.set(host=host, port=int(port), vault=label)
    doc = _read_stdin_json()
    pw = _passphrase(doc)
    kh = [l.strip() for l in str(doc.get("knownHosts") or "").splitlines() if l.strip()]
    if not 1 <= len(kh) <= 8 or not all(KNOWN_HOSTS_LINE.fullmatch(l) for l in kh):
        raise Refused("bad-argument", EX_USAGE, "the pinned host key of the backup server is missing or malformed")
    if not ROOT:
        for b, pkg in ((SSH, "openssh-client"), (GPG, "gnupg")):
            if not os.access(b, os.X_OK):
                raise Refused("missing", EX_POLICY, "%s is not installed on this server (sudo apt install %s)" % (b, pkg))
    if not os.path.isfile(OFFSITE_DIR + "/id_ed25519"):
        raise Refused("not-ready", EX_POLICY, "create the offsite key first")
    _atomic_text(OFFSITE_DIR + "/known_hosts", "\n".join(kh) + "\n", 0o600)
    _atomic_text(OFFSITE_DIR + "/passphrase", pw, 0o600)
    o = {"schema": 1, "host": host, "port": int(port), "vault": label, "configuredAt": _now_iso()}
    _write_json(OFFSITE_DIR + "/config.json", o, 0o600)
    out({"ok": True, "configured": True, "ping": _offsite_ping(o)})


def v_offsite_test(cfg, uid, pos, opts, audit):
    out({"ok": True, "ping": _offsite_ping(_offsite_cfg())})


def v_offsite_disable(cfg, uid, pos, opts, audit):
    if _unit_running("baron-offsite"):
        raise Refused("busy", EX_BUSY, "an offsite upload is running")
    _rm(OFFSITE_DIR)
    out({"ok": True, "disabled": True})


def _gpg(args, timeout=7200):
    home = run_dir("gpg") + "/" + secrets.token_hex(8)
    os.mkdir(home, 0o700)
    try:
        return subprocess.run([GPG, "--batch", "--yes", "--no-tty", "--quiet", "--homedir", home, "--pinentry-mode", "loopback"] + args,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, close_fds=True)
    finally:
        _rm(home)


def _offsite_send(doc, bid, o, log):
    """Encrypt one backup into a staging directory, then hand it to the vault. Returns 'stored' or 'exists'."""
    src = _backup_dir(doc, bid)
    if not os.path.isfile(src + "/manifest.json"):
        return "skipped"  # made before Baron 0.10: no manifest to verify against
    problems = _verify(src)
    if problems:
        raise Refused("backup", EX_POLICY, "backup %s is not intact: %s" % (bid, "; ".join(problems)))
    man = _read_json(src + "/manifest.json") or {}
    stage = "%s/staging/%s-%s" % (OFFSITE_DIR, doc["slug"], bid)
    _rm(stage)
    os.makedirs(stage, mode=0o700)
    try:
        need = sum(os.path.getsize(src + "/" + f) for f in os.listdir(src) if not f.startswith("."))
        if _free(OFFSITE_DIR)[0] < need + 1024 ** 3:
            raise Refused("resources", EX_POLICY, "not enough free disk to encrypt %s (%.1f GiB needed)" % (bid, need / 1024 ** 3))
        files = []
        for name in sorted(f for f in os.listdir(src) if not f.startswith(".")):
            if not (RE["bfile"].fullmatch(name)):
                continue
            enc = "%s/%s.gpg" % (stage, name)
            p = _gpg(["--passphrase-file", OFFSITE_DIR + "/passphrase", "--symmetric", "--cipher-algo", "AES256", "--compress-algo", "none",
                      "--s2k-digest-algo", "SHA512", "-o", enc, src + "/" + name])
            if p.returncode != 0 or not os.path.isfile(enc):
                raise Refused("encrypt", EX_INTERNAL, "encryption of %s failed: %s" % (name, p.stderr.decode("utf-8", "replace").strip()[-200:]))
            files.append({"name": name + ".gpg", "size": os.path.getsize(enc), "sha256": _sha256(enc)})
        meta = {k: man.get(k) for k in ("site", "kind", "createdAt", "image", "versions", "installedApps", "mode", "helper", "profile", "profileRevision")}
        meta["plainBytes"] = need
        header = json.dumps({"op": "put", "site": doc["site"], "backup": bid, "files": files, "meta": meta}, separators=(",", ":")).encode() + b"\n"
        with tempfile.TemporaryFile() as err:
            p = subprocess.Popen(_ssh_vault(o), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, close_fds=True)
            try:
                p.stdin.write(header)
                p.stdin.flush()
                first = _vault_reply(p.stdout.readline())
                if first.get("ok") and first.get("send"):
                    for f in files:
                        with open(stage + "/" + f["name"], "rb") as r:
                            for chunk in iter(lambda: r.read(1 << 20), b""):
                                p.stdin.write(chunk)
                    p.stdin.flush()
                p.stdin.close()
                rest = p.stdout.read()
                p.wait(timeout=600)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                p.kill()
                p.wait()
                rest = b""
            err.seek(0)
            stderr = err.read()
        if first.get("ok") and first.get("exists"):
            log.write("offsite: %s already on the backup server\n" % bid)
            return "exists"
        if first.get("ok"):
            last = _vault_reply(rest, stderr)
        else:  # refused by the vault (its JSON answer), or ssh itself failed (the reason is on stderr)
            last = first if first.get("message") != "no answer from the backup server" else _vault_reply(b"", stderr)
        if not (first.get("ok") and last.get("ok") and last.get("stored")):
            raise Refused("offsite", EX_INTERNAL, "upload of %s failed: %s" % (bid, last.get("message") or "unexpected answer"))
        log.write("offsite: %s stored (%d MiB encrypted)\n" % (bid, sum(f["size"] for f in files) // 1024 ** 2))
        return "stored"
    finally:
        _rm(stage)


def _offsite_push_site(doc, log, only=None):
    """Send every backup of the site that is not on the vault yet (oldest first), or only one. Recorded in site.json."""
    o = _offsite_cfg()
    site = doc["site"]
    if _is_drill(site):
        return []
    st = dict(doc.get("offsite") or {})
    sent = set(st.get("sent") or [])
    local = [b["id"] for b in _list_backups(doc)]
    todo = [only] if only else [b for b in reversed(local) if b not in sent]
    done = []
    for bid in todo:
        try:
            r = _offsite_send(doc, bid, o, log)
        except Refused as e:
            st["lastError"] = {"at": _now_iso(), "backup": bid, "message": e.message}
            st["sent"] = [b for b in local if b in sent]
            _set_site(site, offsite=st)
            raise
        sent.add(bid)
        done.append(bid)
        if r != "skipped":
            st["lastSent"] = {"id": bid, "at": _now_iso()}
        st["lastError"] = None
        st["sent"] = [b for b in local if b in sent]
        _set_site(site, offsite=st)
    return done


def _offsite_after_backup(doc, bid, log):
    """After a backup: send it offsite when configured. Never fails the backup (the error is recorded and alerted)."""
    if not doc or not _offsite_cfg(False):
        return
    try:
        _offsite_push_site(doc, log)
    except Refused as e:
        log.write("OFFSITE FAILED: %s\n" % e.message)
    except Exception as e:  # noqa: BLE001 — the local backup is safe; report and move on
        log.write("OFFSITE FAILED: %s\n" % type(e).__name__)
        _set_site(doc["site"], offsite=dict((_site(doc["site"]) or {}).get("offsite") or {}, lastError={"at": _now_iso(), "backup": bid, "message": type(e).__name__}))


def _all_sites():
    names = sorted(os.listdir(SITES_ROOT)) if os.path.isdir(SITES_ROOT) else []
    return [d for d in ((_read_json("%s/%s/site.json" % (SITES_ROOT, n)) or {}) for n in names) if d.get("site")]


def v_offsite_push(cfg, uid, pos, opts, audit):
    scope, only = pos[0], opts.get("--backup")
    audit.set(scope=scope, backup=only)
    _offsite_cfg()
    if scope == "all" and only:
        raise Refused("bad-argument", EX_USAGE, "--backup needs one site")
    if scope != "all":
        doc = _site(scope)
        if not doc:
            raise Refused("not-found", EX_POLICY, "no site " + scope)
        if only:
            _backup_ready(scope, only)
    if _unit_running("baron-offsite"):
        raise Refused("busy", EX_BUSY, "an offsite upload is already running")
    argv = [HELPER_PATH, "offsite-run", scope] + (["--backup", only] if only else [])
    if ROOT:
        p = subprocess.run(argv, env=dict(os.environ), stdin=subprocess.DEVNULL, capture_output=True, close_fds=True)
        sys.stdout.write(p.stdout.decode())
        return p.returncode
    p = subprocess.run([SYSTEMD_RUN, "--unit=baron-offsite", "--description=Baron offsite upload (%s)" % scope, "--collect", "--quiet",
                        "--property=RuntimeMaxSec=43200", "--setenv=LC_ALL=C", "--"] + argv,
                       env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, close_fds=True)
    if p.returncode != 0:
        raise Refused("start-failed", EX_INTERNAL, "could not start the offsite upload unit")
    out({"ok": True, "started": True, "unit": "baron-offsite", "scope": scope})


def v_offsite_run(cfg, uid, pos, opts, audit):
    if os.environ.get("SUDO_UID") is not None or (not ROOT and not os.environ.get("INVOCATION_ID")):
        raise Refused("caller", EX_POLICY, "offsite-run is started by offsite-push only")
    scope, only = pos[0], opts.get("--backup")
    o = _offsite_cfg()
    log = os.fdopen(os.open(OFFSITE_DIR + "/offsite.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600), "a", buffering=1,
                    encoding="utf-8", errors="replace")
    sent, errors = [], []
    try:
        log.write("\n===== offsite upload (%s) to %s — %s\n" % (scope, o["host"], _now_iso()))
        for doc in (_all_sites() if scope == "all" else [_site(scope) or {}]):
            if not doc.get("site") or doc.get("state") == "removed" and not _list_backups(doc):
                continue
            try:
                sent += ["%s/%s" % (doc["site"], b) for b in _offsite_push_site(doc, log, only)]
            except Refused as e:
                errors.append({"site": doc["site"], "message": e.message})
                log.write("FAILED %s: %s\n" % (doc["site"], e.message))
        _write_json(OFFSITE_DIR + "/status.json", {"lastRun": {"at": _now_iso(), "scope": scope, "sent": sent, "errors": errors}}, 0o600)
        out({"ok": not errors, "sent": sent, "errors": errors})
        return 0 if not errors else EX_INTERNAL
    finally:
        log.close()


def v_offsite_status(cfg, uid, pos, opts, audit):
    o = _offsite_cfg(False)
    pub = None
    try:
        parts = open(OFFSITE_DIR + "/id_ed25519.pub").read().split()
        pub = parts[1] if len(parts) > 1 and RE["edpub"].fullmatch(parts[1]) else None
    except OSError:
        pass
    sites = []
    for doc in _all_sites():
        st = doc.get("offsite") or {}
        local = [b["id"] for b in _list_backups(doc)]
        sites.append({"site": doc["site"], "lastSent": st.get("lastSent"), "lastError": st.get("lastError"),
                      "pending": [b for b in local if b not in set(st.get("sent") or [])], "sent": [b for b in local if b in set(st.get("sent") or [])]})
    out({"ok": True, "serverId": cfg["serverId"], "configured": bool(o), "host": (o or {}).get("host"), "port": (o or {}).get("port"),
         "vault": (o or {}).get("vault"), "configuredAt": (o or {}).get("configuredAt"), "pub": pub, "running": _unit_running("baron-offsite"),
         "lastRun": (_read_json(OFFSITE_DIR + "/status.json") or {}).get("lastRun"), "sites": sites})


# ---- restoring an offsite backup: upload the ENCRYPTED files, then decrypt here

def v_backup_import(cfg, uid, pos, opts, audit):
    site, up = pos
    audit.set(site=site, upload=up)
    pw = _passphrase(_read_stdin_json())
    doc = _site(site)
    if not doc:
        raise Refused("not-found", EX_POLICY, "no site " + site)
    d = "%s/%s/%s" % (UPLOADS, doc["slug"], up)
    if not os.path.isdir(d):
        raise Refused("not-found", EX_POLICY, "no upload " + up)
    if not ROOT and not os.access(GPG, os.X_OK):
        _rm(d)
        raise Refused("missing", EX_POLICY, "gpg is not installed on this server (sudo apt install gnupg)")
    pf = run_dir("gpg") + "/" + secrets.token_hex(8) + ".key"
    _atomic_text(pf, pw, 0o600)
    try:
        encrypted = sorted(f for f in os.listdir(d) if f.endswith(".gpg"))
        if "manifest.json.gpg" not in encrypted:
            raise Refused("upload", EX_POLICY, "the upload is not an encrypted Baron backup (manifest.json.gpg missing)")
        for f in encrypted:
            plain = d + "/" + f[: -len(".gpg")]
            p = _gpg(["--passphrase-file", pf, "--decrypt", "-o", plain, d + "/" + f])
            if p.returncode != 0:
                raise Refused("decrypt", EX_POLICY, "could not decrypt %s: wrong encryption key or a damaged file" % f)
            os.unlink(d + "/" + f)
            os.chmod(plain, 0o600)
    except Refused:
        _rm(d)
        raise
    finally:
        try:
            os.unlink(pf)
        except OSError:
            pass
    return v_backup_upload_finish(cfg, uid, pos, opts, audit)


def v_backup_copy(cfg, uid, pos, opts, audit):
    """Copy a backup of one site into the backups of another site on this server (restore drill, staging copies)."""
    site, bid, dst = pos
    audit.set(site=site, backup=bid, to=dst)
    if site == dst:
        raise Refused("bad-argument", EX_USAGE, "source and target are the same site")
    _, src = _backup_ready(site, bid)
    tdoc = _site(dst)
    if not tdoc:
        raise Refused("not-found", EX_POLICY, "no site " + dst)
    problems = _verify(src)
    if problems:
        raise Refused("policy", EX_POLICY, "the backup is not intact: " + "; ".join(problems))
    base = "%s/%s" % (SITE_BACKUPS, tdoc["slug"])
    os.makedirs(base, mode=0o700, exist_ok=True)
    dest = "%s/%s-uploaded" % (base, time.strftime("%Y%m%d-%H%M%S", time.gmtime()))
    if os.path.exists(dest):
        raise Refused("busy", EX_BUSY, "try again in a second")
    tmp = dest + ".partial"
    os.makedirs(tmp, mode=0o700)
    try:
        for f in os.listdir(src):
            if f.startswith("."):
                continue
            try:
                os.link(src + "/" + f, tmp + "/" + f)
            except OSError:
                shutil.copyfile(src + "/" + f, tmp + "/" + f)
                os.chmod(tmp + "/" + f, 0o600)
        man = _read_json(tmp + "/manifest.json")
        if isinstance(man, dict):
            man["copiedFrom"] = {"site": site, "backup": bid, "at": _now_iso()}
            os.unlink(tmp + "/manifest.json")  # it may be a hard link to the source's manifest
            _write_json(tmp + "/manifest.json", man, 0o600)
        os.rename(tmp, dest)
    except BaseException:
        _rm(tmp)
        raise
    out({"ok": True, "site": dst, "backup": os.path.basename(dest), "from": {"site": site, "backup": bid}})


# ---- maintenance and applications

CHECK_SCRIPT = r'''
import json, os, sys
os.chdir("/home/frappe/frappe-bench/sites")
import frappe
frappe.init(site=sys.argv[1], sites_path=".")
frappe.connect()
r = {"users": frappe.db.count("User"), "doctypes": frappe.db.count("DocType"), "tables": len(frappe.db.get_tables()),
     "installedApps": frappe.get_installed_apps(), "maintenance": bool(frappe.local.conf.get("maintenance_mode"))}
try:
    from frappe.utils.scheduler import is_scheduler_disabled
    r["scheduler"] = not is_scheduler_disabled(verbose=False)
except Exception:
    r["scheduler"] = None
print(json.dumps(r))
'''

MAINT_CMDS = {
    "clear-cache": [["clear-cache"], ["clear-website-cache"]],
    "maintenance-on": [["set-maintenance-mode", "on"]],
    "maintenance-off": [["set-maintenance-mode", "off"]],
    "scheduler-on": [["enable-scheduler"]],
    "scheduler-off": [["disable-scheduler"]],
}


def _running_backend(site):
    rc, o, _ = _compose(site, ["ps", "-q", "--status", "running", "backend"], READ_TIMEOUT)
    if rc != 0 or not o.strip():
        raise Refused("policy", EX_POLICY, "the site is not running (start it first)")


def _frappe(site, args, timeout=600):
    return _compose(site, ["exec", "-T", "backend", "python", "-m", "frappe.utils.bench_helper", "frappe", "--site", site] + args, timeout)


def v_site_check(cfg, uid, pos, opts, audit):
    site = pos[0]
    doc = _site_ready(site)
    if doc.get("state") != "ready":
        raise Refused("policy", EX_POLICY, "the site is %s" % doc.get("state"))
    _running_backend(site)
    rc, o, e = _compose(site, ["exec", "-T", "backend", "python", "-c", CHECK_SCRIPT, site], 300)
    try:
        r = json.loads(o.decode().strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise Refused("check", EX_INTERNAL, "the site check failed: " + (o + e).decode("utf-8", "replace").strip()[-200:])
    _health(doc)
    out(dict({k: r.get(k) for k in ("users", "doctypes", "tables", "installedApps", "maintenance", "scheduler")}, ok=True, site=site, ping=True))


def v_site_maint(cfg, uid, pos, opts, audit):
    site, action = pos
    audit.set(site=site, action=action)
    doc = _site_ready(site)
    if doc.get("state") != "ready":
        raise Refused("policy", EX_POLICY, "the site is %s" % doc.get("state"))
    _running_backend(site)
    text = ""
    for args in MAINT_CMDS[action]:
        rc, o, e = _frappe(site, args)
        text += (o + e).decode("utf-8", "replace")
        if rc != 0:
            raise Refused("maint", EX_INTERNAL, "%s failed: %s" % (" ".join(args), text.strip()[-300:]))
    if action.startswith("maintenance-"):
        _set_site(site, maintenanceMode=action == "maintenance-on")
        # running workers keep the site configuration they read: restart the web backend so the mode applies now
        rc, o, e = _compose(site, ["restart", "backend", "websocket"], 300)
        if rc != 0:
            raise Refused("maint", EX_INTERNAL, "maintenance mode was set but the backend did not restart: " + (o + e).decode("utf-8", "replace").strip()[-200:])
        _rewrite_nginx(doc)  # sites created before 1.0.0: the current configuration, and the reload resolves the backend again
        _health(_site(site))
    if action.startswith("scheduler-"):
        _set_site(site, schedulerPaused=action == "scheduler-off")
    out({"ok": True, "site": site, "action": action, "output": text.strip()[-1000:]})


def _maint_start(site, maint, audit):
    audit.set(site=site, **maint)
    with _Lock(SITES_ROOT + "/.lock"):
        doc = _site_ready(site)
        if doc.get("state") != "ready":
            raise Refused("policy", EX_POLICY, "the site is %s; %s needs a ready site" % (doc.get("state"), maint["action"]))
        app = maint.get("app")
        if app:
            image_apps = _image_apps(doc["hash12"])
            installed = list(doc.get("apps") or [])
            if app == "frappe":
                raise Refused("policy", EX_POLICY, "frappe itself cannot be installed or removed")
            if maint["action"] == "install-app" and app not in image_apps:
                raise Refused("policy", EX_POLICY, "%s is not in the site's image (add it to the profile, build, then Update Site)" % app)
            if maint["action"] == "install-app" and app in installed:
                raise Refused("policy", EX_POLICY, "%s is already installed on %s" % (app, site))
            if maint["action"] == "uninstall-app" and app not in installed:
                raise Refused("policy", EX_POLICY, "%s is not installed on %s" % (app, site))
        res = _start_job(site, "maintaining", "queued", maint=maint)
    out(res)


def v_site_migrate(cfg, uid, pos, opts, audit):
    _maint_start(pos[0], {"action": "migrate"}, audit)


def v_site_app_install(cfg, uid, pos, opts, audit):
    _maint_start(pos[0], {"action": "install-app", "app": pos[1]}, audit)


def v_site_app_uninstall(cfg, uid, pos, opts, audit):
    _maint_start(pos[0], {"action": "uninstall-app", "app": pos[1]}, audit)


def _maint_run(site, doc, d, log):
    m = doc.get("maint") or {}
    action, app = m.get("action"), m.get("app")
    label = action + (" " + app if app else "")
    cmd = {"migrate": ["migrate"], "install-app": ["install-app", str(app)], "uninstall-app": ["uninstall-app", str(app), "--yes", "--no-backup"]}.get(action)
    compose = [DOCKER, "compose", "-p", doc["project"], "-f", d + "/compose.yaml", "--project-directory", d]
    if not cmd:
        _set_site(site, state="ready", step="done", message="unknown maintenance job", maint=None)
        raise Refused("internal", EX_INTERNAL, "unknown maintenance job")
    try:
        _set_site(site, step="backup before " + label)
        if doc["mode"] == "economy":
            docker(["start", SHARED_DB], CHANGE_TIMEOUT)
        _run_logged(log, compose + ["up", "-d"], DOCKER_ENV, 600)
        pre = os.path.basename(_backup_site(doc, "pre-maint", log))
    except Refused as e:  # nothing changed yet
        _set_site(site, state="ready", step="done", message="%s not started: %s" % (label, e.message), maint=None)
        log.write("%s NOT STARTED: %s\n" % (label.upper(), e.message))
        raise
    try:
        _set_site(site, step="stop background jobs")
        _run_logged(log, compose + ["stop", "worker", "scheduler"], DOCKER_ENV, 600)
        _set_site(site, step=label)
        if _run_logged(log, compose + ["exec", "-T", "backend", "python", "-m", "frappe.utils.bench_helper", "frappe", "--site", site] + cmd, DOCKER_ENV, 7200) != 0:
            raise Refused(action, EX_INTERNAL, "%s failed (see the log)" % label)
        apps = list(doc.get("apps") or [])
        if action == "install-app":
            _set_site(site, apps=apps + [app])
        elif action == "uninstall-app":
            _set_site(site, apps=[a for a in apps if a != app])
        _set_site(site, step="start")
        if _run_logged(log, compose + ["up", "-d", "--remove-orphans"], DOCKER_ENV, 600) != 0:
            raise Refused("compose", EX_INTERNAL, "could not start the site")
        _health(doc)
        _set_site(site, state="ready", step="done", message="%s done (backup before it: %s)" % (label, pre), maint=None, finishedAt=_now_iso())
        log.write("%s DONE (backup %s)\n" % (label.upper(), pre))
        return 0
    except Refused as e:
        _run_logged(log, compose + ["stop"] + APP_SERVICES, DOCKER_ENV, 600)
        _set_site(site, state="update-failed", maint=None, finishedAt=_now_iso(),
                  message="%s failed: %s — the site is stopped; restore %s to go back" % (label, e.message, pre))
        log.write("%s FAILED: %s\n" % (label.upper(), e.message))
        raise


HANDLERS_PHASE9 = {
    "vault-init": v_vault_init,
    "vault-status": v_vault_status,
    "vault-authorize": v_vault_authorize,
    "vault-revoke": v_vault_revoke,
    "vault-list": v_vault_list,
    "vault-verify": v_vault_verify,
    "vault-read": v_vault_read,
    "vault-delete": v_vault_delete,
    "vault-retention": v_vault_retention,
    "vault-receive": v_vault_receive,
    "offsite-key": v_offsite_key,
    "offsite-config": v_offsite_config,
    "offsite-status": v_offsite_status,
    "offsite-test": v_offsite_test,
    "offsite-push": v_offsite_push,
    "offsite-run": v_offsite_run,
    "offsite-disable": v_offsite_disable,
    "backup-import": v_backup_import,
    "backup-copy": v_backup_copy,
    "site-check": v_site_check,
    "site-maint": v_site_maint,
    "site-migrate": v_site_migrate,
    "site-app-install": v_site_app_install,
    "site-app-uninstall": v_site_app_uninstall,
}



# ---------------------------------------------------------------- Phase 10: image transfer, dev sites, staging
# Promote = the SAME image on another server: `docker save` here, the file travels through the extension (chunks, sha256),
# `docker load` there only after the archive is checked (one repository tag: baron/frappe:<hash12>, Baron labels).
IMAGES_DIR = ROOT + "/var/lib/baron/images"
IMAGE_MAX = 30 * 1024 ** 3
DEV_DIRNAME = "baron-dev"

RE.update({
    "ikind": re.compile(r"image|manifest"),
    "onoff": re.compile(r"on|off"),
})

VERBS.update({
    "image-export": ("change", ["hash12"], {}),
    "image-read": ("read", ["hash12", "ikind"], {}),
    "image-upload": ("read", ["hash12", "ikind", "chunk"], {}),  # stdin: base64 of the chunk (staging only)
    "image-import": ("change", ["hash12", "hex64"], {}),
    "image-export-drop": ("change", ["hash12"], {}),
    "site-dev": ("change", ["site", "apps"], {}),
    "site-dev-build": ("change", ["site"], {}),
    "site-staging": ("change", ["site", "onoff"], {}),
})


def _image_files(h, incoming=False):
    d = IMAGES_DIR + ("/incoming" if incoming else "")
    return d, "%s/%s.tar.gz" % (d, h), "%s/%s.json" % (d, h)


def v_image_export(cfg, uid, pos, opts, audit):
    h = pos[0]
    audit.set(hash12=h)
    _image_apps(h)  # a Baron image of this template
    man = _read_json(_build_dir(h) + "/manifest.json")
    if not isinstance(man, dict) or man.get("image") != "baron/frappe:" + h:
        raise Refused("not-found", EX_POLICY, "baron/frappe:%s has no build manifest on this server" % h)
    d, tgz, mj = _image_files(h)
    os.makedirs(d, mode=0o700, exist_ok=True)
    if _free(d)[0] < max(int(man.get("sizeBytes") or 0), 1024 ** 3) + 2 * 1024 ** 3:
        raise Refused("resources", EX_POLICY, "not enough free disk to export the image")
    tmp = tgz + ".tmp"
    with open(tmp, "wb") as f:
        save = subprocess.Popen([DOCKER, "image", "save", "baron/frappe:" + h], env=DOCKER_ENV, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
        gz = subprocess.run(["/bin/gzip", "-1"], stdin=save.stdout, stdout=f, timeout=7200, close_fds=True)
        save.wait()
    if save.returncode != 0 or gz.returncode != 0:
        _rm(tmp)
        raise Refused("export", EX_INTERNAL, "docker image save failed")
    os.chmod(tmp, 0o600)
    os.rename(tmp, tgz)
    # the profile revision travels with the image: backups on the other server then still carry it (Phase 9 restore on a new server)
    prof = man.get("profile") or {}
    rev = man.get("profileRevision") or (_read_json("%s/%s/rev-%s.json" % (PROFILES_DIR, prof.get("id"), prof.get("revision"))) if prof.get("id") else None)
    _write_json(mj, dict(man, **({"profileRevision": rev} if isinstance(rev, dict) and rev.get("hash") == prof.get("hash") else {})), 0o600)
    out({"ok": True, "hash12": h, "size": os.path.getsize(tgz), "sha256": _sha256(tgz), "imageId": man.get("imageId")})


def v_image_read(cfg, uid, pos, opts, audit):
    h, kind = pos
    _, tgz, mj = _image_files(h)
    path = tgz if kind == "image" else mj
    if not os.path.isfile(path) or os.path.islink(path):
        raise Refused("not-found", EX_POLICY, "no exported image %s (Export it first)" % h)
    import base64
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(3 * 65536), b""):
            sys.stdout.write(base64.b64encode(chunk).decode() + "\n")
    sys.stdout.flush()
    return 0


def v_image_upload(cfg, uid, pos, opts, audit):
    """One chunk (base64 on stdin) of an incoming image or its manifest; chunks in order. Nothing is loaded before image-import."""
    import base64
    h, kind, chunk = pos
    d, tgz, mj = _image_files(h, incoming=True)
    os.makedirs(d, mode=0o700, exist_ok=True)
    for other in os.listdir(d):  # interrupted transfers are discarded after 24 hours
        if not other.startswith(h) and time.time() - os.path.getmtime(d + "/" + other) > 24 * 3600:
            _rm(d + "/" + other)
    path = tgz if kind == "image" else mj
    prog = _read_json(path + ".progress") or {}
    # 1.12.1: chunk 0 always starts the file again — an interrupted earlier transfer must not block a new one
    if int(chunk) != 0 and int(chunk) != prog.get("next", 0):
        raise Refused("bad-argument", EX_USAGE, "chunk %s out of order (expected %d)" % (chunk, prog.get("next", 0)))
    if int(chunk) == 0:
        _rm(path)
        _rm(path + ".progress")
    data = b""
    while len(data) < 23 * 1024 * 1024:
        r, _, _ = select.select([0], [], [], 30.0)
        if not r:
            break
        c = os.read(0, 1 << 20)
        if not c:
            break
        data += c
    try:
        raw = base64.b64decode(data, validate=False)
    except ValueError:
        raise Refused("bad-argument", EX_USAGE, "chunk is not base64")
    size = (os.path.getsize(path) if os.path.exists(path) else 0) + len(raw)
    if size > (IMAGE_MAX if kind == "image" else 4 * 1024 * 1024):
        raise Refused("resources", EX_POLICY, "upload too large")
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600), "ab") as f:
        f.write(raw)
    _write_json(path + ".progress", {"next": int(chunk) + 1}, 0o600)
    out({"ok": True, "chunk": int(chunk), "bytes": len(raw)})


def _image_archive_tags(tgz):
    """RepoTags of a `docker save` archive, read from its manifest.json without extracting anything."""
    import tarfile
    try:
        with tarfile.open(tgz, "r:gz") as t:
            for m in t:
                if m.name == "manifest.json" and m.isfile() and m.size < 1 << 20:
                    return [tag for e in json.loads(t.extractfile(m).read()) for tag in (e.get("RepoTags") or [])]
    except (tarfile.TarError, OSError, ValueError, EOFError):
        return None
    return None


def v_image_import(cfg, uid, pos, opts, audit):
    h, sha = pos
    audit.set(hash12=h)
    d, tgz, mj = _image_files(h, incoming=True)
    try:
        if not os.path.isfile(tgz) or not os.path.isfile(mj):
            raise Refused("not-found", EX_POLICY, "no uploaded image %s" % h)
        if _sha256(tgz) != sha:
            raise Refused("upload", EX_POLICY, "the uploaded image does not match its checksum")
        man = _read_json(mj)
        if not isinstance(man, dict) or man.get("image") != "baron/frappe:" + h or not str((man.get("profile") or {}).get("hash", "")).startswith(h):
            raise Refused("upload", EX_POLICY, "the image manifest does not describe baron/frappe:" + h)
        tags = _image_archive_tags(tgz)
        if tags != ["baron/frappe:" + h]:
            raise Refused("upload", EX_POLICY, "the archive must contain exactly baron/frappe:%s (found %s)" % (h, tags))
        if _free(ROOT + "/var/lib/docker" if not ROOT else d)[0] < 3 * os.path.getsize(tgz) + 2 * 1024 ** 3:
            raise Refused("resources", EX_POLICY, "not enough free disk to load the image")
        with open(tgz, "rb") as f:
            gz = subprocess.Popen(["/bin/gzip", "-dc"], stdin=f, stdout=subprocess.PIPE, close_fds=True)
            p = subprocess.run([DOCKER, "image", "load", "-q"], stdin=gz.stdout, env=DOCKER_ENV, capture_output=True, timeout=7200, close_fds=True)
            gz.wait()
        if p.returncode != 0 or gz.returncode != 0:
            raise Refused("import", EX_INTERNAL, "docker image load failed: " + (p.stdout + p.stderr).decode("utf-8", "replace").strip()[-200:])
        apps = _image_apps(h)  # labels: Baron image, this hash, this template
        rc, o, _ = docker(["image", "inspect", "--format", "{{.Id}}", "baron/frappe:" + h], READ_TIMEOUT)
        if man.get("imageId") and o.decode().strip() != man["imageId"]:
            docker(["image", "rm", "baron/frappe:" + h], CHANGE_TIMEOUT)
            raise Refused("import", EX_POLICY, "the loaded image id differs from the manifest; it was removed again")
        bd = _build_dir(h)
        os.makedirs(bd, mode=0o755, exist_ok=True)
        _write_json(bd + "/manifest.json", dict(man, transferredAt=_now_iso()), 0o644)
        if (_status(h) or {}).get("state") != "done":
            _write_json(bd + "/status.json", {"hash12": h, "hash": man["profile"]["hash"], "profile": man["profile"].get("id"), "rev": man["profile"].get("revision"),
                                             "state": "done", "step": "done", "transferred": True, "finishedAt": _now_iso()}, 0o644)
        out({"ok": True, "hash12": h, "image": "baron/frappe:" + h, "apps": apps})
    finally:
        for f in (tgz, mj, tgz + ".progress", mj + ".progress"):
            try:
                os.unlink(f)
            except OSError:
                pass


def v_image_export_drop(cfg, uid, pos, opts, audit):
    _, tgz, mj = _image_files(pos[0])
    for f in (tgz, mj):
        try:
            os.unlink(f)
        except OSError:
            pass
    out({"ok": True, "hash12": pos[0], "dropped": True})


# ---- dev sites

def _dev_home(cfg):
    if ROOT:
        return ROOT + "/home/" + cfg["user"]
    import pwd
    return pwd.getpwnam(cfg["user"]).pw_dir


def _https_repo(url):
    """Push URL for VS Code's GitHub sign-in: git@github.com:o/r(.git) → https://github.com/o/r.git."""
    m = re.fullmatch(r"(?:ssh://)?git@github\.com[:/]([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(?:\.git)?", url or "")
    return "https://github.com/%s/%s.git" % m.groups() if m else url


def _dev_repos(doc):
    """App → (repository URL, branch) from the profile revision the site's image was built from."""
    prof = (_read_json(_build_dir(doc["hash12"]) + "/manifest.json") or {}).get("profile") or {}
    rev = _read_json("%s/%s/rev-%s.json" % (PROFILES_DIR, prof.get("id"), prof.get("revision"))) if prof.get("id") else None
    if not isinstance(rev, dict):
        return {}
    repos = {"frappe": (rev.get("framework") or {}).get("repoUrl"), **{a.get("name"): a.get("repoUrl") for a in rev.get("apps") or []}}
    branches = {"frappe": (rev.get("framework") or {}).get("branch"), **{a.get("name"): a.get("branch") for a in rev.get("apps") or []}}
    return {k: (v, branches.get(k)) for k, v in repos.items() if k and v}


def _dev_compose(text, doc):
    """Dev sites: the apps' working copies replace the image's apps/<app> in every Frappe container (frontend read-only for
    the assets), and gunicorn reloads on Python changes instead of preloading."""
    dev = doc.get("dev") or {}
    if not dev.get("apps"):
        return text
    mounts = "".join("    - %s/%s:%s/apps/%s\n" % (dev["dir"], a, BENCH, a) for a in dev["apps"])
    ro = "".join("      - %s/%s:%s/apps/%s:ro\n" % (dev["dir"], a, BENCH, a) for a in dev["apps"])
    text = text.replace("    - logs:%s/logs\n" % BENCH, "    - logs:%s/logs\n%s" % (BENCH, mounts), 1)
    text = text.replace("      - ./nginx.conf:/etc/baron/nginx.conf:ro\n", "      - ./nginx.conf:/etc/baron/nginx.conf:ro\n" + ro, 1)
    return text.replace('"--preload", "frappe.app:application"', '"--reload", "frappe.app:application"', 1)


def _npm_registry(h):
    """The npm registry the image was built with (its build manifest), else the public one."""
    npm = str(((_read_json(_build_dir(h) + "/manifest.json") or {}).get("sources") or {}).get("npm") or "")
    return npm if re.fullmatch(r"https?://[A-Za-z0-9.:/_-]{3,200}", npm) else "https://registry.npmjs.org"


def _dev_js_deps(doc, app, dest, log):
    """1.12.2: a dev copy of an application with its own JavaScript dependencies gets its node_modules (the image keeps
    them for frappe only), so Build Assets can run its `yarn run build`. In a throw-away container of the site image
    (yarn since baron-builder/4), as uid 1000, only the working copy mounted. → None, or why it was not done."""
    if not os.path.isfile(dest + "/package.json") or os.path.isdir(dest + "/node_modules"):
        return None
    h = doc["hash12"]
    argv = [DOCKER, "run", "--rm", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "1000:1000", "-e", "HOME=/tmp",
            "-v", "%s:%s/apps/%s" % (dest, BENCH, app), "-w", "%s/apps/%s" % (BENCH, app), "--entrypoint", "yarn", "baron/frappe:" + h,
            "install", "--non-interactive", "--registry", _npm_registry(h)] + (["--frozen-lockfile"] if os.path.isfile(dest + "/yarn.lock") else [])
    log.write("yarn install in the dev copy of %s\n" % app)
    if _run_logged(log, argv, DOCKER_ENV, 1800) != 0:
        return "%s: yarn install failed (see dev.log); its own assets cannot be built" % app
    return None


def _image_has_yarn(h):
    rc, _, _ = docker(["run", "--rm", "--network", "none", "--entrypoint", "sh", "baron/frappe:" + h, "-c", "command -v yarn"], 120, check=False)
    return rc == 0


def v_site_dev(cfg, uid, pos, opts, audit):
    """Turn a ready site on a TEST server into a dev site: each chosen app is copied out of the image (with its git history,
    at the image's exact commit) to ~<ssh user>/baron-dev/<site>/<app>, owned by the SSH user (Remote-SSH, git) and
    writable by the containers (uid 1000, ACL); developer_mode on."""
    site, apps_arg = pos
    audit.set(site=site, apps=apps_arg)
    if apps_arg == "none":
        raise Refused("bad-argument", EX_USAGE, "choose at least one application")
    with _Lock(SITES_ROOT + "/.lock"):
        doc = _site_ready(site)
        if doc.get("state") != "ready" or _is_drill(site):
            raise Refused("policy", EX_POLICY, "the site is %s" % doc.get("state"))
        if doc.get("dev"):
            raise Refused("policy", EX_POLICY, "%s is already a dev site (%s)" % (site, ", ".join(doc["dev"]["apps"])))
        apps = apps_arg.split(",")
        image_apps = _image_apps(doc["hash12"])
        for a in apps:
            if a not in image_apps or a not in ["frappe"] + list(doc.get("apps") or []):
                raise Refused("policy", EX_POLICY, "%s is not installed on %s" % (a, site))
        repos = _dev_repos(doc)
        uid_, gid_ = cfg["uid"], int(cfg.get("gid", cfg["uid"]))
        if uid_ != 1000 and not ROOT and not shutil.which("setfacl"):
            raise Refused("missing", EX_POLICY, "setfacl is needed so the containers can write the working copies (sudo apt install acl)")
        base = "%s/%s/%s" % (_dev_home(cfg), DEV_DIRNAME, doc["slug"])
        if os.path.exists(base):
            raise Refused("policy", EX_POLICY, "%s already exists (a previous dev copy?): move it away first" % base)
        os.makedirs(base, mode=0o755)
        for p in (os.path.dirname(base), base):
            if not ROOT:
                os.chown(p, uid_, gid_)
        log = os.fdopen(os.open(_site_dir(site) + "/dev.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640), "a", buffering=1)
        warnings = []
        has_yarn = _image_has_yarn(doc["hash12"])
        try:
            for a in apps:
                tar = subprocess.Popen([DOCKER, "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "1000:1000",
                                        "--entrypoint", "tar", "baron/frappe:" + doc["hash12"], "-C", BENCH + "/apps", "-cf", "-", a],
                                       env=DOCKER_ENV, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
                x = subprocess.run(["/bin/tar", "-x", "-C", base, "--no-same-owner"], stdin=tar.stdout, capture_output=True, timeout=1800, close_fds=True)
                tar.wait()
                if tar.returncode != 0 or x.returncode != 0 or not os.path.isdir("%s/%s" % (base, a)):
                    raise Refused("dev", EX_INTERNAL, "could not copy %s out of the image" % a)
                dest = "%s/%s" % (base, a)
                url, branch = repos.get(a, (None, None))
                if os.path.isdir(dest + "/.git") and url:
                    genv = {"PATH": "/usr/bin:/bin", "HOME": base, "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C"}
                    for argv in (["remote", "add", "origin", _https_repo(url)], ["checkout", "-q", "-B", branch or "main"]):
                        _run_logged(log, [GIT, "-C", dest] + argv, genv, 120)
                if not ROOT:
                    subprocess.run(["/bin/chown", "-R", "%d:%d" % (uid_, gid_), dest], capture_output=True, timeout=600, close_fds=True)
                    if uid_ != 1000:
                        subprocess.run(["setfacl", "-R", "-m", "u:1000:rwX,d:u:1000:rwX,d:u:%d:rwX" % uid_, dest], capture_output=True, timeout=600, close_fds=True)
                log.write("dev copy of %s → %s (%s)\n" % (a, dest, _https_repo(url) if url else "no repository known"))
                if has_yarn:
                    w = _dev_js_deps(doc, a, dest, log)
                    if w:
                        warnings.append(w)
            if not has_yarn:
                warnings.append("this site's image has no yarn (built before baron-builder/4): Python changes work; for Build Assets "
                                "make a New Revision of its profile and Update Site")
            doc = _set_site(site, dev={"apps": apps, "dir": base, "since": _now_iso(), "repos": {a: _https_repo(repos.get(a, (None,))[0]) for a in apps if repos.get(a)}})
            with open(_site_dir(site) + "/compose.yaml", "w") as f:
                f.write(_render_for(doc, doc["hash12"]))
            if _run_logged(log, [DOCKER, "compose", "-p", doc["project"], "-f", _site_dir(site) + "/compose.yaml", "--project-directory", _site_dir(site),
                                 "up", "-d", "--remove-orphans"], DOCKER_ENV, 600) != 0:
                raise Refused("compose", EX_INTERNAL, "could not restart the site with the working copies")
            _rewrite_nginx(doc)
            _health(doc)
            for args in (["set-config", "developer_mode", "1"], ["clear-cache"]):
                rc, o, e = _frappe(site, args)
                if rc != 0:
                    raise Refused("dev", EX_INTERNAL, "%s failed: %s" % (" ".join(args), (o + e).decode("utf-8", "replace").strip()[-200:]))
        except Refused:
            _set_site(site, dev=None)
            with open(_site_dir(site) + "/compose.yaml", "w") as f:
                f.write(_render_for(dict(doc, dev=None), doc["hash12"]))
            _compose(site, ["up", "-d", "--remove-orphans"], 600)
            raise
        finally:
            log.close()
    out({"ok": True, "site": site, "dir": base, "apps": apps, "repos": (_site(site) or {}).get("dev", {}).get("repos", {}), "warnings": warnings})


def v_site_dev_build(cfg, uid, pos, opts, audit):
    site = pos[0]
    doc = _site_ready(site)
    if not doc.get("dev"):
        raise Refused("policy", EX_POLICY, "%s is not a dev site" % site)
    _running_backend(site)
    if not _image_has_yarn(doc["hash12"]):
        raise Refused("policy", EX_POLICY, "the image of %s has no yarn (built before baron-builder/4), so its assets cannot be built: "
                      "make a New Revision of its profile, then Update Site, and Build Assets again" % site)
    log = os.fdopen(os.open(_site_dir(site) + "/dev.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640), "a", buffering=1)
    try:
        for a in doc["dev"]["apps"]:  # a copy made before 1.12.2 (or whose install failed) gets its dependencies now
            w = _dev_js_deps(doc, a, "%s/%s" % (doc["dev"]["dir"], a), log)
            if w:
                raise Refused("build", EX_INTERNAL, w)
    finally:
        log.close()
    # 1.12.2: not in the backend container — its memory limit (768 MiB on Small) is too small for esbuild on frappe's desk
    # bundles. A throw-away container of the site image: the site's volume, the working copies, no network, at most 3 GiB.
    mounts = ["-v", doc["project"] + "_sites:%s/sites" % BENCH]
    for a in doc["dev"]["apps"]:
        mounts += ["-v", "%s/%s:%s/apps/%s" % (doc["dev"]["dir"], a, BENCH, a)]
    text = ""
    log = os.fdopen(os.open(_site_dir(site) + "/dev.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640), "a", buffering=1)
    try:
        for a in doc["dev"]["apps"]:
            argv = [DOCKER, "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "1000:1000",
                    "--memory", "3g"] + mounts + ["-w", BENCH + "/sites", "--entrypoint", "python", "baron/frappe:" + doc["hash12"],
                                                 "-m", "frappe.utils.bench_helper", "frappe", "build", "--app", a]
            log.write("Build Assets: %s\n" % a)
            p = subprocess.run(argv, env=DOCKER_ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800, close_fds=True)
            o = p.stdout.decode("utf-8", "replace")
            log.write(o[-20000:] + "\n")
            text += o
            if p.returncode != 0:
                first = next((l for l in o.splitlines() if re.search(r"fatal error|out of memory|Error:|error:|ERROR", l)), "")
                raise Refused("build", EX_INTERNAL, "building the assets of %s failed%s (full output in %s/dev.log): %s"
                              % (a, " — " + first.strip()[:200] if first else "", _site_dir(site), o.strip()[-300:]))
    finally:
        log.close()
    _frappe(site, ["clear-cache"])
    _compose(site, ["restart", "frontend"], 120)
    out({"ok": True, "site": site, "apps": doc["dev"]["apps"], "output": text.strip()[-1500:]})


# ---- staging

STAGING_CMDS = [["set-config", "mute_emails", "1"], ["disable-scheduler"]]


def _staging_apply(site, log=None):
    for args in STAGING_CMDS:
        rc, o, e = _frappe(site, args)
        if log:
            log.write("staging: %s → rc %d\n" % (" ".join(args), rc))
        if rc != 0:
            raise Refused("staging", EX_INTERNAL, "%s failed: %s" % (" ".join(args), (o + e).decode("utf-8", "replace").strip()[-200:]))


def v_site_staging(cfg, uid, pos, opts, audit):
    """A staging copy never e-mails customers and runs no scheduled jobs; re-applied after every restore into it."""
    site, mode = pos
    audit.set(site=site, mode=mode)
    doc = _site_ready(site)
    if doc.get("state") != "ready":
        raise Refused("policy", EX_POLICY, "the site is %s" % doc.get("state"))
    _running_backend(site)
    if mode == "on":
        _staging_apply(site)
        _set_site(site, staging={"since": _now_iso()}, schedulerPaused=True)
    else:
        for args in (["set-config", "mute_emails", "0"], ["enable-scheduler"]):
            _frappe(site, args)
        _set_site(site, staging=None, schedulerPaused=False)
    out({"ok": True, "site": site, "staging": mode == "on"})


HANDLERS_PHASE10 = {
    "image-export": v_image_export,
    "image-read": v_image_read,
    "image-upload": v_image_upload,
    "image-import": v_image_import,
    "image-export-drop": v_image_export_drop,
    "site-dev": v_site_dev,
    "site-dev-build": v_site_dev_build,
    "site-staging": v_site_staging,
}

HANDLERS = {
    "version": v_version,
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
    "exec-shell": v_exec_shell,
    "build-start": v_build_start,
    "build-run": v_build_run,
    "build-status": v_build_status,
    "build-log": v_build_log,
    "build-cancel": v_build_cancel,
    "builder-prune": v_builder_prune,
    "site-list": v_site_list,
    "site-status": v_site_status,
    "site-log": v_site_log,
    "site-create": v_site_create,
    "site-run": v_site_run,
    "site-start": v_site_action("start"),
    "site-stop": v_site_action("stop"),
    "site-restart": v_site_action("restart"),
    "site-remove": v_site_remove,
    "proxy-status": v_proxy_status,
    "site-domain": v_site_domain,
    "site-domain-remove": v_site_domain_remove,
    "site-update": v_site_update,
    "site-rollback": v_site_rollback,
    "site-resize": v_site_resize,
    "images-unused": v_images_unused,
    "backup-list": v_backup_list,
    "backup-now": v_backup_now,
    "backup-run": v_backup_run,
    "backup-schedule": v_backup_schedule,
    "backup-verify": v_backup_verify,
    "backup-read": v_backup_read,
    "backup-upload": v_backup_upload,
    "backup-upload-finish": v_backup_upload_finish,
    "site-restore": v_site_restore,
    "backup-delete": v_backup_delete,
    "monitor": v_monitor,
    "site-logs": v_site_logs,
    "site-applog": v_site_applog,
    "tunnel-up": v_tunnel_up,
    "tunnel-down": v_tunnel_down,
    "site-tunnel": v_site_tunnel,
}
HANDLERS.update(HANDLERS_PHASE9)
HANDLERS.update(HANDLERS_PHASE10)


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
        audit.set(args=pos, flags=dict(opts))
        self_check()
        cfg = load_config()
        uid = caller_uid(cfg, verb)
        audit.set(uid=uid)
        rc = HANDLERS[verb](cfg, uid, pos, opts, audit) or 0
        audit.write("ok" if rc == 0 else "failed", rc)
        return rc
    except Refused as e:
        audit.write("refused" if e.rc in (EX_USAGE, EX_POLICY) else "failed", e.rc, e.code)
        sys.stdout.write(json.dumps({"ok": False, "code": e.code, "message": e.message}) + "\n")
        sys.stdout.flush()
        return e.rc
    except Exception as e:  # never leak a traceback with paths/values
        if ROOT and os.environ.get("BARON_HELPER_TEST_TRACE"):  # unprivileged tests only
            import traceback
            traceback.print_exc()
        audit.write("failed", EX_INTERNAL, "internal:" + type(e).__name__)
        sys.stdout.write(json.dumps({"ok": False, "code": "internal", "message": type(e).__name__}) + "\n")
        return EX_INTERNAL


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
