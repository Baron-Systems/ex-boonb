#!/usr/bin/python3 -IS
"""baron-helper — the ONLY way the Baron account reaches Docker (Baron Frappe Manager, Phase 4d.0, 0.5.2).

Runs as root through exactly one sudoers rule. It is NOT a general command executor:
  * a fixed verb table; every argument is validated against an allowlist grammar;
  * Docker is executed by absolute path with argv lists (never a shell) and a rebuilt, credential-free environment;
  * no `docker run`, no privileged/host-namespace/host-socket shells, no free commands;
  * every call is written to a root-only audit log (never secrets, env values or stream content).
Access model (0.5.2, like VS Code Remote-SSH): whoever can log in as the Baron account over SSH may use these fixed
operations; confirmations happen in the extension. There are no per-computer keys or signed approvals.

Standard library only; Python >= 3.10. Shebang flags are combined ("-IS"): Linux passes everything after the interpreter as ONE argument.
"""

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import select
import signal
import socket
import stat
import subprocess
import sys
import time

VERSION = "1.3.1"
POLICY_VERSION = 4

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
    if not ROOT:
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
# image baron/frappe:<hash12>. The Dockerfile is rendered from TEMPLATE below — never accepted from anyone. Sources are
# fetched by the helper itself (root, isolated git, deploy keys of 4b) into a root-only directory. The build runs in a
# transient systemd unit (survives SSH disconnects; cancel = stop the unit's cgroup) on a dedicated BuildKit builder whose
# network may reach the public internet but never private, loopback, link-local (cloud metadata), CGNAT or multicast
# addresses, nor the server itself (decision B). Temporary files and key copies are removed after every outcome.

TEMPLATE_VERSION = "baron-builder/1"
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

TEMPLATE = r'''# syntax=docker/dockerfile:1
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
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 git file ca-certificates tini \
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
  "dpkg": run("dpkg-query", "-W", "-f", "${Package}=${Version}\n", "chromium", "fonts-noto-core", "fonts-dejavu-core", "mariadb-client", "libmariadb3", "git", "tini", "file").splitlines(),
  "compilers": [p for p in ("/usr/bin/gcc", "/usr/bin/cc", "/usr/bin/make") if os.path.exists(p)],
  "tini": os.path.exists("/usr/bin/tini"), "setpriv": os.path.exists("/usr/bin/setpriv"),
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
    if b.get("version") != TEMPLATE_VERSION:
        raise Refused("policy", EX_POLICY, "profile was resolved for builder %s; this helper builds %s" % (str(b.get("version"))[:40], TEMPLATE_VERSION))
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
    return TEMPLATE.format(
        template=TEMPLATE_VERSION, profile=r["profileId"], rev=r["revision"], hash=r["hash"],
        base="%s/python:3.14-slim-trixie@%s" % (sources["registry"], r["builder"]["baseImageDigest"]),
        pypi=sources["pypi"], npm=sources["npm"], debian=sources["debian"],
        node_url="%s/v%s/%s" % (sources["nodeDist"], node_version, nt["file"]), node_sha256=nt["sha256"],
        pip_editables="".join(" -e apps/%s" % n for n in names), apps=" ".join(names),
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


def _scratch_config():
    """A fresh, empty, root-only DOCKER_CONFIG for one call or one build: buildx writes state there (e.g. .token_seed),
    and /etc/baron/docker-config must stay empty. Removed by the caller (_rm) after use."""
    d = run_dir("dockercfg") + "/" + secrets.token_hex(8)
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
    cfgdir = _scratch_config()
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
        with open(d + "/Dockerfile", "w") as f:
            f.write(render_dockerfile(r, sources))
        _set_status(h, state="building", step="build image")
        t1 = time.time()
        rc = _run_logged(log, [DOCKER, "buildx", "build", "--builder", BUILDER, "--load", "--progress=plain", "--provenance=false", "--sbom=false",
                               "--network", "default", "-t", "baron/frappe:" + h, "-f", d + "/Dockerfile", d + "/src"], _buildx_env(cfgdir), BUILD_TIMEOUT)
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
        for tool in ("tini", "setpriv"):
            if not ver.get(tool):
                problems.append(tool + " missing")
        if set(ver.get("apps", {})) != set(n for n, *_ in repos):
            problems.append("apps importable: %s" % sorted(ver.get("apps", {})))
        if problems:
            raise Refused("verify", EX_INTERNAL, "image verification failed: " + "; ".join(problems))
        rc, o, _ = docker(["image", "inspect", "--format", "{{.Id}} {{.Size}}", "baron/frappe:" + h], READ_TIMEOUT)
        image_id, size = (o.decode().split() + ["", "0"])[:2]
        manifest = {
            "schema": 1, "image": "baron/frappe:" + h, "imageId": image_id, "sizeBytes": int(size or 0), "builder": TEMPLATE_VERSION,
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
        for sub in ("src", "home"):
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
        audit.set(args=pos, flags=dict(opts))
        self_check()
        cfg = load_config()
        uid = caller_uid(cfg)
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
        audit.write("failed", EX_INTERNAL, "internal:" + type(e).__name__)
        sys.stdout.write(json.dumps({"ok": False, "code": "internal", "message": type(e).__name__}) + "\n")
        return EX_INTERNAL


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
