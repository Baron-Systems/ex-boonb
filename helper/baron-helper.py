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

VERSION = "1.2.0"
POLICY_VERSION = 3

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
