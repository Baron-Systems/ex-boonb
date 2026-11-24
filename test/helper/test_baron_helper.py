"""Unit tests for helper/baron-helper.py (run: python3 -m unittest discover -s test/helper -v).

The helper runs UNPRIVILEGED in its test-root mode (BARON_HELPER_TEST_ROOT is honoured only when euid != 0) against
fake_docker.py, which records every argv. Runs on Python 3.10 (Ubuntu 22.04) and 3.12 (24.04).
"""
import base64
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import re
import time
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
HELPER_SRC = os.path.join(HERE, "..", "..", "helper", "baron-helper.py")
SERVER_ID = "6f1c2c0e-3d7a-4b4e-9a51-0d6c1e2f3a4b"
KEY = bytes(range(32))
KID = "0a1b2c3d"
CID = "c" * 64  # normal container
PRIV = "d" * 64  # privileged
SOCK = "e" * 64  # docker.sock mounted
HOSTPID = "f" * 64
ETCRW = "1" * 64
IMG = "sha256:" + "2" * 64
NET = "3" * 64
BRIDGE = "4" * 64


def container(cid, **hc):
    mounts = hc.pop("Mounts", [])
    return {"Id": cid, "Name": "/c-" + cid[:4], "State": {"Running": True}, "Config": {"Env": ["DB_PASSWORD=s3cr3t-value", "PATH=/usr/bin"]}, "HostConfig": hc, "Mounts": mounts}


STATE = {
    "containers": {
        CID: container(CID),
        PRIV: container(PRIV, Privileged=True),
        SOCK: container(SOCK, Mounts=[{"Type": "bind", "Source": "/var/run/docker.sock", "RW": True}]),
        HOSTPID: container(HOSTPID, PidMode="host"),
        ETCRW: container(ETCRW, Mounts=[{"Type": "bind", "Source": "/etc", "RW": True}]),
    },
    "images": [IMG],
    "networks": {NET: "site-net", BRIDGE: "bridge"},
    "volumes": ["site_db"],
}

# Injection / abuse corpus applied to every argument position.
CORPUS = [
    ";id", "$(id)", "`id`", "|id", "&&id", "a b", "a\nb", "a\x00b", "a\rb", "--privileged", "-v", "--mount=type=bind",
    "-e", "--entrypoint=/bin/sh", "../../etc/shadow", "/etc/shadow", "x" * 10000, "", "ﬁ", "‮", "{}", "*", "~root",
    "C" * 64, "c" * 63, "c" * 65, "sha256:" + "2" * 63, "1e999", "-1", "0", "100001",
]


OPENSSL = "/usr/bin/openssl"
PKCS8_ED25519_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _openssl(args, data=None):
    p = subprocess.run([OPENSSL] + args, input=data, capture_output=True, check=True, env={"PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null"})
    return p.stdout


def _write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def _priv_pem(seed):
    return b"-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(PKCS8_ED25519_PREFIX + seed) + b"\n-----END PRIVATE KEY-----\n"


def public_key(seed):
    """Raw 32-byte Ed25519 public key for a 32-byte seed (derived by OpenSSL, no Python crypto dependency)."""
    with tempfile.TemporaryDirectory() as d:
        k = os.path.join(d, "k.pem")
        _write(k, _priv_pem(seed))
        der = _openssl(["pkey", "-in", k, "-pubout", "-outform", "DER"])
    return der[-32:]


def ed25519_sign(seed, msg):
    with tempfile.TemporaryDirectory() as d:
        k, m = os.path.join(d, "k.pem"), os.path.join(d, "m")
        _write(k, _priv_pem(seed))
        _write(m, msg)
        return _openssl(["pkeyutl", "-sign", "-inkey", k, "-rawin", "-in", m])


def canonical(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign(key, kid, server, verb, args, flags, req, nonce, exp):
    msg = canonical({"v": 2, "kid": kid, "server": server, "verb": verb, "args": args, "flags": flags, "req": req, "nonce": nonce, "exp": exp})
    return "v2.%s.%s.%d.%s" % (kid, nonce, exp, b64u(ed25519_sign(key, msg.encode())))


class HelperEnv:
    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="baron-helper-test-")
        os.chmod(self.root, 0o755)
        for d in ("opt/baron/bin", "etc/baron", "usr/bin", "run"):
            os.makedirs(os.path.join(self.root, d), mode=0o755, exist_ok=True)
        for dirpath, dirs, _ in os.walk(self.root):
            for d in dirs:
                os.chmod(os.path.join(dirpath, d), 0o755)
        self.session = "1234:5678"
        self.helper = os.path.join(self.root, "opt/baron/bin/baron-helper")
        shutil.copyfile(HELPER_SRC, self.helper)
        os.chmod(self.helper, 0o755)
        os.makedirs(os.path.join(self.root, "etc/baron/docker-config"), mode=0o700)
        os.chmod(os.path.join(self.root, "etc/baron/docker-config"), 0o700)
        self.write_config()
        self.write_key(KID, b64u(public_key(KEY)))
        self.docker = os.path.join(self.root, "usr/bin/docker")
        shutil.copyfile(os.path.join(HERE, "fake_docker.py"), self.docker)
        os.chmod(self.docker, 0o755)
        self.log = os.path.join(self.root, "docker-argv.log")
        self.state = os.path.join(self.root, "docker-state.json")
        with open(self.state, "w") as f:
            json.dump(STATE, f)
        open(self.log, "w").close()

    def write_config(self, **over):
        cfg = {"schema": 1, "serverId": SERVER_ID, "user": "baron", "uid": os.geteuid(), "gid": os.getegid()}
        cfg.update(over)
        p = os.path.join(self.root, "etc/baron/helper.json")
        with open(p, "w") as f:
            json.dump(cfg, f)
        os.chmod(p, 0o644)

    def write_key(self, kid, pub, raw=None):
        p = os.path.join(self.root, "etc/baron/approval.json")
        with open(p, "w") as f:
            json.dump(raw if raw is not None else {"v": 2, "alg": "ed25519", "kid": kid, "pub": pub}, f)
        os.chmod(p, 0o600)

    def env(self):
        return {
            "BARON_HELPER_TEST_ROOT": self.root, "BARON_HELPER_TEST_DOCKER": self.docker,
            "FAKE_DOCKER_LOG": self.log, "FAKE_DOCKER_STATE": self.state, "PATH": "/usr/bin:/bin",
            "BARON_HELPER_TEST_SESSION": self.session,
        }

    def run(self, *args, stdin=b"", timeout=30):
        # Executed through its shebang exactly as sudo runs it in production (regression: "-I -S" in a shebang is ONE argument).
        p = subprocess.run([self.helper] + list(args), input=stdin, capture_output=True, env=self.env(), timeout=timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

    def docker_calls(self):
        with open(self.log) as f:
            return [json.loads(l) for l in f if l.strip()]

    def clear_calls(self):
        open(self.log, "w").close()

    def audit(self):
        p = os.path.join(self.root, "var/log/baron/helper.jsonl")
        if not os.path.exists(p):
            return []
        with open(p) as f:
            return [json.loads(l) for l in f if l.strip()]

    def audit_raw(self):
        p = os.path.join(self.root, "var/log/baron/helper.jsonl")
        return open(p).read() if os.path.exists(p) else ""

    def challenge(self):
        rc, out, _ = self.run("challenge")
        assert rc == 0, out
        return json.loads(out)

    def approval(self, verb, args, flags=None, key=KEY, kid=KID, server=SERVER_ID, exp_delta=0, req=None, nonce=None):
        c = self.challenge()
        req = req or str(uuid.uuid4())
        nonce = nonce or c["nonce"]
        exp = c["exp"] + exp_delta
        token = sign(key, kid, server, verb, args, flags or {}, req, nonce, exp)
        return (json.dumps({"req": req, "token": token}) + "\n").encode()

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.h = HelperEnv()

    def tearDown(self):
        self.h.close()


class TestGrammar(Base):
    def test_unknown_verbs_and_docker_passthrough_do_not_exist(self):
        for verb in ["run", "exec", "cp", "load", "tag", "pull", "push", "build", "compose", "system", "sh", "bash", "", "VERSION", "inventory;id"]:
            rc, out, _ = self.h.run(verb, "x")
            self.assertEqual(rc, 64, verb)
        self.assertEqual(self.h.docker_calls(), [])

    def test_injection_corpus_in_every_position(self):
        positions = [
            ("logs", [None, "10"]), ("logs", [CID, None]), ("imagetools-inspect", [None, "python:3.14-slim-trixie"]),
            ("imagetools-inspect", ["docker.io/library", None]), ("audit-tail", [None]),
            ("container-stop", [None]), ("image-rm", [None]), ("network-rm", [None]), ("volume-rm", [None]),
            ("exec-authorize", [None]), ("exec-shell", [CID, None]), ("approval-rotate", [None, "A" * 43]), ("approval-rotate", [KID, None]),
        ]
        for verb, tmpl in positions:
            for bad in CORPUS:
                if verb == "volume-rm" and bad in ("C" * 64, "c" * 63, "c" * 65, "0", "100001", "1e999"):
                    continue  # syntactically valid volume names (would still need an approval)
                if verb == "imagetools-inspect" and tmpl[0] is None and re.fullmatch(r"[a-z0-9]+", bad):
                    continue  # a lowercase alphanumeric string is a valid registry host name
                args = [bad if a is None else a for a in tmpl]
                if "\x00" in bad:
                    continue  # the OS cannot pass NUL in argv; covered by the printable check
                rc, out, _ = self.h.run(verb, *args, stdin=b"")
                self.assertIn(rc, (64, 66), "%s %r → %d %s" % (verb, bad, rc, out))
        self.assertEqual(self.h.docker_calls(), [], "nothing reached docker")

    def test_flags_are_per_verb_and_never_free(self):
        for args in [["logs", CID, "10", "--privileged"], ["logs", CID, "10", "--since"], ["logs", CID, "10", "--follow", "--follow"],
                     ["logs", CID, "10", "--since", "$(id)"], ["exec-authorize", CID, "--user", "root"], ["inventory", "--all"],
                     ["container-stop", "--", CID], ["version", "extra"]]:
            rc, _, _ = self.h.run(*args)
            self.assertEqual(rc, 64, args)
        self.assertEqual(self.h.docker_calls(), [])

    def test_exact_argv_for_read_verbs(self):
        stdin = self.h.approval("logs", [CID, "50"], {"since": "10m"})
        self.assertEqual(self.h.run("logs", CID, "50", "--since", "10m", stdin=stdin)[0], 0)
        stdin = self.h.approval("imagetools-inspect", ["docker.io/library", "python:3.14-slim-trixie"])
        self.assertEqual(self.h.run("imagetools-inspect", "docker.io/library", "python:3.14-slim-trixie", stdin=stdin)[0], 0)
        self.assertEqual(self.h.docker_calls(), [
            ["logs", "--timestamps", "--tail", "50", "--since", "10m", "--", CID],
            ["buildx", "imagetools", "inspect", "docker.io/library/python:3.14-slim-trixie", "--format", "{{.Manifest.Digest}}"],
        ])

    def test_docker_runs_with_a_rebuilt_environment(self):
        self.h.run("docker-info")
        env = json.load(open(os.path.join(self.h.root, "docker-env.json")))
        self.assertEqual(sorted(k for k in env if k not in ("PWD", "SHLVL", "_", "LC_CTYPE")), ["DOCKER_CONFIG", "HOME", "LC_ALL", "PATH"])
        self.assertTrue(env["DOCKER_CONFIG"].endswith("/etc/baron/docker-config"))
        self.assertNotIn("FAKE_DOCKER_LOG", env)
        self.assertNotIn("BARON_HELPER_TEST_ROOT", env)

    def test_inventory_redacts_env_values(self):
        rc, out, _ = self.h.run("inventory")
        self.assertEqual(rc, 0)
        self.assertIn("@@BARON@@ begin inspect", out)
        self.assertNotIn("s3cr3t-value", out)
        self.assertIn('"DB_PASSWORD"', out)
        self.assertNotIn("s3cr3t-value", self.h.audit_raw())


class TestIntegrity(Base):
    def test_shebang_runs_isolated(self):
        first = open(HELPER_SRC).readline().strip()
        self.assertEqual(first, "#!/usr/bin/python3 -IS")
        rc, out, err = self.h.run("version")
        self.assertEqual(rc, 0, err)

    def test_refuses_writable_or_symlinked_files(self):
        os.chmod(self.h.helper, 0o775)
        self.assertEqual(self.h.run("version")[0], 70)
        os.chmod(self.h.helper, 0o755)
        cfg = os.path.join(self.h.root, "etc/baron/helper.json")
        os.rename(cfg, cfg + ".real")
        os.symlink(cfg + ".real", cfg)
        self.assertEqual(self.h.run("version")[0], 70)
        os.unlink(cfg)
        os.rename(cfg + ".real", cfg)
        os.chmod(os.path.join(self.h.root, "etc/baron/approval.json"), 0o644)
        self.assertEqual(self.h.run("version")[0], 70)
        os.chmod(os.path.join(self.h.root, "etc/baron/approval.json"), 0o600)
        os.chmod(os.path.join(self.h.root, "etc/baron"), 0o777)
        self.assertEqual(self.h.run("version")[0], 70)
        os.chmod(os.path.join(self.h.root, "etc/baron"), 0o755)
        rc, out, _ = self.h.run("version")
        self.assertEqual(rc, 0)
        v = json.loads(out)
        self.assertEqual(v["sha256"], hashlib.sha256(open(HELPER_SRC, "rb").read()).hexdigest())
        self.assertEqual((v["serverId"], v["approvalKid"]), (SERVER_ID, KID))

    def test_docker_config_must_stay_empty(self):
        dc = os.path.join(self.h.root, "etc/baron/docker-config")
        with open(os.path.join(dc, "config.json"), "w") as f:
            json.dump({"credsStore": "evil"}, f)
        rc, out, _ = self.h.run("inventory")
        self.assertEqual(rc, 70)
        self.assertIn("must stay empty", out)
        os.unlink(os.path.join(dc, "config.json"))
        os.mkdir(os.path.join(dc, "cli-plugins"), 0o700)
        self.assertEqual(self.h.run("version")[0], 70, "any content, also directories")
        os.rmdir(os.path.join(dc, "cli-plugins"))
        self.assertEqual(self.h.run("version")[0], 0)
        self.assertEqual(self.h.docker_calls(), [])

    def test_legacy_or_malformed_approval_file_refused(self):
        self.h.write_key(None, None, raw={"kid": KID, "verifier": "0" * 64})  # 0.5.0 (HMAC verifier) format
        rc, out, _ = self.h.run("version")
        self.assertEqual(rc, 70)
        self.assertIn("re-register", out)
        self.h.write_key(None, None, raw={"v": 2, "alg": "ed25519", "kid": KID, "pub": b64u(public_key(KEY)), "extra": 1})
        self.assertEqual(self.h.run("version")[0], 70)

    def test_invalid_config_refused(self):
        self.h.write_config(serverId="not-a-uuid")
        self.assertEqual(self.h.run("version")[0], 70)


class TestApprovals(Base):
    def test_change_verbs_require_a_valid_approval(self):
        for verb, args in [("logs", [CID, "10"]), ("imagetools-inspect", ["docker.io/library", "python:3.14-slim-trixie"]), ("container-stop", [CID]), ("image-rm", [IMG]), ("network-rm", [NET]), ("volume-rm", ["site_db"]), ("exec-authorize", [CID]), ("approval-revoke", [])]:
            rc, out, _ = self.h.run(verb, *args, stdin=b"")
            self.assertEqual(rc, 66, verb)
        self.assertEqual(self.h.docker_calls(), [])

    def test_valid_approval_runs_exactly_once(self):
        stdin = self.h.approval("container-stop", [CID])
        rc, out, _ = self.h.run("container-stop", CID, stdin=stdin)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.h.docker_calls()[-1], ["stop", "--", CID])
        self.h.clear_calls()
        rc, out, _ = self.h.run("container-stop", CID, stdin=stdin)
        self.assertEqual(rc, 66)
        self.assertIn("approval-replayed", out)
        self.assertEqual(self.h.docker_calls(), [])

    def test_bound_to_operation_parameters_server_key_and_time(self):
        cases = [
            ("other verb", "container-restart", [CID], self.h.approval("container-stop", [CID])),
            ("other args", "container-stop", [PRIV], self.h.approval("container-stop", [CID])),
            ("other server", "container-stop", [CID], self.h.approval("container-stop", [CID], server="00000000-0000-4000-8000-000000000000")),
            ("wrong key", "container-stop", [CID], self.h.approval("container-stop", [CID], key=bytes(32))),
            ("wrong kid", "container-stop", [CID], self.h.approval("container-stop", [CID], kid="ffffffff")),
            ("expired", "container-stop", [CID], self.h.approval("container-stop", [CID], exp_delta=-1000)),
            ("exp beyond challenge", "container-stop", [CID], self.h.approval("container-stop", [CID], exp_delta=+60)),
            ("unknown nonce", "container-stop", [CID], self.h.approval("container-stop", [CID], nonce="A" * 22)),
        ]
        for name, verb, args, stdin in cases:
            rc, out, _ = self.h.run(verb, *args, stdin=stdin)
            self.assertEqual(rc, 66, "%s: %s" % (name, out))
        self.assertEqual(self.h.docker_calls(), [])

    def test_concurrent_replay_exactly_one_wins(self):
        stdin = self.h.approval("container-restart", [CID])
        results = []

        def go():
            results.append(self.h.run("container-restart", CID, stdin=stdin)[0])

        threads = [threading.Thread(target=go) for _ in range(12)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(sorted(results).count(0), 1, results)
        self.assertEqual(results.count(66), 11)
        self.assertEqual([c for c in self.h.docker_calls() if c[0] == "restart"], [["restart", "--", CID]])

    def test_payload_validation(self):
        good = json.loads(self.h.approval("container-stop", [CID]))
        for stdin in [b"not json\n", b'{"req":"x","token":"y"}\n', b"{" + b"a" * 5000 + b"}\n",
                      json.dumps(dict(good, extra=1)).encode() + b"\n",
                      json.dumps(dict(good, key=base64.b64encode(KEY).decode())).encode() + b"\n",  # 0.5.0 format: a secret is never accepted
                      json.dumps(dict(good, token=good["token"].replace("v2.", "v1.", 1))).encode() + b"\n",
                      json.dumps(dict(good, token=good["token"][:-2] + ("AA" if not good["token"].endswith("AA") else "BB"))).encode() + b"\n"]:
            self.assertEqual(self.h.run("container-stop", CID, stdin=stdin)[0], 66, stdin[:60])
        self.assertEqual(self.h.docker_calls(), [])

    def test_rotation_and_revocation(self):
        new_key, new_kid = bytes(range(1, 33)), "11223344"
        new_pub = b64u(public_key(new_key))
        stdin = self.h.approval("approval-rotate", [new_kid, new_pub])
        self.assertEqual(self.h.run("approval-rotate", new_kid, new_pub, stdin=stdin)[0], 0)
        stored = json.load(open(os.path.join(self.h.root, "etc/baron/approval.json")))
        self.assertEqual(stored, {"v": 2, "alg": "ed25519", "kid": new_kid, "pub": new_pub})
        self.assertEqual(self.h.run("container-stop", CID, stdin=self.h.approval("container-stop", [CID]))[0], 66, "old key no longer valid")
        self.assertEqual(self.h.run("container-stop", CID, stdin=self.h.approval("container-stop", [CID], key=new_key, kid=new_kid))[0], 0)
        self.assertEqual(self.h.run("approval-revoke", stdin=self.h.approval("approval-revoke", [], key=new_key, kid=new_kid))[0], 0)
        rc, out, _ = self.h.run("container-stop", CID, stdin=self.h.approval("container-stop", [CID], key=new_key, kid=new_kid))
        self.assertEqual(rc, 66)
        self.assertIn("approval-revoked", out)
        rc, out, _ = self.h.run("inventory")
        self.assertEqual(rc, 0, "reads keep working after revocation")

    def test_no_secret_reaches_the_server_and_nothing_is_left(self):
        stdin = self.h.approval("container-stop", [CID])
        self.h.run("container-stop", CID, stdin=stdin)
        self.h.run("container-stop", CID, stdin=self.h.approval("container-stop", [CID], key=bytes(32)))
        self.assertNotIn(KEY, stdin, "only the token travels; the private key never leaves the client")
        sig = json.loads(stdin)["token"].split(".")[-1]
        for dirpath, _, files in os.walk(self.h.root):
            for fn in files:
                p = os.path.join(dirpath, fn)
                if os.path.islink(p) or p == self.h.helper:
                    continue
                data = open(p, "rb").read()
                self.assertNotIn(KEY, data, p)
                self.assertNotIn(base64.b64encode(PKCS8_ED25519_PREFIX + KEY), data, p)
                self.assertNotIn(sig.encode(), data, p)
        self.assertEqual(os.listdir(os.path.join(self.h.root, "run/baron-helper/verify")), [], "verification files removed")
        audit = self.h.audit_raw()
        self.assertIn('"approval":"valid"', audit)
        self.assertNotIn(".v2.", audit)
        for rec in self.h.audit():
            self.assertNotIn("token", rec)
            self.assertNotIn("key", rec)

    def test_challenge_cap(self):
        for _ in range(32):
            self.h.challenge()
        rc, out, _ = self.h.run("challenge")
        self.assertEqual(rc, 75)


class TestExecPolicy(Base):
    def test_unsafe_containers_refused(self):
        for cid in (PRIV, SOCK, HOSTPID, ETCRW):
            rc, out, _ = self.h.run("exec-authorize", cid, stdin=self.h.approval("exec-authorize", [cid]))
            self.assertEqual(rc, 65, out)
            self.assertIn("exec policy", out)

    def test_ticket_bound_to_the_ssh_session(self):
        rc, out, _ = self.h.run("exec-authorize", CID, stdin=self.h.approval("exec-authorize", [CID]))
        self.assertEqual(rc, 0, out)
        ticket = json.loads(out)["ticket"]
        self.h.session = "9999:1"  # the ticket copied from `ps` and used from another session
        rc, out, _ = self.h.run("exec-shell", CID, ticket)
        self.assertEqual(rc, 66)
        self.assertIn("ticket-session", out)
        self.h.session = ""  # no SSH session at all (cron, su, ...)
        self.assertEqual(self.h.run("exec-shell", CID, ticket)[0], 66)
        self.h.session = "1234:5678"
        rc, out, _ = self.h.run("exec-shell", CID, ticket)
        self.assertEqual(rc, 0, "the foreign attempts did not burn the legitimate ticket: " + out)
        self.h.session = ""
        rc, out, _ = self.h.run("exec-authorize", CID, stdin=self.h.approval("exec-authorize", [CID]))
        self.assertEqual(rc, 65, "no ticket is issued outside an SSH session")

    def test_ticket_single_use_and_bound(self):
        rc, out, _ = self.h.run("exec-authorize", CID, stdin=self.h.approval("exec-authorize", [CID]))
        self.assertEqual(rc, 0, out)
        ticket = json.loads(out)["ticket"]
        self.assertEqual(self.h.run("exec-shell", PRIV, ticket)[0], 66, "ticket bound to the container")
        rc, out, _ = self.h.run("exec-authorize", CID, stdin=self.h.approval("exec-authorize", [CID]))
        ticket = json.loads(out)["ticket"]
        self.assertEqual(self.h.run("exec-shell", CID, ticket, "--user", "frappe")[0], 66, "ticket bound to the user flag")
        rc, out, _ = self.h.run("exec-authorize", CID, stdin=self.h.approval("exec-authorize", [CID]))
        ticket = json.loads(out)["ticket"]
        rc, out, _ = self.h.run("exec-shell", CID, ticket)
        self.assertEqual(rc, 0, out)
        self.assertIn("exec-ok", out)
        self.assertEqual(self.h.docker_calls()[-1][:4], ["exec", "-it", "--", CID])
        self.assertEqual(self.h.run("exec-shell", CID, ticket)[0], 66, "single use")
        self.assertNotIn(ticket, self.h.audit_raw())


class TestImagetools(Base):
    def test_metadata_and_obfuscated_ip_registries_refused(self):
        for reg in ["169.254.169.254", "169.254.170.2:80/x", "metadata", "metadata.google.internal", "instance-data",
                    "0251.0376.0251.0376", "2852039166", "169.254.43518", "0x7f000001", "0.0.0.0", "127.1"]:
            stdin = self.h.approval("imagetools-inspect", [reg, "python:3.14-slim-trixie"])
            rc, out, _ = self.h.run("imagetools-inspect", reg, "python:3.14-slim-trixie", stdin=stdin)
            self.assertIn(rc, (64, 65), "%s → %d %s" % (reg, rc, out))
        self.assertEqual(self.h.docker_calls(), [])

    def test_private_registries_stay_possible(self):
        for reg in ["localhost:5000/mirror", "127.0.0.1:5000", "10.0.0.5", "registry.internal/x", "registry.example.com"]:
            stdin = self.h.approval("imagetools-inspect", [reg, "python:3.14-slim-trixie"])
            rc, out, _ = self.h.run("imagetools-inspect", reg, "python:3.14-slim-trixie", stdin=stdin)
            self.assertEqual(rc, 0, "%s: %s" % (reg, out))

    def test_lookup_uses_a_fresh_empty_config_that_is_removed(self):
        for reg in ("docker.io/library", "registry.example.com:5000/mirror"):
            stdin = self.h.approval("imagetools-inspect", [reg, "python:3.14-slim-trixie"])
            self.assertEqual(self.h.run("imagetools-inspect", reg, "python:3.14-slim-trixie", stdin=stdin)[0], 0)
            env = json.load(open(os.path.join(self.h.root, "docker-env.json")))
            self.assertIn("/run/baron-helper/dockercfg/", env["DOCKER_CONFIG"])
            self.assertFalse(os.path.exists(env["DOCKER_CONFIG"]), "per-call config removed")
        self.assertEqual(os.listdir(os.path.join(self.h.root, "etc/baron/docker-config")), [])


class TestRemovalRules(Base):
    def test_predefined_network_refused_and_missing_targets(self):
        self.assertEqual(self.h.run("network-rm", BRIDGE, stdin=self.h.approval("network-rm", [BRIDGE]))[0], 65)
        self.assertEqual(self.h.run("network-rm", NET, stdin=self.h.approval("network-rm", [NET]))[0], 0)
        missing = "9" * 64
        self.assertEqual(self.h.run("container-rm", missing, stdin=self.h.approval("container-rm", [missing]))[0], 65)
        calls = self.h.docker_calls()
        self.assertIn(["network", "rm", "--", NET], calls)
        self.assertFalse(any(c[:2] == ["network", "rm"] and c[-1] == BRIDGE for c in calls))
        self.assertFalse(any("--force" in c or "-f" in c for c in calls))


class TestStreams(Base):
    def test_follow_stops_on_stdin_eof_and_leaves_no_process(self):
        stdin = self.h.approval("logs", [CID, "10"], {"follow": True})
        p = subprocess.Popen([self.h.helper, "logs", CID, "10", "--follow"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=self.h.env())
        p.stdin.write(stdin)
        p.stdin.flush()
        self.assertEqual(p.stdout.readline().strip(), b"line 1")
        pid = int(open(self.h.log + ".pid").read())
        os.kill(pid, 0)  # running
        p.stdin.close()  # client goes away
        p.wait(timeout=15)
        time.sleep(0.5)
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_hangup_stops_stream(self):
        import signal
        p = subprocess.Popen([self.h.helper, "events"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=self.h.env())
        self.assertEqual(p.stdout.readline().strip(), b"line 1")
        pid = int(open(self.h.log + ".pid").read())
        p.send_signal(signal.SIGHUP)
        p.wait(timeout=15)
        time.sleep(0.5)
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)


class TestAudit(Base):
    def test_every_call_is_recorded(self):
        self.h.run("version")
        self.h.run("run", "--privileged")
        self.h.run("container-stop", CID, stdin=b"")
        recs = self.h.audit()
        self.assertEqual([(r["verb"], r["result"]) for r in recs], [("version", "ok"), ("invalid", "refused"), ("container-stop", "refused")])
        self.assertEqual(recs[2]["code"], "approval-missing")
        mode = stat.S_IMODE(os.stat(os.path.join(self.h.root, "var/log/baron/helper.jsonl")).st_mode)
        self.assertEqual(mode, 0o600)


class TestVectors(unittest.TestCase):
    """Shared with test/unit/phase4d0.test.ts: the extension must produce byte-identical tokens and verifiers."""

    def test_vectors(self):
        self.assertEqual(b64u(public_key(KEY)), VECTOR_PUB)
        tok = sign(KEY, KID, SERVER_ID, "container-stop", [CID], {}, "11111111-2222-4333-8444-555555555555", "AAAAAAAAAAAAAAAAAAAAAA", 1900000000)
        self.assertEqual(tok, VECTOR_TOKEN)


VECTOR_PUB = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"  # RFC 8032-style raw key for seed 00..1f (03a107bf...)
VECTOR_TOKEN = "v2.0a1b2c3d.AAAAAAAAAAAAAAAAAAAAAA.1900000000.V86cb3eNjL_MXqyNsBtUUuhFPMFHjdWy8pDya2xaxFmYQjVOp5J7qOPMuUe8_hErpxrjDDNA4vGG4N_xAJbBBg"

if __name__ == "__main__":
    unittest.main()
