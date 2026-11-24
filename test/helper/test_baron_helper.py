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
            ("exec-shell", [None]),
        ]
        for verb, tmpl in positions:
            for bad in CORPUS:
                if verb == "volume-rm" and bad in ("C" * 64, "c" * 63, "c" * 65, "0", "100001", "1e999"):
                    continue  # syntactically valid volume names (they would reach `docker volume rm`, tested elsewhere)
                if verb == "imagetools-inspect" and tmpl[0] is None and re.fullmatch(r"[a-z0-9]+", bad):
                    continue  # a lowercase alphanumeric string is a valid registry host name
                args = [bad if a is None else a for a in tmpl]
                if "\x00" in bad:
                    continue  # the OS cannot pass NUL in argv; covered by the printable check
                rc, out, _ = self.h.run(verb, *args, stdin=b"")
                self.assertEqual(rc, 64, "%s %r → %d %s" % (verb, bad, rc, out))
        self.assertEqual(self.h.docker_calls(), [], "nothing reached docker")

    def test_flags_are_per_verb_and_never_free(self):
        for args in [["logs", CID, "10", "--privileged"], ["logs", CID, "10", "--since"], ["logs", CID, "10", "--follow", "--follow"],
                     ["logs", CID, "10", "--since", "$(id)"], ["exec-shell", CID, "--user", "root"], ["inventory", "--all"],
                     ["container-stop", "--", CID], ["version", "extra"]]:
            rc, _, _ = self.h.run(*args)
            self.assertEqual(rc, 64, args)
        self.assertEqual(self.h.docker_calls(), [])

    def test_exact_argv_for_read_verbs(self):
        self.assertEqual(self.h.run("logs", CID, "50", "--since", "10m")[0], 0)
        self.assertEqual(self.h.run("imagetools-inspect", "docker.io/library", "python:3.14-slim-trixie")[0], 0)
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
        os.chmod(os.path.join(self.h.root, "etc/baron"), 0o777)
        self.assertEqual(self.h.run("version")[0], 70)
        os.chmod(os.path.join(self.h.root, "etc/baron"), 0o755)
        rc, out, _ = self.h.run("version")
        self.assertEqual(rc, 0)
        v = json.loads(out)
        self.assertEqual(v["sha256"], hashlib.sha256(open(HELPER_SRC, "rb").read()).hexdigest())
        self.assertEqual((v["serverId"], v["user"]), (SERVER_ID, "baron"))
        self.assertNotIn("approvalKid", v)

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

    def test_invalid_config_refused(self):
        self.h.write_config(serverId="not-a-uuid")
        self.assertEqual(self.h.run("version")[0], 70)


class TestExecPolicy(Base):
    def test_unsafe_containers_refused(self):
        for cid in (PRIV, SOCK, HOSTPID, ETCRW):
            rc, out, _ = self.h.run("exec-shell", cid)
            self.assertEqual(rc, 65, out)
            self.assertIn("exec policy", out)
        self.assertFalse(any(c[:1] == ["exec"] for c in self.h.docker_calls()))

    def test_normal_container_gets_the_fixed_shell_only(self):
        rc, out, _ = self.h.run("exec-shell", CID)
        self.assertEqual(rc, 0, out)
        self.assertIn("exec-ok", out)
        self.assertEqual(self.h.docker_calls()[-1][:4], ["exec", "-it", "--", CID])
        self.assertEqual(self.h.run("exec-shell", CID, "--user", "root")[0], 64, "only --user frappe exists")
        self.assertEqual(self.h.run("exec-shell", CID, "sh", "-c", "id")[0], 64, "no command can be given")


class TestImagetools(Base):
    def test_metadata_and_obfuscated_ip_registries_refused(self):
        for reg in ["169.254.169.254", "169.254.170.2:80/x", "metadata", "metadata.google.internal", "instance-data",
                    "0251.0376.0251.0376", "2852039166", "169.254.43518", "0x7f000001", "0.0.0.0", "127.1"]:
            rc, out, _ = self.h.run("imagetools-inspect", reg, "python:3.14-slim-trixie")
            self.assertIn(rc, (64, 65), "%s → %d %s" % (reg, rc, out))
        self.assertEqual(self.h.docker_calls(), [])

    def test_private_registries_stay_possible(self):
        for reg in ["localhost:5000/mirror", "127.0.0.1:5000", "10.0.0.5", "registry.internal/x", "registry.example.com"]:
            rc, out, _ = self.h.run("imagetools-inspect", reg, "python:3.14-slim-trixie")
            self.assertEqual(rc, 0, "%s: %s" % (reg, out))

    def test_lookup_uses_a_fresh_empty_config_that_is_removed(self):
        for reg in ("docker.io/library", "registry.example.com:5000/mirror"):
            self.assertEqual(self.h.run("imagetools-inspect", reg, "python:3.14-slim-trixie")[0], 0)
            env = json.load(open(os.path.join(self.h.root, "docker-env.json")))
            self.assertIn("/run/baron-helper/dockercfg/", env["DOCKER_CONFIG"])
            self.assertFalse(os.path.exists(env["DOCKER_CONFIG"]), "per-call config removed")
        self.assertEqual(os.listdir(os.path.join(self.h.root, "etc/baron/docker-config")), [])


class TestRemovalRules(Base):
    def test_predefined_network_refused_and_missing_targets(self):
        self.assertEqual(self.h.run("network-rm", BRIDGE)[0], 65)
        self.assertEqual(self.h.run("network-rm", NET)[0], 0)
        missing = "9" * 64
        self.assertEqual(self.h.run("container-rm", missing)[0], 65)
        calls = self.h.docker_calls()
        self.assertIn(["network", "rm", "--", NET], calls)
        self.assertFalse(any(c[:2] == ["network", "rm"] and c[-1] == BRIDGE for c in calls))
        self.assertFalse(any("--force" in c or "-f" in c for c in calls))


class TestStreams(Base):
    def test_follow_stops_on_stdin_eof_and_leaves_no_process(self):
        p = subprocess.Popen([self.h.helper, "logs", CID, "10", "--follow"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=self.h.env())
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
        self.h.run("container-stop", "x")
        recs = self.h.audit()
        self.assertEqual([(r["verb"], r["result"]) for r in recs], [("version", "ok"), ("invalid", "refused"), ("container-stop", "refused")])
        self.assertEqual(recs[2]["code"], "bad-argument")
        mode = stat.S_IMODE(os.stat(os.path.join(self.h.root, "var/log/baron/helper.jsonl")).st_mode)
        self.assertEqual(mode, 0o600)


if __name__ == "__main__":
    unittest.main()
