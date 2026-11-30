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


def canonical(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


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
            "BARON_HELPER_TEST_SESSION": self.session, "BARON_HELPER_TEST_TRACE": "1",
        }

    def run(self, *args, stdin=b"", timeout=30, extra_env=None):
        # Executed through its shebang exactly as sudo runs it in production (regression: "-I -S" in a shebang is ONE argument).
        env = dict(self.env(), **(extra_env or {}))
        p = subprocess.run([self.helper] + list(args), input=stdin, capture_output=True, env=env, timeout=timeout)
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


def _git(*args, cwd=None):
    env = {"PATH": "/usr/bin:/bin", "HOME": "/tmp", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x"}
    return subprocess.run(["git"] + list(args), cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()


def make_repo(path, name):
    os.makedirs(os.path.join(path, name), exist_ok=True)
    with open(os.path.join(path, "pyproject.toml"), "w") as f:
        f.write('[project]\nname = "%s"\n' % name)
    with open(os.path.join(path, name, "__init__.py"), "w") as f:
        f.write('__version__ = "16.0.0"\n')
    _git("init", "-q", path)
    _git("add", "-A", cwd=path)
    _git("commit", "-q", "-m", "init", cwd=path)
    return _git("rev-parse", "HEAD", cwd=path)


SOURCES = ["docker.io/library", "https://nodejs.org/dist", "https://pypi.org/simple", "https://registry.npmjs.org",
           "https://deb.debian.org/debian", "docker.io/moby/buildkit:buildx-stable-1"]


class TestBuild(Base):
    def setUp(self):
        super().setUp()
        repos = os.path.join(self.h.root, "repos")
        self.fw_commit = make_repo(os.path.join(repos, "frappe"), "frappe")
        self.erp_commit = make_repo(os.path.join(repos, "erpnext"), "erpnext")
        self.priv_commit = make_repo(os.path.join(repos, "private_app"), "private_app")
        dd = os.path.join(self.h.root, "opt/baron/secrets/deploy")
        os.makedirs(dd)
        self.key_secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE-DEPLOY-KEY-MATERIAL-123\n-----END OPENSSH PRIVATE KEY-----\n"
        with open(os.path.join(dd, "private-app"), "w") as f:
            f.write(self.key_secret)
        os.chmod(os.path.join(dd, "private-app"), 0o600)
        self.repos = repos
        st = json.load(open(self.h.state))
        st["verify"] = {"python": "3.14.10", "apps": {"frappe": "16.23.0", "erpnext": "16.20.1", "private_app": "1.0"}, "uid": 1000,
                        "chromium": "Chromium 156.0 built on Debian", "node": "v24.22.3", "wkhtmltopdf": None, "arabicFonts": ["Noto Naskh Arabic"],
                        "pip": ["frappe==16.23.0"], "dpkg": ["chromium=156"], "compilers": [], "assets": 7,
                        "tini": True, "setpriv": True, "nginx": True}
        json.dump(st, open(self.h.state, "w"))

    def profile(self, mutate=None, pid="p-erp-test", rev=1):
        fw = {"repoUrl": "file://%s/frappe" % self.repos, "branch": "version-16+", "commit": self.fw_commit}
        apps = [
            {"appId": "baron-erp", "name": "erpnext", "repoUrl": "file://%s/erpnext" % self.repos, "branch": "trade", "commit": self.erp_commit, "auth": "none",
             "frappeDependencies": {}, "requiredApps": []},
            {"appId": "private-app", "name": "private_app", "repoUrl": "file://%s/private_app" % self.repos, "branch": "main", "commit": self.priv_commit,
             "auth": "deployKey", "frappeDependencies": {}, "requiredApps": []},
        ]
        builder = {"version": "baron-builder/2", "arch": "amd64", "baseImage": "python:3.14-slim-trixie", "baseImageDigest": "sha256:" + "1" * 64,
                   "nodeTarball": {"file": "node-v24.22.3-linux-x64.tar.xz", "sha256": "2" * 64}}
        runtime = {"python": "3.14", "node": "24"}
        r = {"schema": 1, "profileId": pid, "name": "ERP test", "revision": rev, "createdAt": "x", "createdBy": "t", "framework": fw, "apps": apps,
             "runtime": runtime, "builder": builder, "validation": {"checkedAt": "x", "warnings": []}}
        if mutate:
            mutate(r)
        hi = {"builder": {"arch": r["builder"]["arch"], "baseImage": r["builder"]["baseImage"], "baseImageDigest": r["builder"]["baseImageDigest"],
                          "nodeTarballSha256": r["builder"]["nodeTarball"]["sha256"], "version": r["builder"]["version"]},
              "framework": {"commit": r["framework"]["commit"], "repo": r["framework"]["repoUrl"]},
              "apps": [{"commit": a["commit"], "name": a["name"], "repo": a["repoUrl"]} for a in r["apps"]], "runtime": r["runtime"]}
        r["hashInput"] = hi
        r["hash"] = hashlib.sha256(canonical(hi).encode()).hexdigest()
        d = os.path.join(self.h.root, "opt/baron/profiles", pid)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "rev-%d.json" % rev), "w") as f:
            json.dump(r, f)
        return r

    def build(self, pid="p-erp-test", rev="1", sources=None):
        return self.h.run("build-start", pid, rev, *(sources or SOURCES), timeout=120)

    def status(self, h):
        rc, out, _ = self.h.run("build-status", h)
        return json.loads(out)

    def test_private_sources_get_a_narrow_exception_metadata_loopback_and_the_server_never(self):
        r = self.profile()
        h = r["hash"][:12]
        dns = {"pypi.lan": ["10.20.0.5"], "registry.lan": ["192.168.50.2"], "meta.example": ["169.254.169.254"], "pub.example": ["203.0.113.7"],
               "lo.example": ["127.0.0.1"], "subnet.example": ["10.210.255.9"], "own.example": ["10.20.0.99"]}
        env = {"BARON_HELPER_TEST_DNS": json.dumps(dns), "BARON_HELPER_TEST_OWN": json.dumps(["203.0.113.7", "10.20.0.99"])}
        src = list(SOURCES)
        src[2] = "https://pypi.lan/simple"
        src[0] = "registry.lan:5000/mirror"
        rc, out, err = self.h.run("build-start", "p-erp-test", "1", *src, extra_env=env, timeout=120)
        self.assertEqual(rc, 0, out + err)
        st = self.status(h)
        self.assertEqual(st.get("state"), "done", (st, out, err))
        self.assertEqual(st["manifest"]["network"]["allowedSources"], ["10.20.0.5:443", "192.168.50.2:5000"])
        self.assertFalse(st["manifest"]["network"]["ipv6"])
        self.assertIn("--ipv6=false", json.load(open(self.h.state))["buildNetworkArgs"])
        # metadata, loopback, the build subnet and the server's own private address are refused before anything happens
        for host in ("meta.example", "lo.example", "subnet.example", "own.example"):
            src = list(SOURCES)
            src[2] = "https://%s/simple" % host
            rc, out, err = self.h.run("build-start", "p-erp-test", "1", *src, extra_env=env, timeout=60)
            self.assertEqual(rc, 65, host + out + err)
            self.assertIn("builds may never reach", out + err)
        # a public address needs no exception (and the server itself stays closed through INPUT)
        src = list(SOURCES)
        src[4] = "https://pub.example/debian"
        rc, out, err = self.h.run("build-start", "p-erp-test", "1", *src, extra_env=env, timeout=60)
        self.assertEqual((rc, json.loads(out)["state"]), (0, "exists"), out + err)

    def test_an_existing_build_network_with_ipv6_or_another_subnet_is_refused(self):
        self.profile()
        st = json.load(open(self.h.state))
        st["buildNetwork"] = "baron-build"
        st["buildNetworkInspect"] = "true 10.210.255.0/24 fd00::/64 \n"
        json.dump(st, open(self.h.state, "w"))
        self.build()
        s = self.status(self.profile()["hash"][:12])
        self.assertEqual(s["state"], "failed")
        self.assertIn("unexpected settings", s["message"])

    def test_build_from_a_saved_profile_renders_the_template_fetches_pinned_sources_and_writes_a_manifest(self):
        r = self.profile()
        h = r["hash"][:12]
        stale = os.path.join(self.h.root, "run/baron-helper/dockercfg/build-" + h)
        os.makedirs(stale, 0o700)  # left by a killed run of this revision
        os.chmod(os.path.dirname(stale), 0o700)
        os.chmod(os.path.dirname(os.path.dirname(stale)), 0o700)
        open(os.path.join(stale, ".token_seed"), "w").close()
        rc, out, err = self.build()
        self.assertEqual(rc, 0, out + err)
        st = self.status(h)
        self.assertEqual(st["state"], "done", st)
        man = st["manifest"]
        self.assertEqual(man["image"], "baron/frappe:" + h)
        self.assertEqual(man["commits"], {"frappe": self.fw_commit, "erpnext": self.erp_commit, "private_app": self.priv_commit})
        self.assertEqual(man["base"]["digest"], "sha256:" + "1" * 64)
        self.assertFalse(man["reproducible"])
        self.assertIn("Python dependencies are resolved at build time", man["note"])
        df = open(os.path.join(self.h.root, "last-Dockerfile")).read()
        self.assertIn("FROM docker.io/library/python:3.14-slim-trixie@sha256:" + "1" * 64 + " AS build", df)
        self.assertIn("https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz", df)
        self.assertIn("echo '" + "2" * 64 + "  /tmp/node.tar.xz' | sha256sum -c -", df)
        self.assertIn("PIP_INDEX_URL=https://pypi.org/simple", df)
        self.assertIn("-e apps/frappe -e apps/erpnext -e apps/private_app", df)
        self.assertIn('com.baronsystems.profile-hash="%s"' % r["hash"], df)
        self.assertNotIn("wkhtmltopdf", df)
        self.assertEqual(json.load(open(os.path.join(self.h.root, "last-context.json"))), ["erpnext", "frappe", "private_app"], "context = the fetched apps only")
        d = os.path.join(self.h.root, "var/lib/baron/build", h)
        self.assertEqual(sorted(os.listdir(d)), ["Dockerfile", "build.log", "manifest.json", "status.json"], "sources, key copies and spec removed")
        log = open(os.path.join(d, "build.log")).read()
        self.assertIn("fetched private_app @ " + self.priv_commit, log)
        for f in ("Dockerfile", "build.log", "manifest.json", "status.json"):
            self.assertNotIn("FAKE-DEPLOY-KEY-MATERIAL", open(os.path.join(d, f)).read(), f)
        self.assertEqual(os.listdir(os.path.join(self.h.root, "etc/baron/docker-config")), [], "docker-config stays empty (buildx wrote its token seed elsewhere)")
        self.assertEqual(os.listdir(os.path.join(self.h.root, "run/baron-helper/dockercfg")), [], "per-build Docker config removed")
        # second request for the same content: the image is reused
        rc, out, _ = self.build()
        self.assertEqual(json.loads(out)["state"], "exists")

    def test_layered_builder_3_one_layer_per_app_in_order_and_git_from_its_own_context(self):
        r = self.profile(lambda r: r["builder"].__setitem__("version", "baron-builder/3"))
        h = r["hash"][:12]
        rc, out, err = self.build()
        self.assertEqual(rc, 0, out + err)
        st = self.status(h)
        self.assertEqual(st["state"], "done", st)
        self.assertEqual(st["manifest"]["builder"], "baron-builder/3")
        df = open(os.path.join(self.h.root, "last-Dockerfile")).read()
        self.assertNotIn("-e apps/frappe -e apps/erpnext", df, "no single install of every app")
        self.assertNotIn("{", df.split("FROM ", 1)[1].split("LABEL")[0].replace("{}", "").replace("'{{}}'", ""), "every placeholder rendered")
        pos = [df.index("COPY --chown=frappe:frappe apps/%s ./apps/%s\n" % (n, n)) for n in ("frappe", "erpnext", "private_app")]
        self.assertEqual(pos, sorted(pos), "frappe first, then the profile's order")
        for n in ("frappe", "erpnext", "private_app"):
            self.assertIn("frappe build --app %s --production" % n, df)
            self.assertIn("COPY --from=gitdirs --chown=frappe:frappe %s ./apps/%s/.git" % (n, n), df)
        self.assertLess(df.index("frappe build --app private_app"), df.index("COPY --from=gitdirs"), ".git after every app layer")
        self.assertIn('com.baronsystems.builder="baron-builder/3"', df)
        g = json.load(open(os.path.join(self.h.root, "last-gitctx.json")))
        self.assertTrue(g["argv"])
        self.assertEqual(g["dirs"], ["erpnext", "frappe", "private_app"])
        self.assertTrue(all(g["heads"].values()), g)
        self.assertEqual(g["gitInTree"], [], "work trees without .git: a new fetch does not invalidate the cache")
        d = os.path.join(self.h.root, "var/lib/baron/build", h)
        self.assertEqual(sorted(os.listdir(d)), ["Dockerfile", "build.log", "manifest.json", "status.json"], "git context removed too")

    def test_builder_2_revisions_still_build_the_old_way(self):
        r = self.profile()
        rc, out, err = self.build()
        self.assertEqual(rc, 0, out + err)
        df = open(os.path.join(self.h.root, "last-Dockerfile")).read()
        self.assertIn("-e apps/frappe -e apps/erpnext -e apps/private_app", df)
        self.assertNotIn("gitdirs", df)
        g = json.load(open(os.path.join(self.h.root, "last-gitctx.json")))
        self.assertFalse(g["argv"])
        self.assertEqual(g["gitInTree"], ["erpnext", "frappe", "private_app"])
        self.assertEqual(self.status(r["hash"][:12])["manifest"]["builder"], "baron-builder/2")

    def test_tampered_or_unsupported_profiles_are_refused(self):
        r = self.profile()
        path = os.path.join(self.h.root, "opt/baron/profiles/p-erp-test/rev-1.json")
        doc = json.load(open(path))
        doc["apps"][0]["commit"] = "f" * 40  # content no longer matches its hash
        json.dump(doc, open(path, "w"))
        rc, out, _ = self.build()
        self.assertEqual(rc, 65, out)
        self.assertIn("failed verification", out)
        for mutate, why in [
            (lambda r: r["runtime"].__setitem__("python", "3.12"), "Python 3.14"),
            (lambda r: r["builder"].__setitem__("version", "baron-builder/0"), "builder"),
            (lambda r: r["builder"]["nodeTarball"].__setitem__("file", "node-v24.22.3-linux-arm64.tar.xz"), "linux-x64"),
            (lambda r: r["apps"][0].__setitem__("repoUrl", "file:///x; touch /tmp/pwned"), "invalid"),
            (lambda r: r["apps"][0].__setitem__("name", "Erp Next"), "invalid"),
            (lambda r: r["apps"].append(dict(r["apps"][0])), "twice"),
            (lambda r: r["apps"][1].__setitem__("appId", "../../etc/shadow"), "access mode"),
            (lambda r: r["apps"][1].__setitem__("repoUrl", "git@-oProxyCommand=touch:/tmp/pwned"), "invalid"),
            (lambda r: r["apps"][1].__setitem__("repoUrl", "git@host:-uploadpack=x"), "invalid"),
            (lambda r: r["apps"][1].__setitem__("repoUrl", "git@host:/srv/../etc/x.git"), "invalid"),
            (lambda r: r["apps"][1].__setitem__("repoUrl", "ext::sh -c touch% /tmp/pwned"), "invalid"),
        ]:
            self.profile(mutate)
            rc, out, _ = self.build()
            self.assertEqual(rc, 65, "%s: %s" % (why, out))
            self.assertIn(why, out)
        self.assertEqual(self.build("p-nothere", "1")[0], 65)
        self.assertFalse(os.path.exists("/tmp/pwned"))
        # every URL form the extension's registry accepts (4b) passes the grammar (regression: scp-like absolute path)
        for url in ("git@192.168.122.15:/srv/git/private_build.git", "ssh://git@git.example.com:2222/org/app.git", "deploy@git.example.com:org/app"):
            self.profile(lambda r, u=url: r["apps"][1].__setitem__("repoUrl", u))
            rc, out, _ = self.build()
            self.assertNotIn("app entry is invalid", out, url)

    def test_sources_are_validated(self):
        self.profile()
        for i, bad in [(2, "http://pypi.org/simple"), (2, "https://user:pw@pypi.org/simple"), (4, "https://deb.debian.org/debian;id"),
                       (0, "169.254.169.254"), (0, "metadata.google.internal"), (5, "docker.io/moby/buildkit"), (5, "docker.io/moby/buildkit:$(id)")]:
            src = list(SOURCES)
            src[i] = bad
            rc, out, _ = self.build(sources=src)
            self.assertIn(rc, (64, 65), "%r → %d %s" % (bad, rc, out))
        self.assertFalse(os.path.exists(os.path.join(self.h.root, "var/lib/baron/build")) and os.listdir(os.path.join(self.h.root, "var/lib/baron/build")))

    def test_failed_build_is_reported_and_cleaned_up(self):
        r = self.profile()
        h = r["hash"][:12]
        st = json.load(open(self.h.state))
        st["buildMode"] = "fail"
        json.dump(st, open(self.h.state, "w"))
        rc, out, _ = self.build()
        s = self.status(h)
        self.assertEqual(s["state"], "failed")
        self.assertIn("docker build failed", s["message"])
        d = os.path.join(self.h.root, "var/lib/baron/build", h)
        self.assertEqual(sorted(os.listdir(d)), ["Dockerfile", "build.log", "status.json"])
        rc, log, _ = self.h.run("build-log", h)
        self.assertIn("ERROR: failed to solve", log)
        self.assertIn("FAILED: docker build failed", log)

    def test_verification_failures_fail_the_build(self):
        for bad in ({"uid": 0}, {"wkhtmltopdf": "/usr/bin/wkhtmltopdf"}, {"compilers": ["/usr/bin/gcc"]}, {"python": "3.12.1"}, {"chromium": "unavailable"}, {"tini": False}, {"arabicFonts": []}):
            self.h.close()
            self.h = HelperEnv()
            self.setUp_repos_again()
            r = self.profile()
            st = json.load(open(self.h.state))
            v = {"python": "3.14.10", "apps": {"frappe": "16", "erpnext": "16", "private_app": "1"}, "uid": 1000, "chromium": "Chromium 156",
                 "wkhtmltopdf": None, "compilers": [], "arabicFonts": ["Noto Naskh Arabic"], "tini": True, "setpriv": True, "nginx": True}
            v.update(bad)
            st["verify"] = v
            json.dump(st, open(self.h.state, "w"))
            self.build()
            s = self.status(r["hash"][:12])
            self.assertEqual(s["state"], "failed", bad)
            self.assertIn("image verification failed", s["message"])

    def setUp_repos_again(self):
        TestBuild.setUp.__wrapped__(self) if hasattr(TestBuild.setUp, "__wrapped__") else None
        repos = os.path.join(self.h.root, "repos")
        self.fw_commit = make_repo(os.path.join(repos, "frappe"), "frappe")
        self.erp_commit = make_repo(os.path.join(repos, "erpnext"), "erpnext")
        self.priv_commit = make_repo(os.path.join(repos, "private_app"), "private_app")
        dd = os.path.join(self.h.root, "opt/baron/secrets/deploy")
        os.makedirs(dd, exist_ok=True)
        with open(os.path.join(dd, "private-app"), "w") as f:
            f.write(self.key_secret)
        os.chmod(os.path.join(dd, "private-app"), 0o600)
        self.repos = repos

    def test_build_run_is_not_callable_through_sudo_and_grammar_is_strict(self):
        r = self.profile()
        rc, out, _ = self.h.run("build-run", r["hash"][:12], extra_env={"SUDO_UID": "1000"})
        self.assertEqual(rc, 65, out)
        for args in (["build-start", "p-erp-test"], ["build-start", "P-ERP", "1"] + SOURCES, ["build-status", "abc"], ["build-log", "0" * 12, "--tail"],
                     ["build-cancel", "../../etc"], ["builder-prune", "--all"]):
            self.assertEqual(self.h.run(*args)[0], 64, args)

    def test_two_simultaneous_starts_of_the_same_revision_build_once(self):
        r = self.profile()
        st = json.load(open(self.h.state))
        st["buildMode"] = "delay"
        json.dump(st, open(self.h.state, "w"))
        env = dict(self.h.env())
        procs = [subprocess.Popen([self.h.helper, "build-start", "p-erp-test", "1"] + SOURCES, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                 for _ in range(2)]
        outs = [json.loads(p.communicate(timeout=120)[0].decode().strip().splitlines()[-1]) for p in procs]
        self.assertEqual(sorted(o["state"] for o in outs), ["done", "exists"], outs)
        self.assertEqual(sum(1 for c in self.h.docker_calls() if c[:2] == ["buildx", "build"]), 1, "built once")
        self.assertEqual(self.status(r["hash"][:12])["state"], "done")

    def test_log_follow_ends_when_the_build_unit_is_gone(self):
        r = self.profile()
        h = r["hash"][:12]
        d = os.path.join(self.h.root, "var/lib/baron/build", h)
        os.makedirs(d)
        with open(os.path.join(d, "status.json"), "w") as f:
            json.dump({"hash12": h, "state": "building", "step": "build image"}, f)
        with open(os.path.join(d, "build.log"), "w") as f:
            f.write("#5 building...\n")
        t = time.time()
        # no unit running (server restarted / killed); stdin stays open like an SSH session
        p = subprocess.Popen([self.h.helper, "build-log", h, "--follow"], env=self.h.env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
        out = p.stdout.read().decode()  # returns when the helper exits
        p.wait(timeout=30)
        self.assertEqual(p.returncode, 0)
        self.assertLess(time.time() - t, 30)
        self.assertIn("#5 building", out)
        self.assertIn("the build unit is no longer running", out)
        # while the unit runs, following continues (ends here only when the state becomes final)
        p = subprocess.Popen([self.h.helper, "build-log", h, "--follow"], env=dict(self.h.env(), BARON_HELPER_TEST_UNITS=h),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(8)
        self.assertIsNone(p.poll(), "still following a running build")
        with open(os.path.join(d, "status.json"), "w") as f:
            json.dump({"hash12": h, "state": "done"}, f)
        p.stdin.close()
        p.wait(timeout=30)
        self.assertEqual(p.returncode, 0)

    def test_cancel_and_prune(self):
        r = self.profile()
        h = r["hash"][:12]
        self.build()
        rc, out, _ = self.h.run("build-cancel", h)
        self.assertEqual(json.loads(out)["state"], "done", "nothing to cancel after completion")
        self.assertEqual(self.h.run("builder-prune")[0], 0)
        self.assertIn(["buildx", "prune", "--builder", "baron-builder", "--all", "--force"], self.h.docker_calls())
        self.assertEqual(os.listdir(os.path.join(self.h.root, "etc/baron/docker-config")), [])
        self.assertEqual(os.listdir(os.path.join(self.h.root, "run/baron-helper/dockercfg")), [])
        self.assertEqual(self.h.run("version")[0], 0, "the helper still passes its own integrity check")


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


ADMIN = "Admin-Pass-Secret-123"
SITE_SOURCES = "docker.io/library"


class TestSites(TestBuild):
    """Phase 4e: sites through the helper (compose projects rendered from the helper's template)."""

    def image(self):
        r = self.profile()
        self.assertEqual(self.build()[0], 0)
        return r["hash"][:12]

    def create(self, site, h, mode="economy", tier="small", apps="erpnext", password=ADMIN, extra_env=None):
        stdin = json.dumps({"adminPassword": password}).encode() if password is not None else b""
        rc, out, err = self.h.run("site-create", site, h, mode, tier, apps, SITE_SOURCES, stdin=stdin, timeout=120, extra_env=extra_env)
        return rc, out, err

    def site_dir(self, site):
        return os.path.join(self.h.root, "var/lib/baron/sites", site.replace(".", "-"))

    def fake(self):
        return json.load(open(self.h.state))

    def test_economy_site_from_the_template_password_only_through_a_root_file(self):
        h = self.image()
        rc, out, err = self.create("erp.example.com", h)
        self.assertEqual(rc, 0, out + err)
        rc, out, _ = self.h.run("site-status", "erp.example.com")
        st = json.loads(out)
        self.assertEqual(st["state"], "ready", st)
        self.assertEqual((st["mode"], st["tier"], st["apps"], st["port"], st["subnet"]), ("economy", "small", ["erpnext"], 18000, "10.210.0.0/27"))
        d = self.site_dir("erp.example.com")
        compose = open(os.path.join(d, "compose.yaml")).read()
        for want in ('image: baron/frappe:%s' % h, '"127.0.0.1:18000:8080"', 'subnet: "10.210.0.0/27"', "redis@sha256:", '"-w", "2"',
                     "mem_limit: 768m", 'cap_drop: [ALL]', 'user: "1000:1000"', "no-new-privileges:true", "restart: unless-stopped",
                     "name: baron-erp-example-com", 'com.baronsystems.site: "erp.example.com"'):
            self.assertIn(want, compose)
        self.assertNotIn("  db:\n", compose, "economy: no own database")
        self.assertNotIn(ADMIN, compose)
        self.assertIn("proxy_set_header X-Frappe-Site-Name erp.example.com;", open(os.path.join(d, "nginx.conf")).read())
        f = self.fake()
        proj = f["compose"]["baron-erp-example-com"]
        self.assertIn(["enable-scheduler"], proj.get("frappe", []), "Frappe creates sites with the scheduler off; Baron turns it on")
        self.assertEqual(proj["setup"]["admin"], ADMIN)
        self.assertEqual(proj["setup"]["apps"], ["erpnext"])
        self.assertNotIn("dbRoot", proj["setup"], "no MariaDB root password where application code runs")
        root_pw = open(os.path.join(self.h.root, "var/lib/baron/mariadb/secrets/root_password")).read().strip()
        self.assertNotIn(root_pw, json.dumps(proj["setup"]))
        db = proj["setup"]["dbName"]
        self.assertRegex(db, r"^_[0-9a-f]{16}$")
        self.assertEqual(len(proj["setup"]["dbPassword"]), 48)
        create = [q for q in f["sql"] if "CREATE DATABASE" in q["sql"]][-1]
        self.assertEqual(create["container"], "baron-mariadb")
        self.assertTrue(create["pwdInEnv"])
        self.assertIn("CREATE DATABASE `%s` CHARACTER SET utf8mb4" % db, create["sql"])
        self.assertIn("GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%%'" % (db, db), create["sql"])
        self.assertIn(proj["setup"]["dbPassword"], create["sql"], "the user's password travels on stdin")
        self.assertNotIn(proj["setup"]["dbPassword"], open(self.h.log).read(), "never on a docker command line")
        self.assertNotIn(root_pw, open(self.h.log).read())
        self.assertEqual(json.loads(self.h.run("site-status", "erp.example.com")[1])["dbName"], db)
        self.assertEqual(proj["setupMode"], "0o400")
        self.assertTrue(f["sharedDb"])
        self.assertIn(["network", "connect", "--alias", "db", "baron-erp-example-com_site", "baron-mariadb"], f["netOps"])
        self.assertTrue(os.path.exists(os.path.join(self.h.root, "var/lib/baron/mariadb/compose.yaml")))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.h.root, "var/lib/baron/mariadb/secrets/root_password")).st_mode), 0o600)
        # the password is never on a command line, in the audit or left on disk
        self.assertNotIn(ADMIN, open(self.h.log).read())
        self.assertNotIn(ADMIN, self.h.audit_raw())
        self.assertEqual(os.listdir(os.path.join(self.h.root, "run/baron-helper/site-setup")), [])
        self.assertFalse(os.path.exists(os.path.join(d, "secrets/setup-admin.json")))
        for root_, _dirs, files in os.walk(os.path.join(self.h.root, "var/lib/baron")):
            for name in files:
                with open(os.path.join(root_, name), "rb") as fh:
                    self.assertNotIn(ADMIN.encode(), fh.read(), name)
        rc, out, _ = self.h.run("site-list")
        self.assertEqual([s["site"] for s in json.loads(out)["sites"]], ["erp.example.com"])

    def test_isolated_site_gets_its_own_database_network_and_port(self):
        h = self.image()
        self.assertEqual(self.create("a.example.com", h)[0], 0)
        rc, out, err = self.create("b.example.com", h, mode="isolated", tier="medium", apps="none")
        self.assertEqual(rc, 0, out + err)
        st = json.loads(self.h.run("site-status", "b.example.com")[1])
        self.assertEqual((st["state"], st["port"], st["subnet"], st["apps"]), ("ready", 18001, "10.210.0.32/27", []))
        d = self.site_dir("b.example.com")
        compose = open(os.path.join(d, "compose.yaml")).read()
        self.assertIn("  db:\n", compose)
        self.assertIn("mariadb@sha256:", compose)
        self.assertIn("--innodb-buffer-pool-size=512M", compose)
        self.assertIn('"-w", "4"', compose)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, "secrets/db_root_password")).st_mode), 0o600)
        setup = self.fake()["compose"]["baron-b-example-com"]["setup"]
        self.assertEqual(setup["apps"], [])
        self.assertNotIn("dbRoot", setup)
        self.assertNotIn(open(os.path.join(d, "secrets/db_root_password")).read().strip(), json.dumps(setup))
        self.assertEqual([q for q in self.fake()["sql"] if "CREATE DATABASE" in q["sql"]][-1]["container"], "baron-b-example-com-db-1")

    def test_existing_networks_are_skipped(self):
        h = self.image()
        st = self.fake()
        st["netSubnets"] = ["10.210.0.0/24", "172.17.0.0/16"]
        json.dump(st, open(self.h.state, "w"))
        self.assertEqual(self.create("c.example.com", h)[0], 0)
        self.assertEqual(json.loads(self.h.run("site-status", "c.example.com")[1])["subnet"], "10.210.1.0/27")

    def test_refusals_before_anything_is_created(self):
        h = self.image()
        for bad in ("Erp.example.com", "localhost", "-a.example.com", "a..example.com", "erp.example.com;id", "e" * 70 + ".com"):
            rc, out, _ = self.create(bad, h)
            self.assertEqual(rc, 64, bad + out)
        for apps, why in (("hrms", "cannot be installed"), ("frappe", "cannot be installed"), ("erpnext,erpnext", "cannot be installed")):
            rc, out, _ = self.create("x.example.com", h, apps=apps)
            self.assertEqual(rc, 65, out)
            self.assertIn(why, out)
        for pw in (None, "short", "x" * 129, "tab\tpw-123456"):
            rc, out, _ = self.create("x.example.com", h, password=pw)
            self.assertEqual(rc, 64, out)
            self.assertIn("Administrator password", out)
        rc, out, _ = self.create("x.example.com", "0" * 12)
        self.assertEqual(rc, 65)
        self.assertIn("does not exist", out)
        st = self.fake()
        st["built"][h]["labels"]["com.baronsystems.builder"] = "baron-builder/1"
        json.dump(st, open(self.h.state, "w"))
        rc, out, _ = self.create("x.example.com", h)
        self.assertEqual(rc, 65)
        self.assertIn("sites need baron-builder/2", out)
        self.assertFalse(os.path.exists(self.site_dir("x.example.com")))
        self.assertEqual(self.h.run("site-run", "x.example.com", extra_env={"SUDO_UID": "1000"})[0], 65)

    def test_a_failed_creation_is_reported_and_leaves_no_secret(self):
        h = self.image()
        st = self.fake()
        st["createMode"] = "fail"
        json.dump(st, open(self.h.state, "w"))
        self.create("f.example.com", h)
        st = json.loads(self.h.run("site-status", "f.example.com")[1])
        self.assertEqual(st["state"], "failed")
        self.assertIn("could not create the site", st["message"])
        self.assertEqual(os.listdir(os.path.join(self.h.root, "run/baron-helper/site-setup")), [])
        self.assertFalse(os.path.exists(os.path.join(self.site_dir("f.example.com"), "secrets/setup-admin.json")))
        self.assertIn("FAILED", self.h.run("site-log", "f.example.com")[1])
        self.assertEqual(self.h.run("site-start", "f.example.com")[0], 65, "actions need a ready site")

    def test_start_stop_restart_and_remove_with_backup_then_delete_data(self):
        h = self.image()
        self.assertEqual(self.create("r.example.com", h)[0], 0)
        for a in ("stop", "start", "restart"):
            rc, out, _ = self.h.run("site-" + a, "r.example.com")
            self.assertEqual(rc, 0, out)
        calls = self.fake()["compose"]["baron-r-example-com"]["calls"]
        self.assertIn(["stop"], calls)
        self.assertIn(["restart"], calls)
        rc, out, _ = self.h.run("site-remove", "r.example.com")
        self.assertEqual(rc, 0, out)
        res = json.loads(out.strip().splitlines()[-1])
        self.assertFalse(res["dataDeleted"])
        self.assertTrue(os.listdir(res["backup"]), "backup kept")
        p = self.fake()["compose"]["baron-r-example-com"]
        self.assertEqual(p["down"], ["down", "--remove-orphans"], "volumes kept")
        self.assertEqual(json.loads(self.h.run("site-status", "r.example.com")[1])["state"], "removed")
        self.assertNotIn("r.example.com", (json.load(open(os.path.join(self.h.root, "var/lib/baron/state.json"))).get("sites") or {}))
        self.assertEqual(self.h.run("site-remove", "r.example.com")[0], 65, "already removed")
        rc, out, _ = self.h.run("site-remove", "r.example.com", "--delete-data")
        self.assertEqual(rc, 0, out)
        f = self.fake()
        self.assertEqual(f["compose"]["baron-r-example-com"]["down"], ["down", "--remove-orphans", "-v"])
        db = json.load(open(os.path.join(self.h.root, "docker-state.json")))["compose"]["baron-r-example-com"]["setup"]["dbName"]
        self.assertEqual(f["sql"][-1]["sql"], "DROP DATABASE IF EXISTS `%s`; DROP USER IF EXISTS '%s'@'%%';" % (db, db))
        self.assertTrue(f["sql"][-1]["pwdInEnv"], "root password through the environment, not the command line")
        self.assertNotIn(open(os.path.join(self.h.root, "var/lib/baron/mariadb/secrets/root_password")).read().strip(), open(self.h.log).read())
        self.assertFalse(os.path.exists(self.site_dir("r.example.com")))
        self.assertEqual(self.create("r.example.com", h)[0], 0, "the name can be used again")

    def test_a_failed_backup_removes_nothing(self):
        h = self.image()
        self.assertEqual(self.create("k.example.com", h)[0], 0)
        st = self.fake()
        st["backupMode"] = "fail"
        json.dump(st, open(self.h.state, "w"))
        rc, out, _ = self.h.run("site-remove", "k.example.com", "--delete-data")
        self.assertEqual(rc, 70, out)
        self.assertIn("nothing was removed", out)
        self.assertNotIn("down", self.fake()["compose"]["baron-k-example-com"])
        self.assertEqual(json.loads(self.h.run("site-status", "k.example.com")[1])["state"], "ready")


for _name in [n for n in dir(TestBuild) if n.startswith("test_")]:
    setattr(TestSites, _name, None)  # the site tests reuse the build fixture, not the build tests


class TestDomains(TestSites):
    """Phase 5: site domains through the Baron proxy (Caddy)."""

    def site(self, name="erp.example.com"):
        h = self.image()
        self.assertEqual(self.create(name, h)[0], 0)
        return name

    def proxy(self, *parts):
        return os.path.join(self.h.root, "var/lib/baron/proxy", *parts)

    def test_set_domain_renders_caddy_connects_the_proxy_and_sets_host_name(self):
        site = self.site()
        rc, out, err = self.h.run("site-domain", site, "internal", SITE_SOURCES, "--www", "--email", "ops@example.com")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out.strip().splitlines()[-1])["url"], "https://erp.example.com")
        conf = open(self.proxy("caddy/sites/erp-example-com.caddy")).read()
        for want in ("erp.example.com {", "tls internal", "reverse_proxy baron-erp-example-com-frontend-1:8080",
                     "www.erp.example.com {", "redir https://erp.example.com{uri} permanent"):
            self.assertIn(want, conf)
        self.assertIn("email ops@example.com", open(self.proxy("caddy/Caddyfile")).read())
        self.assertIn("import /etc/caddy/sites/*.caddy", open(self.proxy("caddy/Caddyfile")).read())
        compose = open(self.proxy("compose.yaml")).read()
        for want in ('ports: ["80:80", "443:443"]', "cap_drop: [ALL]", "cap_add: [NET_BIND_SERVICE]", "caddy@sha256:", "./caddy:/etc/caddy:ro"):
            self.assertIn(want, compose)
        f = self.fake()
        self.assertIn(["network", "connect", "baron-erp-example-com_site", "baron-proxy"], f["netOps"])
        self.assertEqual([c[0] for c in f["caddy"][-2:]], ["validate", "reload"])
        calls = f["compose"]["baron-erp-example-com"]["calls"]
        self.assertTrue(any("set-config" in c and "https://erp.example.com" in c for c in calls), "Frappe host_name")
        self.assertTrue(any("nginx" in c and "reload" in c for c in calls), "nginx reloaded with the forwarded scheme")
        self.assertIn("$baron_proto", open(os.path.join(self.site_dir(site), "nginx.conf")).read())
        st = json.loads(self.h.run("site-status", site)[1])
        self.assertEqual((st["domain"]["name"], st["domain"]["www"], st["domain"]["tls"]), (site, True, "internal"))
        ps = json.loads(self.h.run("proxy-status")[1])
        self.assertTrue(ps["proxy"]["running"])
        self.assertEqual([d["site"] for d in ps["domains"]], [site])
        self.assertIn("certificate", ps["domains"][0])

    def test_busy_ports_are_refused_and_nothing_is_created(self):
        site = self.site()
        rc, out, _ = self.h.run("site-domain", site, "auto", SITE_SOURCES,
                                extra_env={"BARON_HELPER_TEST_BUSY_PORTS": json.dumps([{"port": 80, "by": ["nginx"]}])})
        self.assertEqual(rc, 65, out)
        self.assertIn("80 by nginx", out)
        self.assertIn("never stops other services", out)
        self.assertFalse(os.path.exists(self.proxy("compose.yaml")))
        self.assertFalse(self.fake().get("proxy"))

    def test_an_invalid_proxy_configuration_keeps_the_previous_one(self):
        site = self.site()
        st = self.fake()
        st["caddyInvalid"] = True
        json.dump(st, open(self.h.state, "w"))
        rc, out, _ = self.h.run("site-domain", site, "auto", SITE_SOURCES)
        self.assertEqual(rc, 70, out)
        self.assertIn("previous one kept", out)
        self.assertFalse(os.path.exists(self.proxy("caddy/sites/erp-example-com.caddy")))
        self.assertIsNone(json.loads(self.h.run("site-status", site)[1]).get("domain"))

    def test_remove_domain_and_remove_site_drop_the_proxy_configuration(self):
        site = self.site()
        self.assertEqual(self.h.run("site-domain", site, "auto", SITE_SOURCES)[0], 0)
        self.assertNotIn("tls internal", open(self.proxy("caddy/sites/erp-example-com.caddy")).read(), "Let's Encrypt = Caddy default")
        rc, out, _ = self.h.run("site-domain-remove", site)
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(self.proxy("caddy/sites/erp-example-com.caddy")))
        f = self.fake()
        self.assertIn(["network", "disconnect", "-f", "baron-erp-example-com_site", "baron-proxy"], f["netOps"])
        self.assertTrue(any("set-config" in c and "host_name" in c and "" in c for c in f["compose"]["baron-erp-example-com"]["calls"]))
        self.assertIsNone(json.loads(self.h.run("site-status", site)[1]).get("domain"))
        self.assertEqual(self.h.run("site-domain-remove", site)[0], 65, "no domain")
        self.assertEqual(self.h.run("site-domain", site, "auto", SITE_SOURCES)[0], 0)
        self.assertEqual(self.h.run("site-remove", site, "--delete-data")[0], 0)
        self.assertFalse(os.path.exists(self.proxy("caddy/sites/erp-example-com.caddy")), "removing the site removes its domain")

    def test_domain_arguments_are_validated(self):
        site = self.site()
        for args in (["letsencrypt", SITE_SOURCES], ["auto", "https://docker.io"], ["auto", SITE_SOURCES, "--email", "not-an-email"],
                     ["auto", SITE_SOURCES, "--email", "a@b.c;id"], ["auto", SITE_SOURCES, "--www", "--www"]):
            rc, out, _ = self.h.run("site-domain", site, *args)
            self.assertEqual(rc, 64, "%s %s" % (args, out))
        self.assertEqual(self.h.run("site-domain", "nope.example.com", "auto", SITE_SOURCES)[0], 65)


for _name in [n for n in dir(TestSites) if n.startswith("test_")]:
    setattr(TestDomains, _name, None)


class TestUpdates(TestSites):
    """Phase 6: update, rollback, size, unused images."""

    def two_images(self, v2=None):
        r1 = self.profile()
        self.assertEqual(self.build()[0], 0)
        r2 = self.profile(lambda r: r["runtime"].__setitem__("node", "25"), rev=2)
        self.assertEqual(self.build(rev="2")[0], 0)
        h1, h2 = r1["hash"][:12], r2["hash"][:12]
        st = self.fake()
        st["versions"] = {h1: {"frappe": "16.23.0", "erpnext": "16.20.1", "private_app": "1.0"},
                          h2: v2 or {"frappe": "16.24.0", "erpnext": "16.21.0", "private_app": "1.0"}}
        json.dump(st, open(self.h.state, "w"))
        return h1, h2

    def set_fake(self, **kw):
        st = self.fake()
        st.update(kw)
        json.dump(st, open(self.h.state, "w"))

    def calls(self, proj="baron-erp-example-com"):
        return self.fake()["compose"][proj]["calls"]

    def test_update_backup_stop_migrate_new_image_assets_swap(self):
        h1, h2 = self.two_images()
        self.assertEqual(self.create("erp.example.com", h1)[0], 0)
        before = len(self.calls())
        rc, out, err = self.h.run("site-update", "erp.example.com", h2, timeout=120)
        self.assertEqual(rc, 0, out + err)
        st = json.loads(self.h.run("site-status", "erp.example.com")[1])
        self.assertEqual((st["state"], st["hash12"], st["image"]), ("ready", h2, "baron/frappe:" + h2))
        self.assertEqual(st["previous"]["hash12"], h1)
        self.assertTrue(os.listdir(st["previous"]["backup"]))
        self.assertTrue(st["previous"]["backup"].endswith("-pre-update"))
        self.assertEqual(st["toVersions"]["frappe"], "16.24.0")
        calls = self.calls()[before:]
        names = [" ".join(c[:2]) for c in calls]
        i_backup = next(i for i, c in enumerate(calls) if "backup" in c)
        i_stop = next(i for i, c in enumerate(calls) if c[:1] == ["stop"])
        self.assertLess(i_backup, i_stop, "backup before stopping")
        self.assertEqual(calls[i_stop][1:], ["backend", "websocket", "worker", "scheduler", "frontend"], "ALL app containers stopped: %s" % names)
        mig = self.fake()["compose"]["baron-erp-example-com"]["migrations"][-1]
        self.assertEqual(mig["image"], h2, "migrate runs with the NEW image")
        self.assertTrue(mig["file"].endswith("compose.next.yaml"))
        vol = [v for v in self.fake()["volRuns"] if "assets" in v["cmd"]][-1]
        self.assertEqual(vol["tag"], h2)
        self.assertIn("rm -rf /vol/assets && cp -a", vol["cmd"])
        self.assertIn("image: baron/frappe:" + h2, open(os.path.join(self.site_dir("erp.example.com"), "compose.yaml")).read())
        self.assertFalse(os.path.exists(os.path.join(self.site_dir("erp.example.com"), "compose.next.yaml")))
        self.assertIn("UPDATED", self.h.run("site-log", "erp.example.com")[1])

    def test_downgrade_missing_app_and_same_image_are_refused(self):
        h1, h2 = self.two_images(v2={"frappe": "16.19.0", "erpnext": "16.20.1", "private_app": "1.0"})
        self.assertEqual(self.create("erp.example.com", h1)[0], 0)
        rc, out, _ = self.h.run("site-update", "erp.example.com", h2)
        self.assertEqual(rc, 65, out)
        self.assertIn("downgrade (frappe 16.23.0 → 16.19.0)", json.loads(out)["message"])
        self.set_fake(versions={h1: {"frappe": "16.23.0", "erpnext": "16.20.1"}, h2: {"frappe": "16.24.0"}})
        rc, out, _ = self.h.run("site-update", "erp.example.com", h2)
        self.assertEqual(rc, 65)
        self.assertIn("does not contain erpnext", out)
        self.assertEqual(self.h.run("site-update", "erp.example.com", h1)[0], 65, "already runs it")
        self.assertEqual(json.loads(self.h.run("site-status", "erp.example.com")[1])["state"], "ready")

    def test_failed_migrate_stays_stopped_then_rollback_restores_with_site_credentials(self):
        h1, h2 = self.two_images()
        self.assertEqual(self.create("erp.example.com", h1)[0], 0)
        self.set_fake(migrateFail=True, withFiles=True)
        self.h.run("site-update", "erp.example.com", h2, timeout=120)
        st = json.loads(self.h.run("site-status", "erp.example.com")[1])
        self.assertEqual(st["state"], "update-failed")
        self.assertIn("the site stays stopped", st["message"])
        after_stop = self.calls()[next(i for i, c in enumerate(self.calls()) if c[:1] == ["stop"]):]
        self.assertFalse([c for c in after_stop if c[:1] == ["up"]], "old code never restarted on a half-migrated database")
        self.assertIn("image: baron/frappe:" + h1, open(os.path.join(self.site_dir("erp.example.com"), "compose.yaml")).read())
        self.assertEqual(self.h.run("site-start", "erp.example.com")[0], 65, "no plain start after a failed update")
        # rollback
        self.set_fake(migrateFail=False)
        rc, out, err = self.h.run("site-rollback", "erp.example.com", timeout=120)
        self.assertEqual(rc, 0, out + err)
        st = json.loads(self.h.run("site-status", "erp.example.com")[1])
        self.assertEqual((st["state"], st["hash12"], st.get("previous")), ("ready", h1, None))
        f = self.fake()
        recreate = [q for q in f["sql"] if "DROP DATABASE" in q["sql"] and "CREATE DATABASE" in q["sql"]][-1]
        self.assertIn("GRANT ALL PRIVILEGES ON `_0123456789abcdef`.* TO '_0123456789abcdef'@'%'", recreate["sql"])
        imp = f["imports"][-1]
        self.assertEqual((imp["user"], imp["db"], imp["pwdInEnv"]), ("_0123456789abcdef", "_0123456789abcdef", True), "imported as the SITE user")
        self.assertGreater(imp["bytes"], 0)
        restores = [v for v in f["volRuns"] if "tar -x -C /vol" in v["cmd"]]
        self.assertEqual([v["stdinTar"] for v in restores], [True, True], "private and public files restored from the backup tars")
        self.assertIn("--transform", restores[-1]["cmd"])
        self.assertIn("rm -rf '/vol/erp.example.com/public/files'", restores[-1]["cmd"])
        self.assertEqual(self.h.run("site-rollback", "erp.example.com")[0], 65, "nothing left to roll back")
        self.assertNotIn(open(os.path.join(self.h.root, "var/lib/baron/mariadb/secrets/root_password")).read().strip(), open(self.h.log).read())

    def test_rollback_image_is_protected_and_unused_images_are_listed(self):
        h1, h2 = self.two_images()
        self.assertEqual(self.create("erp.example.com", h1)[0], 0)
        self.assertEqual(self.h.run("site-update", "erp.example.com", h2, timeout=120)[0], 0)
        imgs = {i["tag"]: i for i in json.loads(self.h.run("images-unused")[1])["images"]}
        self.assertEqual(set(imgs), {h1, h2})
        self.assertTrue(imgs[h1]["usedBySite"] and not imgs[h1]["removable"], "kept for the rollback")
        self.assertTrue(imgs[h2]["usedBySite"] and imgs[h2]["latestBuild"])
        sha = hashlib.sha256(h1.encode()).hexdigest()
        rc, out, _ = self.h.run("image-rm", "sha256:" + sha)
        self.assertEqual(rc, 65, out)
        self.assertIn("used by a site (or kept for its rollback)", out)
        # after a successful rollback the newer image is no longer protected (but it is still the latest build)
        self.assertEqual(self.h.run("site-rollback", "erp.example.com", timeout=120)[0], 0)
        imgs = {i["tag"]: i for i in json.loads(self.h.run("images-unused")[1])["images"]}
        self.assertFalse(imgs[h2]["usedBySite"])
        self.assertTrue(imgs[h2]["latestBuild"] and not imgs[h2]["removable"])

    def test_resize_and_a_failed_pre_update_backup_changes_nothing(self):
        h1, h2 = self.two_images()
        self.assertEqual(self.create("erp.example.com", h1)[0], 0)
        rc, out, _ = self.h.run("site-resize", "erp.example.com", "medium")
        self.assertEqual(rc, 0, out)
        compose = open(os.path.join(self.site_dir("erp.example.com"), "compose.yaml")).read()
        self.assertIn('"-w", "4"', compose)
        self.assertIn("mem_limit: 1280m", compose)
        self.assertEqual(json.loads(self.h.run("site-status", "erp.example.com")[1])["tier"], "medium")
        self.assertEqual(self.h.run("site-resize", "erp.example.com", "medium")[0], 65)
        self.set_fake(backupMode="fail")
        before = len(self.calls())
        self.h.run("site-update", "erp.example.com", h2, timeout=120)
        st = json.loads(self.h.run("site-status", "erp.example.com")[1])
        self.assertEqual((st["state"], st["hash12"]), ("ready", h1))
        self.assertIn("update not started", st["message"])
        self.assertFalse([c for c in self.calls()[before:] if c[:1] == ["stop"]], "nothing stopped")


for _name in [n for n in dir(TestSites) if n.startswith("test_")]:
    setattr(TestUpdates, _name, None)


class TestBackups(TestUpdates):
    """Phase 7: backups (manual, scheduled, retention), verify, download/upload, restore, version-label override."""

    def ready_site(self, files=False):
        h1, h2 = self.two_images()
        if files:
            self.set_fake(withFiles=True)
        self.assertEqual(self.create("erp.example.com", h1)[0], 0)
        return h1, h2

    def backups(self):
        return json.loads(self.h.run("backup-list", "erp.example.com")[1])["backups"]

    def bdir(self, bid):
        return os.path.join(self.h.root, "var/lib/baron/backups/erp-example-com", bid)

    def test_backup_now_writes_a_manifest_and_verify_detects_corruption(self):
        self.ready_site(files=True)
        rc, out, err = self.h.run("backup-now", "erp.example.com", timeout=120)
        self.assertEqual(rc, 0, out + err)
        b = self.backups()
        self.assertEqual(len(b), 1)
        self.assertEqual(b[0]["kind"], "manual")
        self.assertTrue(b[0]["manifest"])
        self.assertEqual(sorted(f.split("-", 2)[2] for f in b[0]["files"]),
                         ["database.sql.gz", "files.tar", "private-files.tar", "site_config_backup.json"])
        man = json.load(open(os.path.join(self.bdir(b[0]["id"]), "manifest.json")))
        self.assertEqual(man["versions"]["frappe"], "16.23.0")
        self.assertTrue(all(len(f["sha256"]) == 64 for f in man["files"]))
        self.assertEqual({stat.S_IMODE(os.stat(os.path.join(self.bdir(b[0]["id"]), f)).st_mode) for f in os.listdir(self.bdir(b[0]["id"]))}, {0o600})
        v = json.loads(self.h.run("backup-verify", "erp.example.com", b[0]["id"])[1])
        self.assertTrue(v["intact"], v)
        db = [f for f in b[0]["files"] if f.endswith("-database.sql.gz")][0]
        with open(os.path.join(self.bdir(b[0]["id"]), db), "r+b") as f:
            f.seek(5)
            f.write(b"X")
        v = json.loads(self.h.run("backup-verify", "erp.example.com", b[0]["id"])[1])
        self.assertFalse(v["intact"])
        self.assertIn("checksum mismatch", " ".join(v["problems"]))
        rc, out, _ = self.h.run("site-restore", "erp.example.com", b[0]["id"])
        self.assertEqual(rc, 65)
        self.assertIn("not intact", out)

    def test_schedule_writes_a_timer_and_retention_deletes_only_old_scheduled_backups(self):
        self.ready_site()
        rc, out, _ = self.h.run("backup-schedule", "erp.example.com", "02", "2", "1")
        self.assertEqual(rc, 0, out)
        units = os.path.join(self.h.root, "etc/systemd/system")
        timer = open(os.path.join(units, "baron-site-erp-example-com-backup.timer")).read()
        service = open(os.path.join(units, "baron-site-erp-example-com-backup.service")).read()
        self.assertIn("OnCalendar=*-*-* 02:00:00", timer)
        self.assertIn("Persistent=true", timer)
        self.assertIn("ExecStart=/opt/baron/bin/baron-helper backup-run erp.example.com scheduled", service.replace(self.h.root, ""))
        self.assertEqual(json.loads(self.h.run("site-status", "erp.example.com")[1])["backupSchedule"]["keepDaily"], 2)
        self.assertEqual(self.h.run("backup-now", "erp.example.com", timeout=120)[0], 0)
        for _ in range(4):
            time.sleep(1.1)
            rc, out, err = self.h.run("backup-run", "erp.example.com", "scheduled", timeout=120)
            self.assertEqual(rc, 0, out + err)
        kinds = [b["kind"] for b in self.backups()]
        self.assertEqual(kinds.count("scheduled"), 2, kinds)
        self.assertEqual(kinds.count("manual"), 1, "manual backups are never deleted by retention")
        self.assertEqual(self.h.run("backup-run", "erp.example.com", "scheduled", extra_env={"SUDO_UID": "1000"})[0], 65, "not callable through sudo")
        self.assertEqual(self.h.run("backup-schedule", "erp.example.com", "25", "7", "4")[0], 64)
        self.assertEqual(self.h.run("backup-schedule", "erp.example.com", "off", "0", "0")[0], 0)
        self.assertFalse(os.path.exists(os.path.join(units, "baron-site-erp-example-com-backup.timer")))

    def test_download_and_upload_round_trip_and_a_tampered_upload_is_refused(self):
        import base64
        self.ready_site(files=True)
        self.assertEqual(self.h.run("backup-now", "erp.example.com", timeout=120)[0], 0)
        b = self.backups()[0]
        files = {}
        for name in b["files"] + ["manifest.json"]:
            rc, out, _ = self.h.run("backup-read", "erp.example.com", b["id"], name)
            self.assertEqual(rc, 0)
            files[name] = b"".join(base64.b64decode(l) for l in out.splitlines() if l)
            self.assertEqual(files[name], open(os.path.join(self.bdir(b["id"]), name), "rb").read(), name)
        self.assertEqual(self.h.run("backup-read", "erp.example.com", b["id"], "../../etc/passwd")[0], 64)

        def upload(up, data):
            for name, raw in data.items():
                rc, out, _ = self.h.run("backup-upload", "erp.example.com", up, name, "0", stdin=base64.b64encode(raw))
                self.assertEqual(rc, 0, out)
            return self.h.run("backup-upload-finish", "erp.example.com", up)

        rc, out, _ = upload("0123456789abcdef", files)
        self.assertEqual(rc, 0, out)
        up = json.loads(out)["backup"]
        self.assertTrue(up.endswith("-uploaded"))
        self.assertTrue(json.loads(self.h.run("backup-verify", "erp.example.com", up)[1])["intact"])
        bad = dict(files)
        db = [n for n in bad if n.endswith(".sql.gz")][0]
        bad[db] = bad[db][:-1] + b"Z"
        rc, out, _ = upload("fedcba9876543210", bad)
        self.assertEqual(rc, 65)
        self.assertIn("checksum mismatch", out)
        self.assertFalse(os.path.exists(os.path.join(self.h.root, "var/lib/baron/uploads/erp-example-com/fedcba9876543210")), "staging removed")
        self.assertEqual(self.h.run("backup-upload", "erp.example.com", "0123456789abcdef", db, "5", stdin=b"AAAA")[0], 64, "chunks in order")

    def test_restore_takes_a_pre_restore_backup_imports_as_the_site_and_migrates(self):
        h1, _ = self.ready_site(files=True)
        self.assertEqual(self.h.run("backup-now", "erp.example.com", timeout=120)[0], 0)
        bid = self.backups()[0]["id"]
        rc, out, err = self.h.run("site-restore", "erp.example.com", bid, timeout=120)
        self.assertEqual(rc, 0, out + err)
        st = json.loads(self.h.run("site-status", "erp.example.com")[1])
        self.assertEqual(st["state"], "ready", st)
        self.assertIn("restored from " + bid, st["message"])
        kinds = [b["kind"] for b in self.backups()]
        self.assertIn("pre-restore", kinds)
        f = self.fake()
        self.assertEqual(f["imports"][-1]["user"], "_0123456789abcdef")
        self.assertTrue(f["imports"][-1]["pwdInEnv"])
        self.assertEqual(f["compose"]["baron-erp-example-com"]["migrations"][-1]["image"], h1, "migrate with the site's current image")
        self.assertIn("RESTORED", open(os.path.join(self.site_dir("erp.example.com"), "update.log")).read())

    def test_restore_takes_over_the_encryption_key_of_the_site_that_made_the_backup(self):
        # 1.12.0: a backup of ANOTHER site (plain Frappe backup, offsite on a new server) is encrypted with that site's key
        self.ready_site()
        self.assertEqual(self.h.run("backup-now", "erp.example.com", timeout=120)[0], 0)
        bid = self.backups()[0]["id"]
        d = self.bdir(bid)
        sc = [f for f in os.listdir(d) if f.endswith("-site_config_backup.json")][0]
        key = "A" * 42 + "w="
        json.dump({"db_name": "_old", "db_password": "old-secret", "encryption_key": key}, open(os.path.join(d, sc), "w"))
        man = json.load(open(os.path.join(d, "manifest.json")))
        for f in man["files"]:
            if f["name"] == sc:
                f["size"], f["sha256"] = os.path.getsize(os.path.join(d, sc)), hashlib.sha256(open(os.path.join(d, sc), "rb").read()).hexdigest()
        json.dump(man, open(os.path.join(d, "manifest.json"), "w"))
        rc, out, err = self.h.run("site-restore", "erp.example.com", bid, timeout=120)
        self.assertEqual(rc, 0, out + err)
        runs = [r for r in self.fake()["volRuns"] if r["cmd"] == "erp.example.com"]
        self.assertEqual(len(runs), 1, "the key is written once into the site's site_config.json")
        self.assertEqual(runs[0]["stdinBytes"], len(key), "on stdin, never on the command line")
        log = open(os.path.join(self.site_dir("erp.example.com"), "update.log")).read()
        self.assertIn("encryption key: taken from the backup", log)
        for text in (log, self.h.audit_raw(), out + err):
            self.assertNotIn(key, text)
            self.assertNotIn("old-secret", text)
        # an invalid or missing key: the site keeps its own, nothing is written
        json.dump({"db_name": "_old", "encryption_key": "not a key"}, open(os.path.join(d, sc), "w"))
        for f in man["files"]:
            if f["name"] == sc:
                f["size"], f["sha256"] = os.path.getsize(os.path.join(d, sc)), hashlib.sha256(open(os.path.join(d, sc), "rb").read()).hexdigest()
        json.dump(man, open(os.path.join(d, "manifest.json"), "w"))
        self.assertEqual(self.h.run("site-restore", "erp.example.com", bid, timeout=120)[0], 0)
        self.assertEqual(len([r for r in self.fake()["volRuns"] if r["cmd"] == "erp.example.com"]), 1)

    def test_newer_backups_are_refused_unless_a_frappe_only_version_label_correction(self):
        h1, h2 = self.ready_site()
        self.assertEqual(self.h.run("backup-now", "erp.example.com", timeout=120)[0], 0)
        bid = self.backups()[0]["id"]
        mpath = os.path.join(self.bdir(bid), "manifest.json")
        man = json.load(open(mpath))
        man["versions"]["frappe"] = "16.30.0"
        json.dump(man, open(mpath, "w"))
        rc, out, _ = self.h.run("site-restore", "erp.example.com", bid)
        self.assertEqual(rc, 65)
        self.assertIn("NEWER code", json.loads(out)["message"])
        self.assertIn("version-label override", json.loads(out)["message"])
        self.assertEqual(self.h.run("site-restore", "erp.example.com", bid, "--allow-version-label", timeout=120)[0], 0, "frappe only → allowed")
        man["versions"]["erpnext"] = "17.0.0"
        json.dump(man, open(mpath, "w"))
        rc, out, _ = self.h.run("site-restore", "erp.example.com", bid, "--allow-version-label")
        self.assertEqual(rc, 65, "another app newer: never")
        # the same override for updates (16.23.0 → 16.19.0 label fix)
        self.set_fake(versions={h1: {"frappe": "16.23.0", "erpnext": "16.20.1", "private_app": "1.0"}, h2: {"frappe": "16.19.0", "erpnext": "16.20.1", "private_app": "1.0"}})
        self.assertEqual(self.h.run("site-update", "erp.example.com", h2)[0], 65)
        rc, out, err = self.h.run("site-update", "erp.example.com", h2, "--allow-version-label", timeout=120)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(self.h.run("site-status", "erp.example.com")[1])["hash12"], h2)

    def test_remove_takes_a_pre_remove_backup_and_drops_the_schedule(self):
        self.ready_site()
        self.assertEqual(self.h.run("backup-schedule", "erp.example.com", "03", "7", "4")[0], 0)
        rc, out, _ = self.h.run("site-remove", "erp.example.com")
        self.assertEqual(rc, 0, out)
        backup = json.loads(out.strip().splitlines()[-1])["backup"]
        self.assertTrue(backup.endswith("-pre-remove"))
        self.assertTrue(os.path.exists(os.path.join(backup, "manifest.json")))
        self.assertFalse(os.path.exists(os.path.join(self.h.root, "etc/systemd/system/baron-site-erp-example-com-backup.timer")))


    def test_delete_backup_except_the_one_a_rollback_needs(self):
        h1, h2 = self.ready_site()
        self.assertEqual(self.h.run("backup-now", "erp.example.com", timeout=120)[0], 0)
        bid = self.backups()[0]["id"]
        rc, out, _ = self.h.run("backup-delete", "erp.example.com", bid)
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(self.bdir(bid)))
        self.assertEqual(self.h.run("backup-delete", "erp.example.com", bid)[0], 65, "gone")
        self.assertEqual(self.h.run("site-update", "erp.example.com", h2, timeout=120)[0], 0)
        pre = [b["id"] for b in self.backups() if b["kind"] == "pre-update"][0]
        rc, out, _ = self.h.run("backup-delete", "erp.example.com", pre)
        self.assertEqual(rc, 65)
        self.assertIn("needed for Rollback Update", out)

    def test_restore_refuses_a_backup_with_apps_the_site_lacks_and_stale_uploads_are_swept(self):
        import base64
        self.ready_site()
        self.assertEqual(self.h.run("backup-now", "erp.example.com", timeout=120)[0], 0)
        bid = self.backups()[0]["id"]
        mpath = os.path.join(self.bdir(bid), "manifest.json")
        man = json.load(open(mpath))
        self.assertEqual(man["installedApps"], ["frappe", "erpnext"])
        self.assertNotIn("private_app", man["versions"], "versions of the INSTALLED apps only")
        man["installedApps"].append("hrms")
        json.dump(man, open(mpath, "w"))
        rc, out, _ = self.h.run("site-restore", "erp.example.com", bid)
        self.assertEqual(rc, 65)
        self.assertIn("applications this site does not have (hrms)", json.loads(out)["message"])
        stale = os.path.join(self.h.root, "var/lib/baron/uploads/erp-example-com/aaaaaaaaaaaaaaaa")
        os.makedirs(stale)
        old = time.time() - 25 * 3600
        os.utime(stale, (old, old))
        self.assertEqual(self.h.run("backup-upload", "erp.example.com", "bbbbbbbbbbbbbbbb", "manifest.json", "0", stdin=base64.b64encode(b"{}"))[0], 0)
        self.assertFalse(os.path.exists(stale), "interrupted upload older than 24 h discarded")

    def test_list_reports_the_last_scheduled_failure(self):
        self.ready_site()
        self.set_fake(backupMode="fail")
        self.h.run("backup-run", "erp.example.com", "scheduled", timeout=120)
        lst = json.loads(self.h.run("backup-list", "erp.example.com")[1])
        self.assertEqual(lst["lastError"]["kind"], "scheduled")
        self.assertIn("backup failed", lst["lastError"]["message"])


for _name in [n for n in dir(TestUpdates) if n.startswith("test_")]:
    setattr(TestBackups, _name, None)


class TestMonitoring(TestSites):
    """Phase 8: monitor snapshot, site logs, Frappe application logs (all read-only)."""

    def fake_proc(self, idle_step=50):
        proc = os.path.join(self.h.root, "proc")
        os.makedirs(proc, exist_ok=True)
        with open(os.path.join(proc, "stat"), "w") as f:
            f.write("cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0\ncpu1 50 0 50 400 0 0 0 0\nintr 1\n")
        with open(os.path.join(proc, "meminfo"), "w") as f:
            f.write("MemTotal:        8000000 kB\nMemAvailable:    2000000 kB\nSwapTotal:       1000000 kB\nSwapFree:         500000 kB\n")
        with open(os.path.join(proc, "loadavg"), "w") as f:
            f.write("0.50 0.40 0.30 1/200 1234\n")
        with open(os.path.join(proc, "uptime"), "w") as f:
            f.write("3600.5 7000.0\n")

    def set_fake(self, **kw):
        f = self.fake()
        f.update(kw)
        with open(self.h.state, "w") as fh:
            json.dump(f, fh)

    def test_monitor_reports_host_containers_and_sites(self):
        h = self.image()
        self.assertEqual(self.create("erp.example.com", h)[0], 0)
        self.fake_proc()
        f = self.fake()
        cid = "a" * 64
        f["containers"] = {cid: {"Id": cid, "Name": "/baron-erp-example-com-backend-1", "RestartCount": 3,
                                 "State": {"Status": "running", "Running": True, "OOMKilled": True, "ExitCode": 0},
                                 "Config": {"Labels": {"com.baronsystems.site": "erp.example.com", "com.docker.compose.service": "backend"},
                                            "Env": ["DB_PASSWORD=s3cr3t-value"]},
                                 "HostConfig": {"Memory": 768 * 1024 ** 2}}}
        f["stats"] = [{"ID": cid, "CPUPerc": "12.50%", "MemUsage": "512MiB / 768MiB"}]
        with open(self.h.state, "w") as fh:
            json.dump(f, fh)
        rc, out, err = self.h.run("monitor")
        self.assertEqual(rc, 0, out + err)
        m = json.loads(out)
        host = m["host"]
        self.assertEqual((host["cpus"], host["memTotal"], host["memAvailable"], host["load"], host["uptime"]),
                         (2, 8000000 * 1024, 2000000 * 1024, [0.5, 0.4, 0.3], 3600))
        self.assertEqual(host["disks"][0]["path"], "/")
        self.assertTrue(0 <= host["disks"][0]["percent"] <= 100)
        c = m["containers"][0]
        self.assertEqual((c["site"], c["service"], c["restartCount"], c["oomKilled"], c["cpuPercent"], c["mem"], c["memLimit"]),
                         ("erp.example.com", "backend", 3, True, 12.5, 512 * 1024 ** 2, 768 * 1024 ** 2))
        self.assertNotIn("s3cr3t-value", out, "no environment values in the snapshot")
        s = m["sites"][0]
        self.assertEqual((s["site"], s["state"], s["tier"], s["domain"], s["newestBackup"]), ("erp.example.com", "ready", "small", None, None))
        self.assertEqual(s["estimate"], 1100 * 1024 ** 2)
        self.assertNotIn("dbPassword", out)
        self.assertEqual(self.h.audit()[-1]["verb"], "monitor")

    def test_site_logs_streams_compose_logs_with_validated_options(self):
        h = self.image()
        self.assertEqual(self.create("erp.example.com", h)[0], 0)
        self.h.clear_calls()
        rc, out, _ = self.h.run("site-logs", "erp.example.com", "200", "--service", "worker", "--since", "30m")
        self.assertEqual(rc, 0, out)
        self.assertIn("booted", out)
        call = [c for c in self.h.docker_calls() if "logs" in c][-1]
        self.assertEqual(call[call.index("logs"):], ["logs", "--timestamps", "--no-color", "--tail", "200", "--since", "30m", "worker"])
        for bad in (["site-logs", "erp.example.com", "all"], ["site-logs", "erp.example.com", "100000"],
                    ["site-logs", "erp.example.com", "10", "--service", "baron-proxy"], ["site-logs", "erp.example.com", "10", "--service", "-f"]):
            self.assertEqual(self.h.run(*bad)[0], 64, bad)
        self.assertEqual(self.h.run("site-logs", "nosuch.example.com", "10")[0], 65)

    def test_applog_lists_and_reads_files_without_following_links(self):
        h = self.image()
        self.assertEqual(self.create("erp.example.com", h)[0], 0)
        vols = os.path.join(self.h.root, "var/lib/docker/volumes")
        logs = os.path.join(vols, "baron-erp-example-com_logs/_data")
        site_logs = os.path.join(vols, "baron-erp-example-com_sites/_data/erp.example.com/logs")
        os.makedirs(logs)
        os.makedirs(site_logs)
        with open(os.path.join(logs, "frappe.log"), "w") as f:
            f.write("".join("line %d\n" % i for i in range(1000)))
        with open(os.path.join(site_logs, "scheduler.log"), "w") as f:
            f.write("job ok\n")
        secret = os.path.join(self.h.root, "secret.txt")
        with open(secret, "w") as f:
            f.write("TOP-SECRET\n")
        os.symlink(secret, os.path.join(logs, "worker.log"))
        rc, out, _ = self.h.run("site-applog", "erp.example.com")
        self.assertEqual(rc, 0, out)
        self.assertEqual([x["file"] for x in json.loads(out)["files"]], ["bench/frappe.log", "site/scheduler.log"])
        rc, out, _ = self.h.run("site-applog", "erp.example.com", "--file", "bench/frappe.log", "--lines", "3")
        self.assertEqual(out, "line 997\nline 998\nline 999\n")
        self.assertEqual(self.h.run("site-applog", "erp.example.com", "--file", "site/scheduler.log")[1], "job ok\n")
        rc, out, _ = self.h.run("site-applog", "erp.example.com", "--file", "bench/worker.log")
        self.assertEqual(rc, 65)
        self.assertNotIn("TOP-SECRET", out)
        # a linked directory on the way is refused too
        shutil.rmtree(site_logs)
        os.symlink(logs, site_logs)
        rc, out, _ = self.h.run("site-applog", "erp.example.com", "--file", "site/frappe.log")
        self.assertEqual(rc, 65)
        for bad in ("../../etc/shadow", "bench/../x.log", "bench/frappe.txt", "other/frappe.log", "bench/Frappe.log"):
            self.assertEqual(self.h.run("site-applog", "erp.example.com", "--file", bad)[0], 64, bad)


class TestTunnel(TestSites):
    """0.11.0: Cloudflare Tunnel connector (token on stdin only), sites published through it, removal rules."""

    TOKEN = "eyJhIjoiYWNjb3VudCIsInQiOiJ0dW5uZWwiLCJzIjoic2VjcmV0LXZhbHVlLWZvci10ZXN0cyJ9"

    def test_tunnel_up_token_only_on_stdin_root_file_pinned_image(self):
        rc, out, _ = self.h.run("tunnel-up", SITE_SOURCES, stdin=json.dumps({"token": self.TOKEN}).encode())
        self.assertEqual(rc, 0, out)
        d = os.path.join(self.h.root, "var/lib/baron/tunnel")
        env = os.path.join(d, "token.env")
        self.assertEqual(open(env).read(), "TUNNEL_TOKEN=%s\n" % self.TOKEN)
        self.assertEqual(stat.S_IMODE(os.stat(env).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
        compose = open(os.path.join(d, "compose.yaml")).read()
        self.assertRegex(compose, r"image: .*cloudflared@sha256:")
        pulled = json.load(open(self.h.state)).get("pulled", [])
        self.assertTrue(any(re.fullmatch(r"docker\.io/cloudflare/cloudflared:[0-9.]+", x) for x in pulled), pulled)
        self.assertFalse(any("library/cloudflare" in x for x in pulled), "not inside library/")
        for want in ("read_only: true", "cap_drop: [ALL]", "no-new-privileges:true", "env_file: [./token.env]", "--no-autoupdate"):
            self.assertIn(want, compose)
        self.assertNotIn("ports:", compose, "no port is opened")
        self.assertNotIn(self.TOKEN, open(self.h.log).read(), "never on a docker command line")
        self.assertNotIn(self.TOKEN, self.h.audit_raw())
        # same token again: nothing restarted
        rc, out, _ = self.h.run("tunnel-up", SITE_SOURCES, stdin=json.dumps({"token": self.TOKEN}).encode())
        self.assertFalse(json.loads(out)["changed"])
        for bad in (b"", b"{}", json.dumps({"token": "short"}).encode(), json.dumps({"token": "x y" * 40}).encode()):
            self.assertEqual(self.h.run("tunnel-up", SITE_SOURCES, stdin=bad)[0], 64, bad)

    def test_site_through_the_tunnel_then_removed(self):
        h = self.image()
        self.assertEqual(self.create("erp.example.com", h)[0], 0)
        self.assertEqual(self.h.run("site-tunnel", "erp.example.com")[0], 65, "refused while no connector runs")
        self.assertEqual(self.h.run("tunnel-up", SITE_SOURCES, stdin=json.dumps({"token": self.TOKEN}).encode())[0], 0)
        self.h.clear_calls()
        rc, out, err = self.h.run("site-tunnel", "erp.example.com")
        self.assertEqual(rc, 0, out + err)
        r = json.loads(out)
        self.assertEqual((r["via"], r["upstream"]), ("tunnel", "http://baron-erp-example-com-frontend-1:8080"))
        self.assertIn(["network", "connect", "baron-erp-example-com_site", "baron-tunnel"], self.h.docker_calls())
        st = json.loads(self.h.run("site-status", "erp.example.com")[1])
        self.assertEqual((st["domain"]["via"], st["domain"]["tls"]), ("tunnel", "cloudflare"))
        self.assertEqual(self.h.run("site-tunnel", "erp.example.com")[0], 65, "already has a domain")
        ps = json.loads(self.h.run("proxy-status")[1])
        self.assertEqual(ps["tunnel"], {"exists": True, "running": True})
        self.assertNotIn("certificate", ps["domains"][0], "no openssl probe for tunnel domains")
        rc, out, _ = self.h.run("tunnel-down")
        self.assertEqual(rc, 65)
        self.assertIn("erp.example.com", out)
        self.h.clear_calls()
        self.assertEqual(self.h.run("site-domain-remove", "erp.example.com")[0], 0)
        self.assertIn(["network", "disconnect", "-f", "baron-erp-example-com_site", "baron-tunnel"], self.h.docker_calls())
        self.assertEqual(self.h.run("tunnel-down")[0], 0)
        self.assertFalse(os.path.exists(os.path.join(self.h.root, "var/lib/baron/tunnel/token.env")))


class TestHyphenatedSite(TestBackups):
    """0.11.0 fix (found on a real server): Frappe keeps hyphens in backup file names (baron-test_example_com-…)."""

    def test_backup_and_remove_of_a_site_name_with_hyphens(self):
        h1, _ = self.two_images()
        self.set_fake(withFiles=True, backupSlug="my-shop_example_com")
        self.assertEqual(self.create("my-shop.example.com", h1)[0], 0)
        rc, out, err = self.h.run("backup-now", "my-shop.example.com", timeout=120)
        self.assertEqual(rc, 0, out + err)
        b = json.loads(self.h.run("backup-list", "my-shop.example.com")[1])["backups"]
        self.assertEqual(sorted(f.split("-", 1)[1] for f in b[0]["files"]), sorted([
            "my-shop_example_com-database.sql.gz", "my-shop_example_com-files.tar", "my-shop_example_com-private-files.tar",
            "my-shop_example_com-site_config_backup.json"]))
        self.assertTrue(json.loads(self.h.run("backup-verify", "my-shop.example.com", b[0]["id"])[1])["intact"])
        rc, out, _ = self.h.run("site-remove", "my-shop.example.com", "--delete-data", timeout=120)
        self.assertEqual(rc, 0, out)


class TestPullFailureLeavesNothing(Base):
    """0.11.0 fix (found on a real server): a failed image pull left an EMPTY compose file, so every later attempt failed."""

    def test_failed_pull_then_retry(self):
        tok = json.dumps({"token": TestTunnel.TOKEN}).encode()
        with open(self.h.state) as f:
            st = json.load(f)
        st["pullFail"] = ["cloudflared"]
        with open(self.h.state, "w") as f:
            json.dump(st, f)
        rc, out, _ = self.h.run("tunnel-up", "docker.io/library", stdin=tok)
        self.assertNotEqual(rc, 0)
        self.assertIn("could not pull", out)
        compose = os.path.join(self.h.root, "var/lib/baron/tunnel/compose.yaml")
        self.assertFalse(os.path.exists(compose), "no empty file left behind")
        st["pullFail"] = []
        with open(self.h.state, "w") as f:
            json.dump(st, f)
        rc, out, _ = self.h.run("tunnel-up", "docker.io/library", stdin=tok)
        self.assertEqual(rc, 0, out)
        self.assertRegex(open(compose).read(), r"cloudflared@sha256:")


VAULT_HOSTKEY = "AAAAC3NzaC1lZDI1NTE5AAAAIFakeVaultHostKeyForTestsOnly0123456789abcd"
PASSPHRASE = "k" * 20 + "Q_-" + "7" * 20


class TestOffsite(TestBackups):
    """Phase 9: offsite backups. The site server (self.h) pushes ENCRYPTED backups to a backup server (self.v, the same
    helper) through fake_ssh.py, which enforces the backup server's authorized_keys forced command like sshd."""

    def setUp(self):
        super().setUp()
        self.v = HelperEnv()
        self.ssh = os.path.join(self.h.root, "usr/bin/fake-ssh")
        shutil.copyfile(os.path.join(HERE, "fake_ssh.py"), self.ssh)
        os.chmod(self.ssh, 0o755)
        self.ssh_env = {"BARON_HELPER_TEST_SSH": self.ssh, "FAKE_SSH_HOSTKEY": VAULT_HOSTKEY,
                        "FAKE_SSH_VAULT": json.dumps({"root": self.v.root, "helper": self.v.helper, "env": self.v.env()})}

    def tearDown(self):
        self.v.close()
        super().tearDown()

    def srun(self, *args, **kw):
        kw["extra_env"] = dict(self.ssh_env, **(kw.get("extra_env") or {}))
        return self.h.run(*args, **kw)

    def setup_offsite(self, authorize=True):
        rc, out, _ = self.v.run("vault-init")
        self.assertEqual(rc, 0, out)
        rc, out, _ = self.srun("offsite-key")
        self.assertEqual(rc, 0, out)
        k = json.loads(out)
        self.assertEqual(k["serverId"], SERVER_ID)
        if authorize:
            self.assertEqual(self.v.run("vault-authorize", SERVER_ID, "erp-server", k["pub"])[0], 0)
        doc = {"knownHosts": "[backup.example.net]:22 ssh-ed25519 " + VAULT_HOSTKEY, "passphrase": PASSPHRASE}
        rc, out, _ = self.srun("offsite-config", "backup.example.net", "22", "home-vault", stdin=json.dumps(doc).encode())
        self.assertEqual(rc, 0, out)
        return json.loads(out)

    def vault_dir(self, site="erp.example.com"):
        return os.path.join(self.v.root, "var/lib/baron/vault", SERVER_ID, site)

    def decrypt(self, path):
        home = tempfile.mkdtemp()
        try:
            pf = os.path.join(home, "k")
            open(pf, "w").write(PASSPHRASE)
            p = subprocess.run(["gpg", "--batch", "--quiet", "--homedir", home, "--pinentry-mode", "loopback", "--passphrase-file", pf, "--decrypt", path],
                               capture_output=True)
            return p.returncode, p.stdout
        finally:
            shutil.rmtree(home, ignore_errors=True)

    def test_backup_is_sent_encrypted_after_every_backup_and_the_vault_never_has_the_key(self):
        self.ready_site(files=True)
        cfg = self.setup_offsite()
        self.assertTrue(cfg["ping"]["ok"], cfg)
        self.assertEqual(cfg["ping"]["name"], "erp-server")
        keys = open(os.path.join(self.v.root, "var/lib/baron/vault-home/.ssh/authorized_keys")).read()
        self.assertIn('restrict,command="sudo -n /opt/baron/bin/baron-helper vault-receive %s" ssh-ed25519 ' % SERVER_ID, keys)
        rc, out, err = self.srun("backup-now", "erp.example.com", timeout=120)
        self.assertEqual(rc, 0, out + err)
        bid = self.backups()[0]["id"]
        stored = os.listdir(os.path.join(self.vault_dir(), bid))
        self.assertIn("manifest.json.gpg", stored)
        self.assertIn("meta.json", stored)
        self.assertTrue(all(f.endswith(".gpg") or f == "meta.json" for f in stored), stored)
        for f in stored:
            if f.endswith(".gpg"):
                plain = open(os.path.join(self.bdir(bid), f[:-4]), "rb").read()
                enc = open(os.path.join(self.vault_dir(), bid, f), "rb").read()
                self.assertNotEqual(plain[:64], enc[:64])
                self.assertEqual(self.decrypt(os.path.join(self.vault_dir(), bid, f)), (0, plain), f)
        meta = json.load(open(os.path.join(self.vault_dir(), bid, "meta.json")))
        self.assertEqual(meta["meta"]["site"], "erp.example.com")
        self.assertIsInstance(meta["meta"].get("profileRevision"), dict, "the profile travels with the backup (restore on a new server)")
        vault_text = ""
        for dp, _, fs in os.walk(self.v.root):
            for f in fs:
                try:
                    vault_text += open(os.path.join(dp, f), "rb").read().decode("latin-1")
                except OSError:
                    pass
        self.assertNotIn(PASSPHRASE, vault_text, "the backup server never sees the encryption key")
        self.assertNotIn(PASSPHRASE, self.h.audit_raw())
        st = json.loads(self.srun("offsite-status")[1])
        self.assertTrue(st["configured"])
        self.assertEqual(st["sites"][0]["pending"], [])
        self.assertEqual(st["sites"][0]["lastSent"]["id"], bid)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.h.root, "var/lib/baron/offsite/passphrase")).st_mode), 0o600)
        lst = json.loads(self.v.run("vault-list", SERVER_ID)[1])["backups"]
        self.assertEqual([(x["site"], x["backup"], x["hasProfile"]) for x in lst], [("erp.example.com", bid, True)])
        self.assertTrue(json.loads(self.v.run("vault-verify", SERVER_ID, "erp.example.com", bid)[1])["intact"])
        vs = json.loads(self.v.run("vault-status")[1])
        self.assertEqual((vs["servers"][0]["name"], vs["servers"][0]["backups"]), ("erp-server", 1))

    def test_failure_never_fails_the_backup_and_the_next_run_sends_everything_pending(self):
        self.ready_site(files=True)
        self.setup_offsite(authorize=False)
        rc, out, err = self.srun("backup-now", "erp.example.com", timeout=120)
        self.assertEqual(rc, 0, "the local backup succeeds even when the backup server refuses: " + out + err)
        st = json.loads(self.srun("offsite-status")[1])["sites"][0]
        self.assertIn("refused this server's key", st["lastError"]["message"])
        self.assertEqual(len(st["pending"]), 1)
        self.assertEqual(self.srun("backup-now", "erp.example.com", extra_env={"FAKE_SSH_DOWN": "1"}, timeout=120)[0], 0)
        st = json.loads(self.srun("offsite-status")[1])["sites"][0]
        self.assertIn("Connection refused", st["lastError"]["message"])
        self.assertEqual(len(st["pending"]), 2)
        pub = json.loads(self.srun("offsite-key")[1])["pub"]
        self.assertEqual(self.v.run("vault-authorize", SERVER_ID, "erp-server", pub)[0], 0)
        rc, out, err = self.srun("offsite-push", "all", timeout=120)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len(json.loads(out.strip().splitlines()[-1])["sent"]), 2)
        st = json.loads(self.srun("offsite-status")[1])["sites"][0]
        self.assertEqual((st["pending"], st["lastError"]), ([], None))
        self.assertEqual(len(os.listdir(self.vault_dir())), 2 + 0 * len(st["sent"]))

    def test_receive_only_never_overwrites_and_a_corrupted_transfer_leaves_nothing(self):
        self.ready_site(files=True)
        self.setup_offsite()
        self.assertEqual(self.srun("backup-now", "erp.example.com", extra_env={"FAKE_SSH_CORRUPT": "1"}, timeout=120)[0], 0)
        bid = self.backups()[0]["id"]
        st = json.loads(self.srun("offsite-status")[1])["sites"][0]
        self.assertIn("checksum mismatch", st["lastError"]["message"])
        self.assertFalse(os.path.isdir(self.vault_dir()) and os.listdir(self.vault_dir()), "no partial backup kept")
        self.assertEqual(self.srun("offsite-push", "erp.example.com", timeout=120)[0], 0)
        target = os.path.join(self.vault_dir(), bid, "manifest.json.gpg")
        before = open(target, "rb").read()
        # the same backup again: the vault answers "exists" and keeps what it has
        rc, out, err = self.srun("offsite-push", "erp.example.com", "--backup", bid, timeout=120)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(open(target, "rb").read(), before)
        # the receive verb only knows ping and put
        for req in ({"op": "delete", "site": "erp.example.com", "backup": bid}, {"op": "read"}, {"op": "put", "site": "../x", "backup": bid}):
            rc, out, _ = self.v.run("vault-receive", SERVER_ID, stdin=json.dumps(req).encode() + b"\n")
            self.assertEqual(rc, 64, out)
        self.assertTrue(os.path.isfile(target))
        other = "0f1c2c0e-3d7a-4b4e-9a51-0d6c1e2f3a4b"
        self.assertEqual(self.v.run("vault-receive", other, stdin=b'{"op":"ping"}\n')[0], 65, "unknown servers are refused")
        self.assertEqual(self.v.run("vault-revoke", SERVER_ID)[0], 0)
        self.assertNotIn(SERVER_ID, open(os.path.join(self.v.root, "var/lib/baron/vault-home/.ssh/authorized_keys")).read())
        self.assertTrue(os.path.isfile(target), "revoking keeps the data")
        self.assertIn("refused this server's key", json.loads(self.srun("offsite-test")[1])["ping"]["message"])

    def test_wrong_pinned_host_key_is_refused(self):
        self.ready_site()
        self.setup_offsite()
        rc, out, _ = self.srun("offsite-test", extra_env={"FAKE_SSH_HOSTKEY": "AAAAC3NzaC1lZDI1NTE5AAAAIOther"})
        self.assertIn("host key does not match", json.loads(out)["ping"]["message"])
        bad = {"knownHosts": "backup.example.net ssh-ed25519 $(id)", "passphrase": PASSPHRASE}
        self.assertEqual(self.srun("offsite-config", "backup.example.net", "22", "v", stdin=json.dumps(bad).encode())[0], 64)
        bad = {"knownHosts": "backup.example.net ssh-ed25519 " + VAULT_HOSTKEY, "passphrase": "short"}
        self.assertEqual(self.srun("offsite-config", "backup.example.net", "22", "v", stdin=json.dumps(bad).encode())[0], 64)

    def test_retention_keeps_daily_monthly_newest_and_recent(self):
        self.assertEqual(self.v.run("vault-init")[0], 0)
        self.assertEqual(self.v.run("vault-authorize", SERVER_ID, "s", "AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43)[0], 0)
        base = os.path.join(self.v.root, "var/lib/baron/vault", SERVER_ID, "erp.example.com")
        ids = ["20260101-020000-scheduled", "20260115-020000-scheduled", "20260201-020000-scheduled", "20260202-020000-scheduled",
               "20260202-010000-manual", "20260203-020000-scheduled"]
        for b in ids:
            os.makedirs(os.path.join(base, b))
            json.dump({"files": []}, open(os.path.join(base, b, "meta.json"), "w"))
        rc, out, _ = self.v.run("vault-retention", "2", "2")
        self.assertEqual(rc, 0, out)
        left = sorted(os.listdir(base))
        # newest of the last 2 days (02-03, 02-02) + newest of the last 2 months (02, 01) — 01-15 is the newest of January
        self.assertEqual(left, ["20260115-020000-scheduled", "20260202-020000-scheduled", "20260203-020000-scheduled"], out)
        self.assertEqual(self.v.run("vault-retention", "0", "1")[0], 64)

    def test_restore_from_offsite_upload_encrypted_then_decrypt_on_the_target(self):
        import base64
        self.ready_site(files=True)
        self.setup_offsite()
        self.assertEqual(self.srun("backup-now", "erp.example.com", timeout=120)[0], 0)
        bid = self.backups()[0]["id"]
        files = [f for f in json.loads(self.v.run("vault-list", SERVER_ID)[1])["backups"][0]["files"]]
        for up, pw, ok in (("a" * 16, "w" * 43, False), ("b" * 16, PASSPHRASE, True)):
            for name in files:
                rc, out, _ = self.v.run("vault-read", SERVER_ID, "erp.example.com", bid, name)
                self.assertEqual(rc, 0, out)
                raw = b"".join(base64.b64decode(l) for l in out.splitlines() if l)
                rc, out, _ = self.srun("backup-upload", "erp.example.com", up, name, "0", stdin=base64.b64encode(raw))
                self.assertEqual(rc, 0, out)
            rc, out, _ = self.srun("backup-import", "erp.example.com", up, stdin=json.dumps({"passphrase": pw}).encode())
            if not ok:
                self.assertEqual(rc, 65, out)
                self.assertIn("wrong encryption key", out)
                self.assertFalse(os.path.exists(os.path.join(self.h.root, "var/lib/baron/uploads/erp-example-com", up)), "upload discarded")
                continue
            self.assertEqual(rc, 0, out)
            new = json.loads(out)["backup"]
            self.assertTrue(new.endswith("-uploaded"))
            self.assertTrue(json.loads(self.srun("backup-verify", "erp.example.com", new)[1])["intact"])
        self.assertEqual(self.srun("vault-read", SERVER_ID, "erp.example.com", bid, "../../etc/shadow")[0], 64)

    def test_monitor_reports_offsite_state_per_site(self):
        self.ready_site()
        TestMonitoring.fake_proc(self)
        mon = json.loads(self.srun("monitor")[1])
        self.assertFalse(mon["offsite"])
        self.assertNotIn("offsite", mon["sites"][0])
        self.setup_offsite(authorize=False)
        self.assertEqual(self.srun("backup-now", "erp.example.com", timeout=120)[0], 0)
        mon = json.loads(self.srun("monitor")[1])
        self.assertTrue(mon["offsite"])
        self.assertEqual(mon["sites"][0]["offsite"]["pending"], 1)
        self.assertIn("refused", mon["sites"][0]["offsite"]["lastError"]["message"])

    def test_disable_removes_key_and_settings(self):
        self.ready_site()
        self.setup_offsite()
        self.assertEqual(self.srun("offsite-disable")[0], 0)
        self.assertFalse(os.path.exists(os.path.join(self.h.root, "var/lib/baron/offsite")))
        self.assertFalse(json.loads(self.srun("offsite-status")[1])["configured"])
        self.assertEqual(self.srun("offsite-push", "all")[0], 65)


class TestMaintenance(TestBackups):
    """Phase 9: maintenance buttons, migrate / install / uninstall jobs (backup first), backup copies, site check."""

    def frappe_calls(self):
        return self.fake()["compose"]["baron-erp-example-com"].get("frappe", [])

    def test_quick_actions_run_fixed_frappe_commands(self):
        self.ready_site()
        for action, want in (("clear-cache", [["clear-cache"], ["clear-website-cache"]]), ("maintenance-on", [["set-maintenance-mode", "on"]]),
                             ("scheduler-off", [["disable-scheduler"]])):
            before = len(self.frappe_calls())
            rc, out, err = self.h.run("site-maint", "erp.example.com", action)
            self.assertEqual(rc, 0, out + err)
            self.assertEqual(self.frappe_calls()[before:], want)
        st = json.loads(self.h.run("site-status", "erp.example.com")[1])
        self.assertEqual((st["maintenanceMode"], st["schedulerPaused"]), (True, True))
        self.assertEqual(self.h.run("site-maint", "erp.example.com", "drop-database")[0], 64)
        c = json.loads(self.h.run("site-check", "erp.example.com")[1])
        self.assertEqual((c["ping"], c["users"], c["installedApps"]), (True, 3, ["frappe", "erpnext"]))

    def test_migrate_makes_a_backup_first_and_a_failure_stops_the_site(self):
        self.ready_site()
        rc, out, err = self.h.run("site-migrate", "erp.example.com", timeout=120)
        self.assertEqual(rc, 0, out + err)
        st = json.loads(self.h.run("site-status", "erp.example.com")[1])
        self.assertEqual(st["state"], "ready", st)
        self.assertEqual([b["kind"] for b in self.backups()], ["pre-maint"])
        self.assertIn(["migrate"], self.frappe_calls())
        self.set_fake(maintFail="migrate")
        rc, out, err = self.h.run("site-migrate", "erp.example.com", timeout=120)
        st = json.loads(self.h.run("site-status", "erp.example.com")[1])
        self.assertEqual(st["state"], "update-failed", st)
        self.assertIn("restore %s to go back" % self.backups()[0]["id"], st["message"])
        self.assertNotIn("maint", {k: v for k, v in st.items() if v})

    def test_install_and_uninstall_apps_from_the_image_only(self):
        self.ready_site()
        self.assertEqual(self.h.run("site-app-install", "erp.example.com", "hrms")[0], 65, "not in the image")
        self.assertEqual(self.h.run("site-app-install", "erp.example.com", "erpnext")[0], 65, "already installed")
        self.assertEqual(self.h.run("site-app-uninstall", "erp.example.com", "frappe")[0], 65)
        rc, out, err = self.h.run("site-app-uninstall", "erp.example.com", "erpnext", timeout=120)
        self.assertEqual(rc, 0, out + err)
        self.assertIn(["uninstall-app", "erpnext", "--yes", "--no-backup"], self.frappe_calls())
        self.assertEqual(json.loads(self.h.run("site-status", "erp.example.com")[1])["apps"], [])
        rc, out, err = self.h.run("site-app-install", "erp.example.com", "erpnext", timeout=120)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(self.h.run("site-status", "erp.example.com")[1])["apps"], ["erpnext"])
        self.assertEqual([b["kind"] for b in self.backups()], ["pre-maint", "pre-maint"])

    def test_backup_copy_to_another_site(self):
        h1, _ = self.ready_site(files=True)
        self.assertEqual(self.create("drill.example.com", h1)[0], 0)
        self.assertEqual(self.h.run("backup-now", "erp.example.com", timeout=120)[0], 0)
        bid = self.backups()[0]["id"]
        rc, out, err = self.h.run("backup-copy", "erp.example.com", bid, "drill.example.com")
        self.assertEqual(rc, 0, out + err)
        new = json.loads(out)["backup"]
        self.assertTrue(json.loads(self.h.run("backup-verify", "drill.example.com", new)[1])["intact"])
        man = json.load(open(os.path.join(self.h.root, "var/lib/baron/backups/drill-example-com", new, "manifest.json")))
        self.assertEqual(man["copiedFrom"]["site"], "erp.example.com")
        self.assertNotIn("copiedFrom", json.load(open(os.path.join(self.bdir(bid), "manifest.json"))), "the source manifest is untouched")
        self.assertEqual(self.h.run("backup-copy", "erp.example.com", bid, "erp.example.com")[0], 64)
        rc, out, _ = self.h.run("site-restore", "drill.example.com", new, timeout=120)
        self.assertEqual(rc, 0, out)

    def test_maintenance_mode_restarts_the_backend_and_a_503_is_healthy_only_in_maintenance_mode(self):
        self.ready_site()
        self.set_fake(ping503=True)
        rc, out, err = self.h.run("site-maint", "erp.example.com", "maintenance-on", timeout=120)
        self.assertEqual(rc, 0, out + err)
        calls = self.fake()["compose"]["baron-erp-example-com"]["calls"]
        self.assertIn(["restart", "backend", "websocket"], calls)
        rc, out, err = self.h.run("site-migrate", "erp.example.com", timeout=300)
        self.assertEqual(json.loads(self.h.run("site-status", "erp.example.com")[1])["state"], "ready", "Frappe answering 503 in maintenance mode is up")
        self.set_fake(ping503=False)
        self.assertEqual(self.h.run("site-maint", "erp.example.com", "maintenance-off", timeout=120)[0], 0)
        self.set_fake(ping503=True)
        self.h.run("site-migrate", "erp.example.com", timeout=600)
        st = json.loads(self.h.run("site-status", "erp.example.com")[1])
        self.assertEqual(st["state"], "update-failed", "outside maintenance mode a 503 is a failure")

    def test_a_drill_site_is_removed_completely_without_a_backup_of_itself(self):
        h1, _ = self.ready_site(files=True)
        drill = "drill-abc123.baron-drill.local"
        self.assertEqual(self.create(drill, h1)[0], 0)
        self.assertEqual(self.h.run("backup-now", "erp.example.com", timeout=120)[0], 0)
        bid = self.backups()[0]["id"]
        new = json.loads(self.h.run("backup-copy", "erp.example.com", bid, drill)[1])["backup"]
        self.assertEqual(self.h.run("site-restore", drill, new, timeout=120)[0], 0)
        base = os.path.join(self.h.root, "var/lib/baron/backups/drill-abc123-baron-drill-local")
        self.assertTrue(os.path.isdir(base))
        rc, out, err = self.h.run("site-remove", drill, "--delete-data", timeout=120)
        self.assertEqual(rc, 0, out + err)
        self.assertIsNone(json.loads(out)["backup"], "no pre-remove backup of a drill site")
        self.assertFalse(os.path.exists(base), "its backups (the copy, the pre-restore backup) are gone too")
        self.assertTrue(os.path.isdir(self.bdir(bid)), "the real site's backup is untouched")


class TestPhase10(TestBackups):
    """Phase 10: the same image on another server (export → chunks → import), dev sites, staging copies."""

    def setUp(self):
        super().setUp()
        self.t = HelperEnv()
        st = json.load(open(self.t.state))
        st["templateVersion"] = "baron-builder/2"
        json.dump(st, open(self.t.state, "w"))

    def tearDown(self):
        self.t.close()
        super().tearDown()

    def transfer(self, h, sha=None):
        import base64
        rc, out, err = self.h.run("image-export", h, timeout=120)
        self.assertEqual(rc, 0, out + err)
        exp = json.loads(out)
        for kind in ("manifest", "image"):
            rc, out, _ = self.h.run("image-read", h, kind)
            self.assertEqual(rc, 0, out)
            raw = b"".join(base64.b64decode(l) for l in out.splitlines() if l)
            for i in range(0, max(len(raw), 1), 1000):
                rc, o, _ = self.t.run("image-upload", h, kind, str(i // 1000), stdin=base64.b64encode(raw[i:i + 1000]))
                self.assertEqual(rc, 0, o)
        return exp, self.t.run("image-import", h, sha or exp["sha256"], timeout=120)

    def test_the_same_image_moves_to_another_server_only_after_its_checks(self):
        h1, _ = self.ready_site()
        exp, (rc, out, err) = self.transfer(h1)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out)["image"], "baron/frappe:" + h1)
        st = json.loads(self.t.run("build-status", h1)[1])
        self.assertEqual((st["state"], st["manifest"]["image"]), ("done", "baron/frappe:" + h1), "the target knows the image like a local build")
        bm = json.load(open(os.path.join(self.t.root, "var/lib/baron/build", h1, "manifest.json")))
        self.assertEqual(bm["profileRevision"]["hash"][:12], h1, "the profile revision travels with the image (backups there can be rebuilt elsewhere)")
        self.assertEqual(json.load(open(self.t.state))["loaded"], ["baron/frappe:" + h1])
        self.assertFalse(os.listdir(os.path.join(self.t.root, "var/lib/baron/images/incoming")), "staging files removed")
        self.assertEqual(self.h.run("image-export-drop", h1)[0], 0)
        self.assertFalse(os.path.exists(os.path.join(self.h.root, "var/lib/baron/images", h1 + ".tar.gz")))
        # a wrong checksum, or an archive that would also tag another image, is never loaded
        _, (rc, out, _) = self.transfer(h1, sha="0" * 64)
        self.assertEqual(rc, 65, out)
        self.assertIn("checksum", out)
        self.set_fake(saveTags=["baron/frappe:" + h1, "ubuntu:latest"])
        _, (rc, out, _) = self.transfer(h1)
        self.assertEqual(rc, 65, out)
        self.assertIn("exactly baron/frappe:", out)
        self.assertEqual(json.load(open(self.t.state))["loaded"], ["baron/frappe:" + h1])
        self.assertEqual(self.t.run("image-upload", h1, "image", "5", stdin=b"AAAA")[0], 64, "chunks in order")
        # 1.12.1: an interrupted transfer (manifest and part of the image sent, never imported) does not block a new one
        for kind in ("manifest", "image"):
            self.assertEqual(self.t.run("image-upload", h1, kind, "0", stdin=base64.b64encode(b"stale"))[0], 0)
        self.assertEqual(self.t.run("image-upload", h1, "image", "1", stdin=base64.b64encode(b"stale"))[0], 0)
        self.set_fake(saveTags=None)
        _, (rc, out, err) = self.transfer(h1)
        self.assertEqual(rc, 0, out + err)
        self.assertFalse(os.listdir(os.path.join(self.t.root, "var/lib/baron/images/incoming")), "staging files removed")

    def test_dev_site_working_copies_mounted_reload_and_developer_mode(self):
        self.ready_site()
        self.assertEqual(self.h.run("site-dev", "erp.example.com", "private_app")[0], 65, "not installed on the site")
        rc, out, err = self.h.run("site-dev", "erp.example.com", "erpnext", timeout=120)
        self.assertEqual(rc, 0, out + err)
        r = json.loads(out)
        self.assertTrue(r["dir"].endswith("/home/baron/baron-dev/erp-example-com"))
        self.assertTrue(os.path.isfile(os.path.join(r["dir"], "erpnext/erpnext/__init__.py")))
        compose = open(os.path.join(self.site_dir("erp.example.com"), "compose.yaml")).read()
        self.assertIn("    - %s/erpnext:/home/frappe/frappe-bench/apps/erpnext\n" % r["dir"], compose)
        self.assertIn("      - %s/erpnext:/home/frappe/frappe-bench/apps/erpnext:ro\n" % r["dir"], compose)
        self.assertIn('"--reload", "frappe.app:application"', compose)
        self.assertNotIn('"--preload"', compose)
        self.assertIn(["set-config", "developer_mode", "1"], self.frappe_calls())
        self.assertEqual(self.h.run("site-dev", "erp.example.com", "erpnext")[0], 65, "already a dev site")
        self.assertEqual(self.h.run("site-resize", "erp.example.com", "medium", timeout=120)[0], 0)
        self.assertIn("/apps/erpnext\n", open(os.path.join(self.site_dir("erp.example.com"), "compose.yaml")).read(), "re-rendering keeps the working copies")
        self.assertNotIn("yarnInstalls", self.fake(), "no package.json in the copy: nothing to install")
        # 1.12.2: an app with its own JavaScript dependencies gets them (throw-away container, uid 1000, image's npm registry)
        with open(os.path.join(r["dir"], "erpnext/package.json"), "w") as f:
            f.write("{}")
        with open(os.path.join(r["dir"], "erpnext/yarn.lock"), "w") as f:
            f.write("")
        rc, out, err = self.h.run("site-dev-build", "erp.example.com", timeout=120)
        self.assertEqual(rc, 0, out + err)
        b = self.fake()["assetBuilds"][-1]
        self.assertEqual(b["app"], "erpnext")
        self.assertEqual((b["network"], b["memory"]), ("none", "3g"), "a throw-away container, not the backend's 768 MiB limit")
        self.assertIn("baron-erp-example-com_sites:/home/frappe/frappe-bench/sites", b["mounts"])
        self.assertIn("%s/erpnext:/home/frappe/frappe-bench/apps/erpnext" % r["dir"], b["mounts"], "the working copy is what gets built")
        inst = self.fake()["yarnInstalls"]
        self.assertEqual(len(inst), 1)
        self.assertEqual(inst[0]["dir"], os.path.join(r["dir"], "erpnext"))
        self.assertEqual(inst[0]["user"], "1000:1000")
        self.assertIn("--frozen-lockfile", inst[0]["args"])
        self.assertIn("--registry", inst[0]["args"])
        self.assertEqual(self.h.run("site-dev-build", "erp.example.com", timeout=120)[0], 0)
        self.assertEqual(len(self.fake()["yarnInstalls"]), 1, "node_modules present: not installed again")
        self.set_fake(assetFail=True)
        rc, out, _ = self.h.run("site-dev-build", "erp.example.com", timeout=120)
        self.assertEqual(rc, 70)
        self.assertIn("fatal error: runtime: out of memory", json.loads(out)["message"], "the cause, not only the stack's tail")
        self.assertIn("out of memory", open(os.path.join(self.site_dir("erp.example.com"), "dev.log")).read(), "full output kept")
        self.set_fake(assetFail=False)
        # an image built before baron-builder/4 has no yarn: a clear refusal, not a Frappe stack trace
        self.set_fake(noYarn=True)
        rc, out, _ = self.h.run("site-dev-build", "erp.example.com", timeout=120)
        self.assertEqual(rc, 65)
        self.assertIn("baron-builder/4", json.loads(out)["message"])
        self.assertIn("New Revision", json.loads(out)["message"])

    def test_staging_never_mails_and_stays_so_after_a_restore(self):
        self.ready_site(files=True)
        rc, out, err = self.h.run("site-staging", "erp.example.com", "on", timeout=120)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.frappe_calls()[-2:], [["set-config", "mute_emails", "1"], ["disable-scheduler"]])
        self.assertTrue(json.loads(self.h.run("site-status", "erp.example.com")[1])["staging"])
        self.assertEqual(self.h.run("backup-now", "erp.example.com", timeout=120)[0], 0)
        n = len(self.frappe_calls())
        self.assertEqual(self.h.run("site-restore", "erp.example.com", self.backups()[0]["id"], timeout=120)[0], 0)
        self.assertEqual(self.frappe_calls()[n:][-2:], [["set-config", "mute_emails", "1"], ["disable-scheduler"]], "re-applied after the restore")
        self.assertEqual(self.h.run("site-staging", "erp.example.com", "off", timeout=120)[0], 0)
        self.assertEqual(self.frappe_calls()[-1], ["enable-scheduler"])

    def frappe_calls(self):
        return self.fake()["compose"]["baron-erp-example-com"].get("frappe", [])


# The Phase 9 classes reuse the fixtures of their parents but must not run the parents' tests again.
for _cls in (TestOffsite, TestMaintenance, TestPhase10):
    for _name in dir(_cls):
        if _name.startswith("test_") and _name not in _cls.__dict__:
            setattr(_cls, _name, None)
