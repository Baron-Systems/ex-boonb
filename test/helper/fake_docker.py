#!/usr/bin/env python3
"""Fake docker for baron-helper unit tests: appends its argv (JSON) to $FAKE_DOCKER_LOG and returns canned output.
Containers are described in $FAKE_DOCKER_STATE (JSON: {"containers": {id: inspect-doc}, ...})."""
import gzip
import hashlib
import io
import tarfile
import json
import os
import sys
import time

argv = sys.argv[1:]
# The helper rebuilds the environment from scratch, so paths come from this file's location (<root>/usr/bin/docker).
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LOG = os.path.join(ROOT, "docker-argv.log")
with open(LOG, "a") as f:
    f.write(json.dumps(argv) + "\n")
with open(os.path.join(ROOT, "docker-env.json"), "w") as f:
    json.dump(dict(os.environ), f)
# Like the real buildx CLI (0.2x+): every buildx call writes a token seed into $DOCKER_CONFIG.
if argv[:1] == ["buildx"] and os.environ.get("DOCKER_CONFIG"):
    with open(os.path.join(os.environ["DOCKER_CONFIG"], ".token_seed"), "w") as f:
        f.write("seed")
state = json.load(open(os.path.join(ROOT, "docker-state.json")))
C = state.get("containers", {})


def done(text="", rc=0):
    sys.stdout.write(text)
    sys.exit(rc)


if argv[:1] == ["version"]:
    done('{"Server":{"Version":"29.1.0"}}\n')
if argv[:2] == ["compose", "version"]:
    done("5.0.0\n")
if argv[:1] == ["info"] and "{{.DockerRootDir}}" in argv:
    done("/var/lib/docker\n")
if argv[:1] == ["info"]:
    done('{"ServerVersion":"29.1.0"}\n')
if argv[:2] == ["ps", "-aq"]:
    done("".join(i + "\n" for i in C))
if argv[:2] == ["ps", "-a"]:
    done("".join(json.dumps({"ID": i, "Names": d["Name"].lstrip("/")}) + "\n" for i, d in C.items()))
if argv[:2] == ["container", "inspect"] and argv[-1] == "baron-tunnel":
    done("true\n" if state.get("tunnel") else "", 0 if state.get("tunnel") else 1)
if argv[:2] == ["container", "inspect"] and argv[-1] not in ("baron-proxy", "baron-mariadb"):
    ids = argv[3:]
    docs = [C[i] for i in ids if i in C]
    done(json.dumps(docs), 0 if len(docs) == len(ids) else 1)
def hashlib_sha(x):
    return hashlib.sha256(x.encode()).hexdigest()


def save():
    with open(os.path.join(ROOT, "docker-state.json"), "w") as f:
        json.dump(state, f)


built = state.setdefault("built", {})
# ---- Phase 4e: sites (compose projects, shared MariaDB, pulls)
sites_state = state.setdefault("compose", {})
if argv[:1] == ["pull"] and any(x in argv[-1] for x in state.get("pullFail", [])):
    done("Error response from daemon: pull access denied\n", 1)
if argv[:1] == ["pull"]:
    state.setdefault("pulled", []).append(argv[-1])
    save()
    done(argv[-1] + "\n")
if argv[:2] == ["image", "inspect"] and any("RepoDigests" in a for a in argv):
    ref = argv[-1]
    done("%s@sha256:%s\n" % (ref.rsplit(":", 1)[0], hashlib_sha(ref)) if ref in state.get("pulled", []) else "", 0 if ref in state.get("pulled", []) else 1)
if argv[:2] == ["network", "ls"] and "-q" in argv:
    done("".join("n%d\n" % i for i, _ in enumerate(state.get("netSubnets", []))))
if argv[:2] == ["network", "inspect"] and argv[2] == "--format" and "Subnet" in argv[3] and argv[-1] != "baron-build":
    done(" ".join(state.get("netSubnets", [])) + "\n")
if argv[:2] == ["container", "inspect"] and argv[-1] == "baron-proxy":
    if "--format" in argv:
        done("true\n" if state.get("proxy") else "", 0 if state.get("proxy") else 1)
    done("[]", 0 if state.get("proxy") else 1)
if argv[:3] == ["exec", "baron-proxy", "caddy"]:
    state.setdefault("caddy", []).append(argv[3:])
    save()
    if argv[3] == "validate" and state.get("caddyInvalid"):
        done("Error: adapting config using caddyfile: bad\n", 1)
    done("ok\n")
if argv[:2] == ["container", "inspect"] and argv[-1] == "baron-mariadb":
    done("[]", 0 if state.get("sharedDb") else 1)
if argv[:1] == ["compose"]:
    proj = argv[argv.index("-p") + 1]
    rest = argv[argv.index("--project-directory") + 2:]
    p_state = sites_state.setdefault(proj, {"up": [], "calls": []})
    p_state["calls"].append(rest)
    if proj == "baron-mariadb" and rest[:2] == ["up", "-d"]:
        state["sharedDb"] = True
    if proj == "baron-proxy" and rest[:2] == ["up", "-d"]:
        state["proxy"] = True
    if proj == "baron-tunnel" and rest[:2] == ["up", "-d"]:
        state["tunnel"] = state.get("tunnel", 0) + 1
    if proj == "baron-tunnel" and rest[:1] == ["down"]:
        state["tunnel"] = 0
    if rest[:1] == ["logs"]:
        save()
        done("backend-1  | 2026-11-26T10:00:00Z booted\n")
    if rest[:1] == ["up"]:
        p_state["up"] = sorted(set(p_state["up"] + (rest[2:] or ["*"])))
    if rest[:1] == ["run"] and "migrate" in rest:
        p_state.setdefault("migrations", []).append({"file": argv[argv.index("-f") + 1], "image": open(argv[argv.index("-f") + 1]).read().split("image: baron/frappe:", 1)[1].split()[0]})
        save()
        done("migrate failed: patch boom\n" if state.get("migrateFail") else "Migrating erp.example.com\n", 1 if state.get("migrateFail") else 0)
    if rest[:1] == ["run"]:
        if "--entrypoint" in rest and "cat" in rest:  # site_config.json
            save()
            done(json.dumps({"db_name": "_0123456789abcdef", "db_password": "pw"}) + "\n")
        src = rest[rest.index("-v") + 1].split(":")[0]
        with open(src) as f:
            p_state["setup"] = json.load(f)
        p_state["setupMode"] = oct(os.stat(src).st_mode & 0o777)
        save()
        if state.get("createMode") == "fail":
            done("frappe.exceptions.ValidationError: boom\n", 1)
        done("@@SITE@@ created\n")
    if rest[:1] == ["exec"] and "get_installed_apps" in " ".join(rest):  # Phase 9 site-check
        save()
        done(json.dumps({"users": 3, "doctypes": 900, "tables": 950, "installedApps": state.get("installedApps", ["frappe", "erpnext"]),
                         "maintenance": False, "scheduler": True}) + "\n")
    if rest[:1] == ["exec"] and "--site" in rest and any(a in rest for a in ("install-app", "uninstall-app", "migrate", "clear-cache", "clear-website-cache",
                                                                              "set-maintenance-mode", "enable-scheduler", "disable-scheduler", "set-config")):
        p_state.setdefault("frappe", []).append(rest[rest.index("--site") + 2:])
        save()
        failing = state.get("maintFail") in rest
        done("boom: patch failed\n" if failing else "ok\n", 1 if failing else 0)
    if rest[:1] == ["exec"] and "frappe.app" not in rest and "backup" in rest:
        save()
        done("Backup Summary\n", 1 if state.get("backupMode") == "fail" else 0)
    if rest[:1] == ["exec"]:
        save()
        done("HTTP503\n" if state.get("ping503") else '{"message":"pong"}\n')
    if rest[:2] == ["ps", "-q"]:
        save()
        done("c" * 64 + "\n")
    if rest[:1] == ["ps"]:
        save()
        done("".join(json.dumps({"Service": s, "Name": proj + "-" + s + "-1", "ID": "x", "State": "running", "Status": "Up", "Health": "", "ExitCode": 0}) + "\n"
                     for s in ("backend", "frontend")))
    if rest[:1] == ["down"]:
        p_state["down"] = rest
    save()
    done("")
if argv[:1] == ["exec"] and "mariadb-admin" in argv:
    done("mysqld is alive\n")
if argv[:1] == ["exec"] and "MYSQL_PWD" in argv and any(a.startswith("-u_") for a in argv):  # dump import as the SITE user
    state.setdefault("imports", []).append({"user": [a for a in argv if a.startswith("-u_")][0][2:], "db": argv[-1], "bytes": len(sys.stdin.buffer.read()),
                                            "pwdInEnv": bool(os.environ.get("MYSQL_PWD"))})
    save()
    done("")
if argv[:1] == ["exec"] and "MYSQL_PWD" in argv:
    sql = sys.stdin.read() if "-i" in argv else argv[-1]
    state.setdefault("sql", []).append({"sql": sql, "pwdInEnv": bool(os.environ.get("MYSQL_PWD")), "container": argv[4] if "-i" in argv else argv[3]})
    save()
    done("")
if argv[:2] == ["network", "connect"] or argv[:2] == ["network", "disconnect"]:
    state.setdefault("netOps", []).append(argv)
    save()
    done("")
if argv[:1] == ["cp"]:
    dest = argv[-1]
    n = state.get("backups", 0) + 1
    state["backups"] = n
    save()
    with gzip.open(os.path.join(dest, "20261125_00000%d-site-database.sql.gz" % n), "wb") as f:
        f.write(b"CREATE TABLE t (x int);\n")
    if state.get("withFiles"):
        for kind in ("files", "private-files"):
            with open(os.path.join(dest, "20261125_00000%d-site-%s.tar" % (n, kind)), "wb") as f:
                f.write(b"tar-" + kind.encode())
    done("")
if argv[:1] == ["run"] and "--entrypoint" in argv and argv[argv.index("--entrypoint") + 1] == "tar" and "/home/frappe/frappe-bench/apps" in argv:
    # Phase 10: one app copied out of the image (dev site)
    app = argv[-1]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in (("%s/%s/__init__.py" % (app, app), b"__version__ = '1.0'\n"), ("%s/pyproject.toml" % app, b"[project]\n")):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    state.setdefault("devCopies", []).append(app)
    save()
    sys.stdout.buffer.write(buf.getvalue())
    sys.exit(0)
if argv[:2] == ["image", "save"]:
    tag = argv[-1]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        tags = state.get("saveTags") or [tag]
        data = json.dumps([{"Config": "c.json", "RepoTags": tags, "Layers": []}]).encode()
        ti = tarfile.TarInfo("manifest.json")
        ti.size = len(data)
        t.addfile(ti, io.BytesIO(data))
    sys.stdout.buffer.write(buf.getvalue())
    sys.exit(0)
if argv[:2] == ["image", "load"]:
    data = sys.stdin.buffer.read()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r") as t:
        tags = [x for e in json.loads(t.extractfile("manifest.json").read()) for x in e["RepoTags"]]
    for tg in tags:
        h = tg.split(":", 1)[1]
        built[h] = {"labels": (state.get("loadLabels") or {}).get(h) or {"com.baronsystems.role": "frappe-image", "com.baronsystems.profile-hash": h + "0" * 52,
                                                                        "com.baronsystems.builder": state.get("templateVersion", "")}}
    state.setdefault("loaded", []).extend(tags)
    save()
    done("Loaded image: %s\n" % ", ".join(tags))
if argv[:1] == ["run"] and "--entrypoint" in argv and argv[argv.index("--entrypoint") + 1] == "tar" and "-cf" in argv:
    # the site's private/backups as a tar stream (Phase 7 copy path)
    n = state.get("backups", 0) + 1
    state["backups"] = n
    save()
    if state.get("backupCopyFail"):
        done("", 1)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        def add(name, data):
            ti = tarfile.TarInfo("./" + name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        stamp = "20261125_00000%d" % n
        slug = state.get("backupSlug", "site")  # Frappe: dots → underscores, hyphens kept
        add(stamp + "-%s-database.sql.gz" % slug, gzip.compress(b"CREATE TABLE t (x int);\n"))
        add(stamp + "-%s-site_config_backup.json" % slug, b'{"db_name": "_0123456789abcdef"}')
        if state.get("withFiles"):
            for kind in ("files", "private-files"):
                inner = io.BytesIO()
                with tarfile.open(fileobj=inner, mode="w") as it:
                    ti = tarfile.TarInfo("./erp.example.com/%s/x.txt" % ("public/files" if kind == "files" else "private/files"))
                    ti.size = 1
                    it.addfile(ti, io.BytesIO(b"x"))
                add("%s-%s-%s.tar" % (stamp, slug, kind), inner.getvalue())
    sys.stdout.buffer.write(buf.getvalue())
    sys.exit(0)
if argv[:1] == ["run"] and "--entrypoint" in argv and argv[argv.index("--entrypoint") + 1] == "python" and "str(getattr(importlib.import_module(a)" in argv[-1]:
    tag = [a for a in argv if a.startswith("baron/frappe:")][0].split(":", 1)[1]
    done(json.dumps((state.get("versions") or {}).get(tag) or {"frappe": "16.23.0", "erpnext": "16.20.1", "private_app": "1.0"}) + "\n")
if argv[:1] == ["run"] and "-v" in argv and any(a.endswith("_sites:/vol") for a in argv):
    tag = [a for a in argv if a.startswith("baron/frappe:")][0].split(":", 1)[1]
    data = sys.stdin.buffer.read() if "-i" in argv else b""
    state.setdefault("volRuns", []).append({"tag": tag, "cmd": argv[-1], "stdinBytes": len(data), "stdinTar": data[:5] != b"" and data[257:262] == b"ustar"})
    save()
    done("")
if argv[:2] == ["image", "ls"] and argv[-1] == "baron/frappe":
    done("".join(json.dumps({"ID": "sha256:" + hashlib_sha(t), "Tag": t, "Size": "3GB", "CreatedSince": "1 hour ago"}) + "\n" for t in state.get("built", {})))
if argv[:2] == ["volume", "inspect"] and "{{.Mountpoint}}" in argv:
    done("/var/lib/docker/volumes/%s/_data\n" % argv[-1])
if argv[:1] == ["run"] and "cat" in argv and argv[-1].endswith("apps.txt"):
    done("".join(a + "\n" for a in (state.get("verify") or {}).get("apps", {"frappe": 1, "erpnext": 1})))
if argv[:2] == ["image", "inspect"] and argv[-1].startswith("baron/frappe:"):
    tag = argv[-1].split(":", 1)[1]
    if tag not in built:
        done("", 1)
    if "{{json .Config.Labels}}" in argv:
        done(json.dumps(built[tag]["labels"]) + "\n")
    if "{{.Id}}" in argv:
        done("sha256:%s\n" % ("e" * 64))
    done("sha256:%s 1234567\n" % ("e" * 64))
if argv[:2] == ["image", "inspect"]:
    i = argv[-1]
    tags = [("baron/frappe:" + t) for t, b in state.get("built", {}).items() if "sha256:" + hashlib_sha(t) == i]
    done(json.dumps([{"Id": i, "RepoTags": tags}]), 0 if (i in state.get("images", []) or tags) else 1)
if argv[:2] == ["network", "inspect"] and argv[-1] == "baron-build":
    done(state.get("buildNetworkInspect", "false 10.210.255.0/24 \n"), 0 if state.get("buildNetwork") else 1)
if argv[:2] == ["network", "create"]:
    state["buildNetwork"] = argv[-1]
    state["buildNetworkArgs"] = argv
    save()
    done("n1\n")
if argv[:2] == ["buildx", "inspect"]:
    if not state.get("builder"):
        done("", 1)
    done("Name: baron-builder\nDriver: docker-container\nDriver Options: network=\"baron-build\"\nBuildKit version: v0.35.1\nBuildKit daemon flags: --oci-worker-gc=true\n")
if argv[:2] == ["buildx", "create"]:
    state["builder"] = argv
    save()
    done("baron-builder\n")
if argv[:2] == ["buildx", "prune"]:
    done("Total: 0B\n")
if argv[:2] == ["buildx", "build"]:
    mode = state.get("buildMode", "ok")
    dockerfile = argv[argv.index("-f") + 1]
    context = argv[-1]
    tag = argv[argv.index("-t") + 1].split(":", 1)[1]
    with open(dockerfile) as f:
        text = f.read()
    with open(os.path.join(ROOT, "last-Dockerfile"), "w") as f:
        f.write(text)
    with open(os.path.join(ROOT, "last-context.json"), "w") as f:
        json.dump(sorted(os.listdir(os.path.join(context, "apps"))), f)
    # baron-builder/3: what the named git context and the work trees hold at build time
    gitctx = next((a.split("=", 1)[1] for a in argv if a.startswith("gitdirs=")), None)
    with open(os.path.join(ROOT, "last-gitctx.json"), "w") as f:
        json.dump({"argv": "--build-context" in argv, "dirs": sorted(os.listdir(gitctx)) if gitctx else None,
                   "heads": {n: os.path.exists(os.path.join(gitctx, n, "HEAD")) for n in os.listdir(gitctx)} if gitctx else None,
                   "gitInTree": sorted(n for n in os.listdir(os.path.join(context, "apps")) if os.path.exists(os.path.join(context, "apps", n, ".git")))}, f)
    print("#1 [build] FROM ...\n#2 DONE")
    sys.stdout.flush()
    if mode == "slow":
        with open(LOG + ".pid", "w") as f:
            f.write(str(os.getpid()))
        time.sleep(3600)
    if mode == "delay":
        time.sleep(4)
    if mode == "fail":
        done("ERROR: failed to solve\n", 1)
    labels = {}
    for line in text.splitlines():
        for m in __import__("re").finditer(r'(com\.baronsystems\.[a-z-]+)="([^"]*)"', line):
            labels[m.group(1)] = m.group(2)
    built[tag] = {"labels": labels}
    save()
    done("#9 naming to baron/frappe:%s done\n" % tag)
if argv[:1] == ["run"] and "--entrypoint" in argv and argv[argv.index("--entrypoint") + 1] == "sh" and argv[-1] == "command -v yarn":
    done("/usr/local/bin/yarn\n" if not state.get("noYarn") else "", 1 if state.get("noYarn") else 0)
if argv[:1] == ["run"] and "--entrypoint" in argv and argv[argv.index("--entrypoint") + 1] == "python" and argv[-3:-1] == ["build", "--app"]:
    state.setdefault("assetBuilds", []).append({"app": argv[-1], "mounts": [argv[i + 1] for i, x in enumerate(argv) if x == "-v"],
                                                "network": argv[argv.index("--network") + 1] if "--network" in argv else None,
                                                "memory": argv[argv.index("--memory") + 1] if "--memory" in argv else None})
    save()
    if state.get("assetFail"):
        done("goroutine 1 [running]:\nfatal error: runtime: out of memory\n", 2)
    done("Built frappe in 12s\n")
if argv[:1] == ["run"] and "--entrypoint" in argv and argv[argv.index("--entrypoint") + 1] == "yarn":
    src = argv[argv.index("-v") + 1].split(":")[0]
    state.setdefault("yarnInstalls", []).append({"dir": src, "args": argv[argv.index("--entrypoint") + 3:], "network": "--network" in argv,
                                                 "user": argv[argv.index("--user") + 1]})
    save()
    if state.get("yarnFail"):
        done("error An unexpected error occurred\n", 1)
    os.makedirs(os.path.join(src, "node_modules"), exist_ok=True)
    done("success Saved lockfile.\n")
if argv[:1] == ["run"] and "--entrypoint" in argv:
    v = state.get("verify") or {"python": "3.14.10", "apps": {"frappe": "16.23.0", "erpnext": "16.20.1"}, "uid": 1000,
                                 "chromium": "Chromium 156.0 built on Debian", "node": "v24.22.3", "mariadbDump": "mariadb-dump 11.8",
                                 "wkhtmltopdf": None, "arabicFonts": ["Noto Naskh Arabic"], "pip": ["frappe==16.23.0"], "dpkg": ["chromium=156"],
                                 "compilers": [], "assets": 7}
    done(json.dumps(v) + "\n")
if argv[:2] == ["network", "inspect"]:
    i = argv[-1]
    n = state.get("networks", {}).get(i)
    done(json.dumps([{"Id": i, "Name": n}]), 0 if n else 1)
if argv[:2] == ["volume", "inspect"]:
    i = argv[-1]
    done(json.dumps([{"Name": i}]), 0 if i in state.get("volumes", []) else 1)
if argv[:1] in (["start"], ["stop"], ["restart"]) or argv[:2] in (["container", "rm"], ["image", "rm"], ["network", "rm"], ["volume", "rm"]):
    done(argv[-1] + "\n")
if argv[:1] == ["stats"]:
    done("".join(json.dumps(x) + "\n" for x in state.get("stats", [])))
if argv[:2] in (["image", "ls"], ["network", "ls"], ["volume", "ls"]):
    done("")
if argv[:1] == ["logs"] or argv[:1] == ["events"]:
    with open(LOG + ".pid", "w") as f:
        f.write(str(os.getpid()))
    sys.stdout.write("line 1\n")
    sys.stdout.flush()
    if "--follow" in argv or argv[:1] == ["events"]:
        time.sleep(3600)
    done()
if argv[:3] == ["buildx", "imagetools", "inspect"]:
    done("sha256:" + "a" * 64 + "\n")
if argv[:1] == ["exec"]:
    done("exec-ok\n")
done("unsupported\n", 2)
