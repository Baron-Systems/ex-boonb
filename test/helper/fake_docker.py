#!/usr/bin/env python3
"""Fake docker for baron-helper unit tests: appends its argv (JSON) to $FAKE_DOCKER_LOG and returns canned output.
Containers are described in $FAKE_DOCKER_STATE (JSON: {"containers": {id: inspect-doc}, ...})."""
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
if argv[:1] == ["info"]:
    done('{"ServerVersion":"29.1.0"}\n')
if argv[:2] == ["ps", "-aq"]:
    done("".join(i + "\n" for i in C))
if argv[:2] == ["ps", "-a"]:
    done("".join(json.dumps({"ID": i, "Names": d["Name"].lstrip("/")}) + "\n" for i, d in C.items()))
if argv[:2] == ["container", "inspect"]:
    ids = argv[3:]
    docs = [C[i] for i in ids if i in C]
    done(json.dumps(docs), 0 if len(docs) == len(ids) else 1)
def save():
    with open(os.path.join(ROOT, "docker-state.json"), "w") as f:
        json.dump(state, f)


built = state.setdefault("built", {})
if argv[:2] == ["image", "inspect"] and argv[-1].startswith("baron/frappe:"):
    tag = argv[-1].split(":", 1)[1]
    if tag not in built:
        done("", 1)
    if "{{json .Config.Labels}}" in argv:
        done(json.dumps(built[tag]["labels"]) + "\n")
    done("sha256:%s 1234567\n" % ("e" * 64))
if argv[:2] == ["image", "inspect"]:
    i = argv[-1]
    done(json.dumps([{"Id": i}]), 0 if i in state.get("images", []) else 1)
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
if argv[:2] in (["image", "ls"], ["network", "ls"], ["volume", "ls"]) or argv[:1] == ["stats"]:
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
