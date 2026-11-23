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
if argv[:2] == ["image", "inspect"]:
    i = argv[-1]
    done(json.dumps([{"Id": i}]), 0 if i in state.get("images", []) else 1)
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
