#!/usr/bin/env python3
"""Fake ssh for the Phase 9 offsite tests: plays sshd on the backup server.

The client side is the real helper (site server); this script checks the pinned host key (UserKnownHostsFile must hold
FAKE_SSH_HOSTKEY), finds the authorized_keys line of the backup server whose key equals the client's -i key, and runs
that line's FORCED command (never the command the client asked for) as the backup server's helper — exactly like sshd.
FAKE_SSH_VAULT: JSON {"root": …, "helper": …, "env": {…}}. FAKE_SSH_DOWN=1: connection refused. FAKE_SSH_CORRUPT=1:
one byte of the upload is flipped in transit.
"""
import json
import os
import subprocess
import sys

argv = sys.argv[1:]
opts = {}
i = 0
while i < len(argv):
    a = argv[i]
    if a in ("-F", "-i", "-p"):
        opts[a] = argv[i + 1]
        i += 2
    elif a == "-o":
        k, _, v = argv[i + 1].partition("=")
        opts[k] = v
        i += 2
    else:
        break
dest = argv[i]
vault = json.loads(os.environ["FAKE_SSH_VAULT"])
if os.environ.get("FAKE_SSH_DOWN") == "1":
    sys.stderr.write("ssh: connect to host %s port %s: Connection refused\n" % (dest.split("@")[1], opts.get("-p")))
    sys.exit(255)
if opts.get("StrictHostKeyChecking") != "yes" or os.environ["FAKE_SSH_HOSTKEY"] not in open(opts["UserKnownHostsFile"]).read().split():
    sys.stderr.write("Host key verification failed.\n")
    sys.exit(255)
if dest.split("@")[0] != "baron-vault":
    sys.stderr.write("Permission denied (publickey).\n")
    sys.exit(255)
pub = open(opts["-i"] + ".pub").read().split()[1]
cmd = None
try:
    lines = open(os.path.join(vault["root"], "var/lib/baron/vault-home/.ssh/authorized_keys")).read().splitlines()
except OSError:
    lines = []
for line in lines:
    if line.startswith("restrict,command=") and line.split()[-2] == pub:
        cmd = line.split('"')[1].split()
if not cmd:
    sys.stderr.write("Permission denied (publickey).\n")
    sys.exit(255)
assert cmd[:3] == ["sudo", "-n", "/opt/baron/bin/baron-helper"], cmd
p = subprocess.Popen([vault["helper"]] + cmd[3:], stdin=subprocess.PIPE, env=vault["env"])
src = sys.stdin.buffer
p.stdin.write(src.readline())
p.stdin.flush()
flipped = os.environ.get("FAKE_SSH_CORRUPT") != "1"
try:
    while True:
        chunk = src.read1(65536)
        if not chunk:
            break
        if not flipped:
            chunk = bytes([chunk[0] ^ 0xFF]) + chunk[1:]
            flipped = True
        p.stdin.write(chunk)
        p.stdin.flush()
    p.stdin.close()
except BrokenPipeError:
    pass
sys.exit(p.wait())
