#!/usr/bin/env python3
"""Advice names the configuration files the daemon reads.

`uictl` explains a refusal by naming the file to edit. Which one that is
depends on whether /etc/uictl exists (WIRE.md 3.8), and so does the mode
that makes it usable: 0600 for the user's own, 0644 for root's.

EA  with /etc/uictl, a refused key points there and says root, 0644.
EB  without it, the same refusal points at ~/.config/uictl and says 0600.
EC  libuictl's hints, as shipped in proto.json, cannot look and name both.
"""
import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import null_daemon
REPO = os.path.dirname(HERE)

ok = True


def fail(msg):
    global ok
    ok = False
    print("FAIL: " + msg)


run_dir = os.path.dirname(null_daemon.start())


def refusal(setup):
    """`uictl key-tap 30` against a daemon with no policy, seeing an /etc
    that holds only what `setup` creates."""
    r = subprocess.run(
        ["unshare", "-rm", "sh", "-c",
         "set -e; mount -t tmpfs tmpfs /etc; %s; exec \"$0\" key-tap 30"
         % setup, os.path.join(REPO, "uictl")],
        env={"PATH": os.environ["PATH"], "XDG_RUNTIME_DIR": run_dir},
        capture_output=True, text=True, timeout=10)
    return r.stderr


for tag, setup, has, lacks in (
        ("EA", "mkdir /etc/uictl",
         ["/etc/uictl/policy", "as root, mode 0644"], "~/.config"),
        ("EB", "true", ["~/.config/uictl/policy", "mode 0600"], "/etc/uictl")):
    err = refusal(setup)
    if any(h not in err for h in has) or lacks in err:
        fail("%s: want %s and not %r in:\n%s" % (tag, has, lacks, err))

hints = {r["name"]: r["hint"] for r in
         json.load(open(os.path.join(REPO, "proto.json")))["results"]}
for name, f in (("ERR_KEY_NOT_ALLOWED", "policy"),
                ("ERR_KEY_NOT_IN_PROFILE", "clients")):
    for d in ("/etc/uictl/", "~/.config/uictl/"):
        if d + f not in hints[name]:
            fail("EC: %s does not name %s%s: %r" % (name, d, f, hints[name]))

print("== PASS ==" if ok else "== FAIL ==")
sys.exit(0 if ok else 1)
