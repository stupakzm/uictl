#!/usr/bin/env python3
"""M11: the key-group table is what its names say.

The groups (letters, fkeys, ctrl, ...) are the vocabulary key profiles are
written in, and they live in src/platform/uinput.c because kernel key
names are not allowed anywhere else. This suite builds tests/groups_check.c
against that file and runs it: a few dozen assertions written in the
kernel's own key names, plus the boundary checks that catch a range with
the wrong endpoint.

Injects NOTHING and starts no daemon: it links the platform file and asks
uinput_key_in_group() questions. So it needs no EVIOCGRAB.

GA  the table passes its own selftest, and every group has the members the
    keyboard says it has.
GB  groups do not overlap where it matters (ctrl/letters, keypad Enter),
    and fkeys stop exactly at F12/F13 and after F24.
GC  the destructive keys and the pointer buttons are in NO group, so no
    profile can grant or remove them by accident.
GD  every group name round-trips, and near-misses are refused.
GE  the sizes are the ones test_m11_profiles.py builds its expectations
    from.
"""
import os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

# The sizes this table is meant to have. test_m11_profiles.py reads the
# real ones from the binary; these are the intended ones, typed here ONCE
# on purpose: a change to a group should be a deliberate edit to two
# places, not something a test silently follows.
EXPECTED = {"letters": 26, "digits": 10, "punct": 12, "space": 4, "shift": 2,
            "edit": 6, "nav": 4, "numpad": 20, "ctrl": 2, "alt": 2,
            "meta": 2, "fkeys": 24, "media": 12, "system": 7}

ok = True


def fail(msg):
    global ok
    print("FAIL:", msg)
    ok = False


b = subprocess.run(["make", "groups-check"], cwd=REPO, capture_output=True,
                   text=True)
if b.returncode != 0 or re.search(r"warning:", b.stdout + b.stderr):
    fail("GA: groups-check did not build cleanly:\n" + b.stdout + b.stderr)
    print("== FAIL ==")
    sys.exit(1)

r = subprocess.run([os.path.join(REPO, "groups-check")], capture_output=True,
                   text=True)
out = r.stdout
failed = [l for l in out.splitlines() if l.startswith("FAIL")]
oks = [l for l in out.splitlines() if l.startswith("OK")]

if r.returncode != 0 or failed or "== PASS ==" not in out:
    fail("GA/GB/GC/GD: %d assertion(s) failed:\n  %s" %
         (len(failed), "\n  ".join(failed) or out[-400:]))
elif len(oks) < 60:
    fail("GA: only %d assertions ran; the check program has been gutted" %
         len(oks))
else:
    print("GA..GD %d assertions about the key groups hold" % len(oks))

sizes = dict((m.group(1), int(m.group(2)))
             for m in re.finditer(r"^SIZE (\w+) (\d+)$", out, re.M))
if sizes != EXPECTED:
    diff = {k: (EXPECTED.get(k), sizes.get(k)) for k in set(EXPECTED) | set(sizes)
            if EXPECTED.get(k) != sizes.get(k)}
    fail("GE: group sizes moved (expected, got): %s" % diff)
else:
    print("GE group sizes are as designed")

print("== PASS ==" if ok else "== FAIL ==")
sys.exit(0 if ok else 1)
