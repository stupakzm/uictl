"""The advertised opcode set, in one place.

Four suites assert that `opcode_bitmap` is exactly the implemented set,
and each one used to carry its own copy of the expression. Every
milestone that added an opcode therefore broke four tests in the same
way, and the fix was four identical edits -- which is the shape of a
check that eventually gets "fixed" by loosening it to a subset test.

The exact-match assertion is worth keeping: the bitmap is the contract
clients gate on, and unintended drift in it should fail loudly. So the
expectation moves here instead, and updating it is one edit that every
suite sees.

Kept in sync with src/proto.h by hand -- deliberately. A test that
derived its expectation from the header would agree with the daemon
however wrong both were.
"""

OPCODES = {
    "OP_INVALID": 0,
    "OP_PING": 1,
    "OP_MOVE_ABS": 2,
    "OP_HELLO": 3,
    "OP_KEY_TAP": 4,
    "OP_KEY_SEQUENCE": 5,
    "OP_KEY_DOWN": 6,
    "OP_KEY_UP": 7,
    "OP_CONFIRM_SUBSCRIBE": 8,
    "OP_CONFIRM_REQUEST": 9,
    "OP_CONFIRM_DECIDE": 10,
    "OP_BUTTON": 11,
    "OP_MOVE_REL": 12,
    "OP_SCROLL": 13,
    "OP_BATCH": 14,
}

# Every opcode the daemon implements. OP_INVALID is never advertised;
# OP_CONFIRM_REQUEST is, even though no client sends it, because the bit
# means "this daemon speaks that frame" and a confirmer needs to know the
# daemon can push before it subscribes and waits forever.
ADVERTISED = [n for n in OPCODES if n != "OP_INVALID"]

EXPECTED_BITMAP = 0
for _n in ADVERTISED:
    EXPECTED_BITMAP |= 1 << OPCODES[_n]


def describe(bitmap):
    """Name the bits that differ from what is expected."""
    got, want = set(), set()
    for name, num in OPCODES.items():
        if bitmap & (1 << num):
            got.add(name)
        if EXPECTED_BITMAP & (1 << num):
            want.add(name)
    extra = sorted(got - want)
    missing = sorted(want - got)
    unknown = [i for i in range(64)
               if (bitmap & (1 << i)) and i not in OPCODES.values()]
    parts = []
    if missing:
        parts.append("missing " + ",".join(missing))
    if extra:
        parts.append("unexpected " + ",".join(extra))
    if unknown:
        parts.append("unknown bits " + ",".join(str(i) for i in unknown))
    return "; ".join(parts) or "matches"


# ---- the only key range a suite may inject ---------------------------
# The suites inject for real, into the live session. This is the range
# that is safe to do it with, in one place, because getting it wrong is
# not a failing test -- it is the developer's desktop reacting.
#
# 183-194 is KEY_F13..KEY_F24, which xkeyboard-config maps to X keycodes
# 191-202 (<FK13>..<FK24>) and which no desktop binds by default.
#
# DO NOT extend this to 195-199 on the grounds that the kernel header
# leaves them unassigned. It does, and they are still not free: the X
# keycode is the Linux keycode + 8, and
# /usr/share/X11/xkb/keycodes/evdev assigns 203-207 to <LVL5>, <ALT>,
# <META>, <SUPR>, <HYPR>. Linux 198 is therefore Super -- injecting it
# opens the launcher or overview and whatever window then takes focus
# receives the rest of the run -- and Linux 195 is a level-5 shift that
# silently changes what every subsequent key produces. Both sat in a
# suite's policy file until 2026-08-17 under a comment asserting they
# were unbound, and both were observed doing exactly this.
#
# Anything outside this range belongs in a deny-list assertion, where
# the point is that the daemon refuses it and nothing reaches the
# device. Never in a policy file.
SAFE_KEY_MIN, SAFE_KEY_MAX = 183, 194
SAFE_POLICY = "%d-%d\n" % (SAFE_KEY_MIN, SAFE_KEY_MAX)


# ---- device nodes (M5.5 split the one device into two) ---------------
# Key events moved to "uictl virtual keyboard"; the pointer keeps its
# name (M3 decision 1: compositors key per-device config off it, so it
# must never be renamed). Suites that read key events off the pointer
# node used to work by accident and now find nothing there, which is the
# split being real rather than a test bug.
import re as _re

DEVICES = "/proc/bus/input/devices"
POINTER_NAME = "uictl virtual pointer"
KEYBOARD_NAME = "uictl virtual keyboard"


def event_node(name):
    """/dev/input/eventN for a uictl device, or None."""
    try:
        blob = open(DEVICES).read()
    except OSError:
        return None
    for chunk in blob.split("\n\n"):
        if 'Name="%s"' % name in chunk:
            m = _re.search(r"Handlers=.*?(event\d+)", chunk)
            if m:
                return "/dev/input/" + m.group(1)
    return None


def keyboard_node():
    return event_node(KEYBOARD_NAME)


def pointer_node():
    return event_node(POINTER_NAME)


# ---- opening a node: grab it, always ---------------------------------
import fcntl as _fcntl
import os

# EVIOCGRAB = _IOW('E', 0x90, int):
#   (1 << 30) | (sizeof(int) << 16) | (ord('E') << 8) | 0x90
EVIOCGRAB = 0x40044590


def open_node(path):
    """Open a uictl event node for reading AND take an exclusive grab.

    The grab is the point. These suites inject for real, into the live
    session: the virtual devices are indistinguishable from physical
    ones, which is the product working, and it means every keystroke and
    click a suite makes is also delivered to whatever has focus. Bounding
    that by picking "safe" keycodes does not work -- it was tried, and a
    desktop still found something to do with the survivors.

    EVIOCGRAB is the kernel's answer: while one fd holds the grab, the
    evdev handler delivers that device's events to that fd and to nobody
    else. The compositor keeps its own fd open and simply receives
    nothing, so the suite sees every event it asserts on and the desktop
    sees none of them. It is released when the fd is closed, including
    on an abnormal exit, because that is a kernel-side property of the
    open file description rather than anything the test has to remember.

    Grab the node BEFORE the first injection, or the events in that
    window still land on the desktop.
    """
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        _fcntl.ioctl(fd, EVIOCGRAB, 1)
    except OSError as e:
        # EBUSY means something else already holds it. Refuse rather than
        # continue ungrabbed: a suite that silently degrades to injecting
        # into the live session is the exact failure this exists to stop.
        os.close(fd)
        raise RuntimeError("cannot grab %s: %s" % (path, e))
    return fd


def grab_all():
    """Grab both nodes without reading either. Returns a list of fds.

    For the suites that assert on result codes and never look at a
    device -- they still INJECT, and MOVE_ABS is not policy-gated, so an
    ungrabbed one moves the real pointer. Two of them did, into a hot
    corner, which opened the session's overview twice in one run.

    Every suite that sends a device opcode calls this or open_node(),
    with no exceptions and no reliance on the runner to do it for them:
    a rule that only holds under run_all.py is a rule that breaks the
    first time someone runs one suite on its own. run_all.py enforces it
    statically -- see its GRAB_EXEMPT note.

    Call it right after the daemon is up. Any injection before the grab
    still reaches the session.
    """
    fds = []
    try:
        for node in (pointer_node(), keyboard_node()):
            if node:
                fds.append(open_node(node))
    except Exception:
        for fd in fds:
            os.close(fd)
        raise
    return fds


# ---- finding THIS suite's device nodes, not somebody else's ----------
# event_node() returns the first node with a given name, which is right
# when the suite's daemon is the only one on the machine and wrong when it
# is not: a developer's own uictld exposes devices with the very same
# names, and grabbing THOSE would cut off the developer's pointer while
# leaving the suite's devices ungrabbed - its keystrokes and clicks then
# reach the live session, which is the one thing the grab exists to stop.
#
# The suites that start a daemon on the default socket never hit this,
# because run_all.py refuses to run while any daemon is listening. A suite
# that starts its daemon on a PRIVATE runtime dir can run beside another
# one, and for that the honest question is "which nodes appeared after I
# started mine", answered by diffing.

def all_event_nodes(name):
    """Every /dev/input/eventN whose device has this name, oldest first."""
    try:
        blob = open(DEVICES).read()
    except OSError:
        return []
    found = []
    for chunk in blob.split("\n\n"):
        if 'Name="%s"' % name in chunk:
            m = _re.search(r"Handlers=.*?(event\d+)", chunk)
            if m:
                found.append("/dev/input/" + m.group(1))
    return found


def snapshot_nodes():
    """The uictl nodes that exist right now, to diff against later."""
    return set(all_event_nodes(POINTER_NAME)) | set(all_event_nodes(KEYBOARD_NAME))


def new_nodes(before, timeout=4.0):
    """(pointer, keyboard) nodes that appeared since `before`, or None.

    Polls, because the kernel registers a uinput device a moment after the
    daemon opens it. Returns None rather than guessing if either is
    missing or if more than one new node of a kind shows up - a second
    daemon starting at the same instant is exactly the ambiguity this
    function exists to refuse.
    """
    import time as _time
    deadline = _time.monotonic() + timeout
    while _time.monotonic() < deadline:
        ptr = [n for n in all_event_nodes(POINTER_NAME) if n not in before]
        kbd = [n for n in all_event_nodes(KEYBOARD_NAME) if n not in before]
        if len(ptr) == 1 and len(kbd) == 1:
            return ptr[0], kbd[0]
        if len(ptr) > 1 or len(kbd) > 1:
            return None
        _time.sleep(0.05)
    return None
