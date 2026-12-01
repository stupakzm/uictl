#!/usr/bin/env python3
"""M11: per-client key profiles (`keys=` in ~/.config/uictl/clients).

A key must pass the static deny-list, then the user's allowlist, then THIS
client's profile. A profile can only narrow. A client with no `keys=` gets
`none`: no keys at all.

Starts its own daemons on a PRIVATE runtime dir, so it can run beside a
developer's own uictld, and grabs only the device nodes that appeared
after ITS daemon started (uictl_expect.new_nodes) - never the first node
with the right name, which on such a machine is somebody else's. Every
refusal below is checked twice: by result code, and by reading the grabbed
keyboard and pointer nodes to prove NOTHING reached the device.

Injected keys stay inside F13-F24 (183-194) like every other suite; the
group semantics for the rest of the keyboard are test_m11_groups.py's job.

PA  no `keys=`, or no registry entry at all, means no keys: the key is on
    the allowlist and is still refused, with ERR_KEY_NOT_IN_PROFILE.
PB  the built-in presets: `full` allows; none, text, text+nav, no-fkeys and
    no-system all refuse F13, because F13 is in the `fkeys` group.
PC  custom profiles from policy.d/: `+183-185` allows exactly those;
    `include full` + `-fkeys` removes the function keys; a removal wins
    over an addition whatever the line order; a single `+190` works.
PD  order of refusal: deny-list, then allowlist, then profile. A key the
    allowlist refuses reports ERR_KEY_NOT_ALLOWED even from a `none`
    client; a profile never widens the allowlist.
PE  every path that can press a key enforces it - KEY_TAP, KEY_DOWN,
    KEY_SEQUENCE and BATCH - and a refused request writes NOTHING, not
    even the part of a sequence or batch that was allowed on its own.
PF  what a profile does NOT govern: the pointer (MOVE_ABS, MOVE_REL,
    SCROLL, BUTTON) and a standalone KEY_UP, which is never refused for a
    policy reason (WIRE.md 6.3).
PG  the audit log names the profile, on HELLO and on every refusal.
PH  startup states each preset's size, and the sizes are the group
    arithmetic they should be.
PI  a preset cannot be shadowed by a file named like it.
PJ  bad configuration fails closed: a missing, malformed, over-permissive
    or badly-named profile drops the whole registry entry, so the client
    is unregistered, and unregistered means `none`.
PK  the CLI end to end: a registered `uictl` types, an unregistered one is
    refused with exit 3 and told to add `keys=`.
PL  SIGUSR1 shows each connection's profile.
"""
import os, re, select, shutil, signal, socket, struct, subprocess, sys, tempfile, time
import uictl_expect

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
# Same seam as test_m6_idle: point it at a mutant to prove this suite can fail.
DAEMON = os.environ.get("UICTL_TEST_DAEMON", os.path.join(REPO, "uictld"))

HDR = "<HHIII"
OP_MOVE_ABS, OP_HELLO, OP_KEY_TAP, OP_KEY_SEQUENCE = 2, 3, 4, 5
OP_KEY_DOWN, OP_KEY_UP, OP_BUTTON, OP_MOVE_REL, OP_SCROLL, OP_BATCH = 6, 7, 11, 12, 13, 14
OK, ERR_KEY_DENYLISTED, ERR_KEY_NOT_ALLOWED, ERR_KEY_NOT_IN_PROFILE = 0, 9, 10, 20
EV_KEY = 1
BTN_LEFT, KEY_POWER = 272, 116

ok = True


def fail(msg):
    global ok
    print("FAIL:", msg)
    ok = False


def skip(msg):
    print("SKIP:", msg)
    sys.exit(0)


class _Unavailable(Exception):
    """The environment cannot run this suite safely; skip, do not fail."""


# ---- one private daemon ----------------------------------------------
class Daemon:
    """A uictld on its own HOME and runtime dir, with its own nodes grabbed."""

    def __init__(self, tag, clients, policy, profiles=None):
        # Short path: a unix socket path is limited to ~107 bytes.
        self.root = tempfile.mkdtemp(prefix="u11%s-" % tag, dir="/tmp")
        self.home = os.path.join(self.root, "h")
        self.run = os.path.join(self.root, "r")
        os.makedirs(self.run, mode=0o700)
        cfg = os.path.join(self.home, ".config", "uictl")
        os.makedirs(cfg, mode=0o700)
        os.makedirs(os.path.join(cfg, "policy.d"), mode=0o700)
        os.makedirs(os.path.join(self.home, ".local", "state"))
        self._write(os.path.join(cfg, "clients"), clients)
        self._write(os.path.join(cfg, "policy"), policy)
        for name, (text, mode) in (profiles or {}).items():
            self._write(os.path.join(cfg, "policy.d", name), text, mode)
        self.sock = os.path.join(self.run, "uictld.sock")
        self.audit = os.path.join(self.home, ".local", "state", "uictl",
                                  "audit.log")
        self.grabs = []
        self.proc = None

        before = uictl_expect.snapshot_nodes()
        self.proc = subprocess.Popen(
            [DAEMON], cwd=REPO,
            env=dict(os.environ, HOME=self.home, XDG_RUNTIME_DIR=self.run),
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        end = time.monotonic() + 5
        while time.monotonic() < end and not os.path.exists(self.sock):
            if self.proc.poll() is not None:
                break
            time.sleep(0.05)
        if self.proc.poll() is not None:
            err = self.proc.stderr.read()
            self.cleanup()
            skip("daemon would not start (no /dev/uinput access?): %s" %
                 err.strip().splitlines()[-1:] )
        # From here on the daemon is running, so ANY failure must stop it:
        # a suite that dies in setup and leaves a uictld behind is a suite
        # that leaves virtual devices in somebody's session.
        try:
            nodes = uictl_expect.new_nodes(before)
            if nodes is None:
                raise _Unavailable("could not identify this daemon's own "
                                   "device nodes")
            # A new uinput node is listed in /proc/bus/input/devices a
            # moment BEFORE udev gives it its group and mode, and opening it
            # in that window fails with EACCES. Wait for read access rather
            # than guessing a sleep.
            end = time.monotonic() + 5
            while not all(os.access(n, os.R_OK) for n in nodes):
                if time.monotonic() > end:
                    raise _Unavailable("no read access to %s and %s (is this "
                                       "account in the `input` group?)" % nodes)
                time.sleep(0.05)
            # Grab before the first injection, and only OUR nodes.
            self.pointer = uictl_expect.open_node(nodes[0])
            self.grabs.append(self.pointer)
            self.keyboard = uictl_expect.open_node(nodes[1])
            self.grabs.append(self.keyboard)
        except _Unavailable as e:
            self.stop()
            self.cleanup()
            skip(str(e))
        except BaseException:
            self.stop()
            self.cleanup()
            raise

    @staticmethod
    def _write(path, text, mode=0o600):
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)

    def events(self, wait=0.06):
        """(keyboard EV_KEY events as (code, value), pointer non-SYN events)."""
        keys, pointer = [], []
        for fd, sink, only_keys in ((self.keyboard, keys, True),
                                    (self.pointer, pointer, False)):
            end = time.monotonic() + wait
            while True:
                r, _, _ = select.select([fd], [], [],
                                        max(0.0, end - time.monotonic()))
                if not r:
                    break
                data = os.read(fd, 24 * 64)
                for i in range(0, len(data) - 23, 24):
                    _, _, etype, code, value = struct.unpack_from("llHHi", data, i)
                    if etype == 0:          # EV_SYN
                        continue
                    if only_keys:
                        if etype == EV_KEY:
                            sink.append((code, value))
                    else:
                        sink.append((etype, code, value))
        return keys, pointer

    def drain(self):
        self.events(0.05)

    def stop(self):
        while self.grabs:
            try:
                os.close(self.grabs.pop())
            except OSError:
                pass
        err = ""
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self.proc and self.proc.stderr:
            err = self.proc.stderr.read()
        return err

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def audit_text(self):
        try:
            return open(self.audit).read()
        except OSError:
            return ""


# ---- one client connection --------------------------------------------
class Client:
    def __init__(self, d, name):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.connect(d.sock)
        self.s.settimeout(5)
        self.seq = 0
        nm = name.encode()
        r = self.call(OP_HELLO, struct.pack("<HH", 1, 1) + nm + b"\x00" * (32 - len(nm)))
        if r != OK:
            raise RuntimeError("HELLO as %s refused: %s" % (name, r))

    def call(self, op, payload=b""):
        self.seq += 1
        self.s.sendall(struct.pack(HDR, 1, op, 1, self.seq, len(payload)) + payload)
        h = self.s.recv(16)
        if len(h) != 16:
            return None
        plen = struct.unpack(HDR, h)[4]
        body = b""
        while len(body) < plen:
            chunk = self.s.recv(plen - len(body))
            if not chunk:
                break
            body += chunk
        return struct.unpack_from("<H", body, 0)[0] if body else None

    def tap(self, code):
        return self.call(OP_KEY_TAP, struct.pack("<H", code))

    def down(self, code):
        return self.call(OP_KEY_DOWN, struct.pack("<H", code))

    def up(self, code):
        return self.call(OP_KEY_UP, struct.pack("<H", code))

    def seq_keys(self, items):
        body = struct.pack("<HH", len(items), 0)
        for code, value in items:
            body += struct.pack("<HBB", code, value, 0)
        return self.call(OP_KEY_SEQUENCE, body)

    def batch(self, items):
        body = struct.pack("<HH", len(items), 0)
        for op, a, b in items:
            body += struct.pack("<HHii", op, 0, a, b)
        return self.call(OP_BATCH, body)

    def close(self):
        self.s.close()


def as_client(d, name):
    return Client(d, name)


def cli(d, *args):
    r = subprocess.run([os.path.join(REPO, "uictl")] + list(args), cwd=REPO,
                       env=dict(os.environ, XDG_RUNTIME_DIR=d.run),
                       capture_output=True, text=True, timeout=15)
    return r.returncode, r.stdout + r.stderr


# ---- expectations derived from the group table -------------------------
def group_sizes():
    b = subprocess.run(["make", "groups-check"], cwd=REPO, capture_output=True,
                       text=True)
    if b.returncode != 0:
        fail("PH: groups-check did not build:\n" + b.stderr)
        return None
    out = subprocess.run([os.path.join(REPO, "groups-check")],
                         capture_output=True, text=True).stdout
    sizes = {m.group(1): int(m.group(2))
             for m in re.finditer(r"^SIZE (\w+) (\d+)$", out, re.M)}
    sizes["_max"] = int(re.search(r"^KEYMAX (\d+)$", out, re.M).group(1))
    return sizes


# ======================================================================
CLIENTS = """\
nokeys    interactive
fullkeys  interactive keys=full
textc     interactive keys=text
tnavc     interactive keys=text+nav
nofkc     interactive keys=no-fkeys
nosysc    interactive keys=no-system
only183   interactive keys=only183
fkminus   interactive keys=fkminus
rmwins    interactive keys=rmwins
single    interactive keys=single
shadowed  interactive keys=full
uictl     standard    keys=full
"""
POLICY = uictl_expect.SAFE_POLICY            # 183-194 and nothing else
PROFILES = {
    "only183": ("+183-185\n", 0o600),
    "fkminus": ("include full\n-fkeys\n", 0o600),
    # Removal wins however the lines are ordered: -184 comes between two
    # additions and a third addition follows it.
    "rmwins": ("# removals always win\n+fkeys\n-184\n+184\n+185\n", 0o600),
    "single": ("+190   # one code\n", 0o600),
    # A file named like a preset must be ignored: presets cannot be shadowed.
    "full": ("include none\n", 0o600),
}

sizes = group_sizes()
if sizes is None:
    print("== FAIL ==")
    sys.exit(1)

d1 = Daemon("a", CLIENTS, POLICY, PROFILES)
d2 = None
try:
    # --- PA: nothing registered, nothing allowed --------------------------
    c = as_client(d1, "stranger")          # not in the registry at all
    r_unreg = c.tap(183)
    c.close()
    c = as_client(d1, "nokeys")            # registered, but no keys=
    r_nokeys = c.tap(183)
    c.close()
    keys, ptr = d1.events()
    if (r_unreg, r_nokeys) != (ERR_KEY_NOT_IN_PROFILE, ERR_KEY_NOT_IN_PROFILE):
        fail("PA: with no `keys=` F13 got %s (unregistered) / %s (registered); "
             "want ERR_KEY_NOT_IN_PROFILE (20) for both" % (r_unreg, r_nokeys))
    elif keys or ptr:
        fail("PA: a refused tap still wrote to the device: %s %s" % (keys, ptr))
    else:
        print("PA no keys= (or unregistered) -> no keys, even one on the allowlist")

    # --- PB: the built-in presets ----------------------------------------
    got = {}
    for name in ("fullkeys", "textc", "tnavc", "nofkc", "nosysc"):
        c = as_client(d1, name)
        got[name] = c.tap(183)
        c.close()
    keys, _ = d1.events()
    want = {"fullkeys": OK, "textc": 20, "tnavc": 20, "nofkc": 20, "nosysc": 20}
    if got != want:
        fail("PB: F13 per preset is %s, want %s" % (got, want))
    elif keys != [(183, 1), (183, 0)]:
        fail("PB: exactly one allowed tap should have reached the device, "
             "saw %s" % keys)
    else:
        print("PB presets: full allows F13; text, text+nav, no-fkeys, "
              "no-system refuse it (F13 is in `fkeys`)")

    # --- PC: custom profiles ----------------------------------------------
    got = {}
    c = as_client(d1, "only183")
    got["only183"] = [c.tap(k) for k in (183, 184, 185, 186, 194)]
    c.close()
    c = as_client(d1, "fkminus")
    got["fkminus"] = [c.tap(k) for k in (183, 189, 194)]
    c.close()
    c = as_client(d1, "rmwins")
    got["rmwins"] = [c.tap(k) for k in (183, 184, 185)]
    c.close()
    c = as_client(d1, "single")
    got["single"] = [c.tap(k) for k in (189, 190, 191)]
    c.close()
    d1.drain()
    want = {"only183": [OK, OK, OK, 20, 20],
            "fkminus": [20, 20, 20],
            "rmwins": [OK, 20, OK],
            "single": [20, OK, 20]}
    if got != want:
        fail("PC: custom profiles gave %s, want %s" % (got, want))
    else:
        print("PC custom profiles: ranges, include+remove, removal wins, "
              "single code")

    # --- PD: order of refusal -----------------------------------------------
    got = {}
    for name in ("nokeys", "fullkeys", "only183"):
        c = as_client(d1, name)
        got[name] = (c.tap(200), c.tap(KEY_POWER), c.tap(186))
        c.close()
    d1.drain()
    want = {"nokeys": (ERR_KEY_NOT_ALLOWED, ERR_KEY_DENYLISTED, 20),
            "fullkeys": (ERR_KEY_NOT_ALLOWED, ERR_KEY_DENYLISTED, OK),
            "only183": (ERR_KEY_NOT_ALLOWED, ERR_KEY_DENYLISTED, 20)}
    if got != want:
        fail("PD: (key 200, KEY_POWER, key 186) gave %s, want %s" % (got, want))
    else:
        print("PD deny-list, then allowlist, then profile; `full` does not "
              "widen the allowlist")

    # --- PE: every path, and nothing written on refusal -------------------
    refused = {}
    c = as_client(d1, "nokeys")
    refused["tap"] = c.tap(183)
    refused["down"] = c.down(183)
    refused["seq"] = c.seq_keys([(183, 1), (183, 0)])
    refused["batch"] = c.batch([(OP_KEY_DOWN, 183, 0), (OP_KEY_UP, 183, 0)])
    c.close()
    keys, ptr = d1.events()
    if set(refused.values()) != {20}:
        fail("PE: a `none` client got %s from the four key paths, want 20 "
             "from all" % refused)
    elif keys or ptr:
        fail("PE: a refused request wrote to the device: keys=%s pointer=%s" %
             (keys, ptr))
    else:
        print("PE KEY_TAP, KEY_DOWN, KEY_SEQUENCE and BATCH all refuse, "
              "and write nothing")

    # all-or-nothing: the allowed half must NOT go out when the rest is refused
    c = as_client(d1, "only183")
    r_seq = c.seq_keys([(183, 1), (186, 1), (186, 0), (183, 0)])
    r_batch = c.batch([(OP_MOVE_REL, 5, 5), (OP_KEY_DOWN, 183, 0),
                       (OP_KEY_DOWN, 186, 0), (OP_KEY_UP, 186, 0),
                       (OP_KEY_UP, 183, 0)])
    c.close()
    keys, ptr = d1.events()
    if (r_seq, r_batch) != (20, 20):
        fail("PE: partly-refused sequence/batch gave %s/%s, want 20/20" %
             (r_seq, r_batch))
    elif keys or ptr:
        fail("PE: a partly-refused request delivered its allowed part: "
             "keys=%s pointer=%s (a sequence is atomic, a batch is "
             "all-or-nothing)" % (keys, ptr))
    else:
        print("PE a sequence or batch with ONE refused key writes nothing at "
              "all, pointer items included")

    # positive control: the same four paths DO work when the profile allows
    c = as_client(d1, "fullkeys")
    allowed = [c.tap(183), c.down(184), c.up(184),
               c.seq_keys([(185, 1), (186, 1), (186, 0), (185, 0)]),
               c.batch([(OP_KEY_DOWN, 187, 0), (OP_KEY_UP, 187, 0)])]
    c.close()
    keys, _ = d1.events()
    want_keys = [(183, 1), (183, 0), (184, 1), (184, 0), (185, 1), (186, 1),
                 (186, 0), (185, 0), (187, 1), (187, 0)]
    if set(allowed) != {OK}:
        fail("PE: the control client was refused: %s" % allowed)
    elif keys != want_keys:
        fail("PE: control events were %s, want %s" % (keys, want_keys))
    else:
        print("PE control: with `keys=full` all four paths reach the device "
              "(10 key events, in order)")

    # --- PF: what a profile does not govern -------------------------------
    c = as_client(d1, "nokeys")
    # First, before this connection has held anything: a release for a key
    # it never held is forgiven (WIRE.md 8.3.1). Pressing a button first
    # would end the forgiving window and turn this into ERR_KEY_NOT_HELD,
    # which is a different rule and not what is being tested.
    r_up = c.up(183)
    pointer_ok = [
        c.call(OP_MOVE_ABS, struct.pack("<ii", 100, 100)),
        c.call(OP_MOVE_REL, struct.pack("<ii", 3, 4)),
        c.call(OP_SCROLL, struct.pack("<ii", 1, 0)),
        c.call(OP_BUTTON, struct.pack("<HBB", BTN_LEFT, 1, 0)),
        c.call(OP_BUTTON, struct.pack("<HBB", BTN_LEFT, 0, 0)),
    ]
    c.close()
    keys, ptr = d1.events()
    if set(pointer_ok) != {OK}:
        fail("PF: a `none` client was refused pointer opcodes: %s" % pointer_ok)
    elif not ptr:
        fail("PF: the pointer opcodes returned OK but nothing reached the "
             "pointer node")
    elif r_up != OK:
        fail("PF: a standalone KEY_UP was refused with %s; a release is never "
             "refused for a policy reason" % r_up)
    elif keys:
        fail("PF: the forgiven KEY_UP wrote a key event: %s" % keys)
    else:
        print("PF a `none` client still has the pointer, and KEY_UP is never "
              "refused by policy")

    # --- PI: presets cannot be shadowed ------------------------------------
    c = as_client(d1, "shadowed")
    r_shadow = c.tap(188)
    c.close()
    keys, _ = d1.events()
    if r_shadow != OK or keys != [(188, 1), (188, 0)]:
        fail("PI: policy.d/full ('include none') overrode the `full` preset: "
             "result %s, events %s" % (r_shadow, keys))
    else:
        print("PI a file named `full` in policy.d cannot shadow the preset")

    # --- PK (positive) and PL: the CLI, and SIGUSR1 ------------------------
    holder = as_client(d1, "fullkeys")        # stays open for the dump below
    code, out = cli(d1, "key-tap", "189")
    keys, _ = d1.events()
    if code != 0 or keys != [(189, 1), (189, 0)]:
        fail("PK: registered `uictl keys=full` -> exit %s, events %s\n%s" %
             (code, keys, out))
    else:
        print("PK the CLI types when its client name has a profile")
    d1.proc.send_signal(signal.SIGUSR1)
    time.sleep(0.4)
    holder.close()
finally:
    err1 = d1.stop()
    audit1 = d1.audit_text()
    d1.cleanup()

# --- PG / PH / PL: what the daemon said and logged --------------------------
if "name=fullkeys proto=1 asked=1-1 class=interactive keys=full" not in audit1:
    fail("PG: the HELLO audit line does not name the profile")
elif "code=183 not in profile 'none'" not in audit1 or \
        "code=183 not in profile 'text'" not in audit1:
    fail("PG: a refusal's audit line does not name the profile")
elif "item 1 code=183 not in profile 'none'" not in audit1 and \
        "item 0 code=183 not in profile 'none'" not in audit1:
    fail("PG: a BATCH refusal's audit line does not name the item and profile")
else:
    print("PG audit lines name the profile on HELLO and on refusals "
          "(including batch items)")

s = sizes
expect = {
    "none": 0,
    "text": s["letters"] + s["digits"] + s["punct"] + s["space"] + s["shift"],
}
expect["text+nav"] = expect["text"] + s["nav"] + s["edit"] + s["numpad"]
expect["no-fkeys"] = s["_max"] - s["fkeys"] - s["media"]
expect["no-system"] = s["_max"] - (s["ctrl"] + s["alt"] + s["meta"] +
                                   s["fkeys"] + s["system"])
expect["full"] = s["_max"]
m = re.search(r"uictld: key profiles:(.*)", err1)
have = dict((k, int(v)) for k, v in re.findall(r"(\S+)=(\d+)", m.group(1))) if m else {}
if have != expect:
    fail("PH: preset sizes are %s, want %s (derived from the groups)" %
         (have, expect))
elif "client 'fullkeys' registered as 'interactive' keys=full" not in err1 or \
        "client 'nokeys' registered as 'interactive' keys=none" not in err1:
    fail("PH: the registry lines do not show each client's profile")
else:
    print("PH startup states every preset's size (%s) and each client's profile"
          % ", ".join("%s=%d" % kv for kv in expect.items()))

if "name=fullkeys class=interactive keys=full" not in err1:
    fail("PL: the SIGUSR1 table does not show a connection's profile")
else:
    print("PL the SIGUSR1 connection table shows each profile")

# --- PJ / PK (negative): bad configuration fails closed -----------------------
CLIENTS_BAD = """\
badmissing interactive keys=nosuchprofile
badfile    interactive keys=broken
badinclude interactive keys=badinclude
loose      interactive keys=loose
twice      interactive keys=text keys=full
dotname    interactive keys=.hidden
slashname  interactive keys=../clients
okfull     interactive keys=full
"""
PROFILES_BAD = {
    "broken": ("+letters\n-nosuchgroup\n", 0o600),
    "badinclude": ("include text+nav+extra\n", 0o600),
    "loose": ("+fkeys\n", 0o644),
    ".hidden": ("+fkeys\n", 0o600),
}
d2 = Daemon("b", CLIENTS_BAD, POLICY, PROFILES_BAD)
try:
    got = {}
    for name in ("badmissing", "badfile", "badinclude", "loose", "twice",
                 "dotname", "slashname", "okfull"):
        c = as_client(d2, name)
        got[name] = c.tap(186)
        c.close()
        # A dropped entry is an UNREGISTERED client, so it runs at the
        # untrusted 5/s, and the bucket is per pid - this process. Seven
        # back-to-back requests would trip ERR_RATE_LIMITED and hide what
        # is being tested, so pace them. (okfull is last and `interactive`,
        # but shares the bucket the others emptied.)
        time.sleep(0.3)
    keys, _ = d2.events()
    code, out = cli(d2, "key-tap", "187")
    keys2, _ = d2.events()
finally:
    err2 = d2.stop()
    d2.cleanup()

bad_names = ("badmissing", "badfile", "badinclude", "loose", "twice", "dotname",
             "slashname")
if any(got[n] != ERR_KEY_NOT_IN_PROFILE for n in bad_names):
    fail("PJ: a client whose profile was bad got keys or the wrong refusal: %s" % got)
elif got["okfull"] != OK or keys != [(186, 1), (186, 0)]:
    fail("PJ: the one good client was affected by its neighbours' bad "
         "profiles: %s, events %s" % (got["okfull"], keys))
else:
    needles = ["no profile `nosuchprofile`", "profile `broken` rejected",
               "profile broken line 2", "`include` needs a built-in preset",
               "must be a regular file owned by this uid", "keys= given twice",
               "neither a preset"]
    missing = [n for n in needles if n not in err2]
    if missing:
        fail("PJ: the daemon did not say why; missing %s in its stderr:\n%s" %
             (missing, err2))
    else:
        print("PJ missing / malformed / loose-mode / double / dot / slash "
              "profiles each drop their entry, say why, and leave the client "
              "on `none`")

if code != 3 or keys2 or "keys=PROFILE" not in out:
    fail("PK: an unregistered `uictl` should exit 3 and say to add keys=; got "
         "exit %s, events %s:\n%s" % (code, keys2, out))
else:
    print("PK an unregistered CLI is refused (exit 3) and told to add keys=")

print("== PASS ==" if ok else "== FAIL ==")
sys.exit(0 if ok else 1)
