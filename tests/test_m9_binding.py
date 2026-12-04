#!/usr/bin/env python3
"""M9 (deferred to M16): a registry entry's exe= binds its name to one
binary.

Runs its own daemon with HOME in a temp dir, like test_m36_identity. Only
HELLOs are sent, so nothing is injected. The "binary" this suite holds is
its own interpreter, read from /proc/self/exe exactly as the daemon reads
/proc/<peer>/exe.

EA  a name bound to this process's binary handshakes.
EB  a name bound to another binary is ERR_DENIED_BY_POLICY, the audit line
    says so without either path, and stderr names the bound path.
EC  binding is per name: a registered unbound name and an unregistered
    name still handshake on the same daemon.
ED  fails closed on an unknown exe: a non-dumpable peer, whose
    /proc/<pid>/exe the daemon cannot read, is refused a name bound even
    to its own binary.
EE  the bound path is printed at startup, so an operator sees what the
    daemon read.
EF  a peer with code mapped from a file the user owns (what LD_PRELOAD of
    the user's own library produces) is refused a name bound to its own
    binary.
EG  so is a peer with a tracer attached (here PTRACE_TRACEME: the parent
    traces it), since a tracer can make the bound binary run anything.

Negative controls (run by hand, as for test_m6_idle): a uictld built
without the strcmp check must fail EB, one that accepts an unknown exe
must fail ED, one without peer_untampered() must fail EF and EG. Point
UICTL_TEST_DAEMON at the mutant.
"""
import ctypes, mmap, os, re, shutil, signal, socket, struct, subprocess, sys, \
    tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DAEMON = os.environ.get("UICTL_TEST_DAEMON", os.path.join(REPO, "uictld"))
SOCK = os.path.join(os.environ["XDG_RUNTIME_DIR"], "uictld.sock")
HDR = "<HHIII"
OP_HELLO = 3
OK, ERR_DENIED_BY_POLICY = 0, 4
NAME_MAX = 32
PR_SET_DUMPABLE = 4
PTRACE_TRACEME = 0
SELF_EXE = os.readlink("/proc/self/exe")
OTHER_EXE = "/usr/bin/true"
ok = True


def fail(msg):
    global ok
    print("FAIL:", msg)
    ok = False


def hello(name):
    """Connect, HELLO as `name`, return the result code (None if closed)."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(SOCK)
    s.settimeout(5)
    payload = struct.pack("<HH", 1, 1) + name + b"\x00" * (NAME_MAX - len(name))
    s.sendall(struct.pack(HDR, 1, OP_HELLO, 1, 1, len(payload)) + payload)
    r = s.recv(16)
    if len(r) != 16:
        return None
    plen = struct.unpack(HDR, r)[4]
    body = b""
    while len(body) < plen:
        chunk = s.recv(plen - len(body))
        if not chunk:
            break
        body += chunk
    s.close()
    return struct.unpack_from("<H", body, 0)[0] if len(body) >= 2 else None


def hello_from_child(name, prepare):
    """HELLO from a child that ran prepare() first. The exit status carries
    the result; 255 means no answer, 254 prepare() failed, 253 an
    exception."""
    pid = os.fork()
    if pid == 0:
        try:
            if prepare() != 0:
                os._exit(254)
            r = hello(name)
            os._exit(255 if r is None else r)
        except BaseException:
            os._exit(253)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


def non_dumpable():
    # Before connecting: the daemon reads /proc/<peer>/exe at accept.
    return ctypes.CDLL(None).prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)


def user_code(home):
    def prepare():
        path = os.path.join(home, "user-lib.so")
        with open(path, "wb") as f:
            f.write(b"\0" * mmap.PAGESIZE)
        fd = os.open(path, os.O_RDONLY)
        # Kept mapped until the child exits, as a preloaded library is.
        user_code.keep = mmap.mmap(fd, mmap.PAGESIZE, prot=mmap.PROT_READ |
                                   mmap.PROT_EXEC, flags=mmap.MAP_PRIVATE)
        return 0
    return prepare


def traced():
    # In a user namespace of its own, which makes the parent privileged over
    # this child: kernel.yama.ptrace_scope=2 refuses any other tracer.
    os.unshare(os.CLONE_NEWUSER)
    return ctypes.CDLL(None).ptrace(PTRACE_TRACEME, 0, None, None)


if os.path.exists(SOCK):
    try:
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).connect(SOCK)
        print("SKIP: a uictld is already running; stop it and re-run")
        sys.exit(0)
    except OSError:
        pass

REGISTRY = """bound-self   standard  exe=%s
bound-other  standard  exe=%s
plain        standard
""" % (SELF_EXE, OTHER_EXE)

home = tempfile.mkdtemp(prefix="uictl-bind-")
d = None
try:
    cfg = os.path.join(home, ".config", "uictl")
    os.makedirs(cfg, mode=0o700)
    os.makedirs(os.path.join(home, ".local", "state"))
    with open(os.path.join(cfg, "clients"), "w") as f:
        f.write(REGISTRY)
    os.chmod(os.path.join(cfg, "clients"), 0o600)
    d = subprocess.Popen([DAEMON], cwd=REPO, env=dict(os.environ, HOME=home),
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                         text=True)
    time.sleep(0.7)
    if d.poll() is not None:
        print("SKIP: daemon would not start:", d.stderr.read())
        sys.exit(0)

    results = {
        "EA": hello(b"bound-self"),
        "EB": hello(b"bound-other"),
        "EC-plain": hello(b"plain"),
        "EC-unregistered": hello(b"stranger"),
        "ED": hello_from_child(b"bound-self", non_dumpable),
        "EF": hello_from_child(b"bound-self", user_code(home)),
        "EG": hello_from_child(b"bound-self", traced),
    }

    d.send_signal(signal.SIGTERM)
    d.wait(timeout=5)
    err = d.stderr.read()
    audit_path = os.path.join(home, ".local", "state", "uictl", "audit.log")
    audit = open(audit_path).read() if os.path.exists(audit_path) else ""

    # EA
    if results["EA"] != OK:
        fail("EA: a name bound to this binary (%s) was refused: %s"
             % (SELF_EXE, results["EA"]))
    else:
        print("EA a name bound to this process's binary handshakes")

    # EB
    if results["EB"] != ERR_DENIED_BY_POLICY:
        fail("EB: a name bound to %s answered %s, want ERR_DENIED_BY_POLICY"
             % (OTHER_EXE, results["EB"]))
    elif not re.search(r"name=bound-other is bound to a different binary",
                       audit):
        fail("EB: no audit line for the refused binding")
    elif SELF_EXE in audit or OTHER_EXE in audit:
        fail("EB: a binary path reached the audit log")
    elif "binds that name to\n         %s" % OTHER_EXE not in err:
        fail("EB: stderr does not name the bound path")
    else:
        print("EB another binary's claim is denied by policy; the audit line "
              "carries no path")

    # EC
    if results["EC-plain"] != OK or results["EC-unregistered"] != OK:
        fail("EC: an unbound name was refused: plain=%s stranger=%s"
             % (results["EC-plain"], results["EC-unregistered"]))
    else:
        print("EC unbound names, registered or not, are unaffected")

    # ED
    if results["ED"] != ERR_DENIED_BY_POLICY:
        fail("ED: a non-dumpable peer claiming a name bound to its own binary "
             "answered %s, want ERR_DENIED_BY_POLICY (253/254/255: the child "
             "failed)" % results["ED"])
    elif "name=bound-self is bound to a binary and this peer's exe is " \
            "unknown" not in audit:
        fail("ED: no audit line saying the peer's exe is unknown")
    else:
        print("ED an unreadable /proc/<pid>/exe fails closed")

    # EF, EG
    untampered = "name=bound-self is bound and this peer is traced or runs " \
        "code the user could write"
    for tag, what in (("EF", "code mapped from a file the user owns"),
                      ("EG", "a tracer attached")):
        if results[tag] != ERR_DENIED_BY_POLICY:
            fail("%s: a peer with %s claimed a name bound to its own binary: "
                 "%s (253/254/255: the child failed)"
                 % (tag, what, results[tag]))
    if results["EF"] == results["EG"] == ERR_DENIED_BY_POLICY:
        if audit.count(untampered) != 2:
            fail("EF/EG: want two audit lines '%s'" % untampered)
        else:
            print("EF a peer running code the user owns is refused")
            print("EG a traced peer is refused")

    # EE
    if "uictld:   bound to %s" % SELF_EXE not in err or \
            "uictld:   bound to %s" % OTHER_EXE not in err:
        fail("EE: the bound paths were not printed at startup:\n%s" % err)
    else:
        print("EE bound paths printed at startup")
finally:
    if d and d.poll() is None:
        d.kill()
    shutil.rmtree(home, ignore_errors=True)

print("\n== PASS ==" if ok else "\n== FAIL ==")
sys.exit(0 if ok else 1)
