#!/usr/bin/env python3
"""M17: uictl-doctor reports what is wrong, and nothing when nothing is.

Each case runs in `unshare` with its own /etc/uictl, /etc/group,
/dev/uinput and process list, so the verdict does not depend on this
machine's install or on a running daemon. Inside, the user is uid 0: files
this suite writes count as root-owned, and real root's files do not.

HA  a correct setup: exit 0, no problem, and each client's class, rate and
    effective keys (allowlist AND profile AND not deny-listed).
HB  a registry line the daemon drops is a problem, with the daemon's reason.
HC  a client with keys but no exe=, one bound to a missing file and one
    bound to a file root does not own are problems; a client with neither
    keys nor exe= is not.
HD  membership of `input` and a writable /dev/uinput are problems.
HE  no daemon and no socket is a problem.
HF  a running daemon: unconfined is a problem; a configuration older than
    the process is not stale.
HG  a configuration changed after the daemon started is a problem.
"""
import os, shutil, socket, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import run_all

ok = True


def fail(msg):
    global ok
    ok = False
    print("FAIL: " + msg)


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def doctor(clients="good standard keys=prof exe=%(exe)s\nplain untrusted\n",
           input_gid=4242, uinput_ro=True, sock=True, daemon=""):
    """Run uictl-doctor in a staged namespace. `daemon` is shell run just
    before it. Returns (exit status, stdout, problem lines)."""
    root = tempfile.mkdtemp(prefix="u17-", dir="/tmp")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        exe = os.path.join(root, "client")
        write(exe, "", 0o755)
        etc = os.path.join(root, "up")
        conf = os.path.join(etc, "uictl")
        write(os.path.join(conf, "clients"), clients % {"exe": exe})
        # 116 is KEY_POWER, on the static deny-list.
        write(os.path.join(conf, "policy"), "30-35\n")
        write(os.path.join(conf, "policy.d", "prof"), "+33-40 +116\n")
        for d in (conf, os.path.join(conf, "policy.d")):
            os.chmod(d, 0o755)
        # Opaque: the machine's own /etc/uictl must not show through.
        os.setxattr(conf, "user.overlay.opaque", b"y")
        write(os.path.join(etc, "group"),
              "root:x:0:\nuictl:x:4243:\ninput:x:%d:\n" % input_gid)
        os.mkdir(os.path.join(root, "work"))
        run_dir = os.path.join(root, "r")
        os.mkdir(run_dir, 0o700)
        if sock:
            s.bind(os.path.join(run_dir, "uictld.sock"))
        write(os.path.join(root, "node"), "")
        shutil.copy("/bin/sleep", os.path.join(root, "uictld"))
        script = (
            "set -e; cd %(r)s\n"
            "mount -t overlay overlay -o userxattr,lowerdir=/etc,"
            "upperdir=%(r)s/up,workdir=%(r)s/work /etc\n"
            "mount --bind node /dev/uinput\n"
            "%(ro)s\n%(daemon)s\n"
            "\"$0\"\n" % {
                "r": root, "daemon": daemon,
                "ro": "mount -o remount,ro,bind /dev/uinput"
                      if uinput_ro else ""})
        p = subprocess.run(
            ["unshare", "-rmpf", "--mount-proc", "sh", "-c", script,
             os.path.join(REPO, "uictl-doctor")],
            env={"PATH": os.environ["PATH"], "HOME": root,
                 "XDG_RUNTIME_DIR": run_dir},
            capture_output=True, text=True, timeout=20)
        if p.stderr:
            fail("unexpected stderr: " + p.stderr)
        return p.returncode, p.stdout, [
            l for l in p.stdout.splitlines() if l.startswith("problem: ")]
    finally:
        s.close()
        run_all.remove_tree(root)


def expect(tag, result, *wanted):
    """Exactly these problems, each matched by a substring, in any order."""
    rc, out, probs = result
    left = list(probs)
    for w in wanted:
        hit = [p for p in left if w in p]
        if hit:
            left.remove(hit[0])
        else:
            fail("%s: no problem mentions %r" % (tag, w))
    if left:
        fail("%s: unexpected: %s" % (tag, left))
    if rc != (1 if wanted else 0):
        fail("%s: exit status %d" % (tag, rc))
    if not ok:
        print(out)


r = doctor()
expect("HA", r)
for line in ("client good: standard, 20/s, exe=",
             ", keys 33-35\n",
             "client plain: untrusted, 5/s, any program, keys none\n",
             "no problems found\n"):
    if line not in r[1]:
        fail("HA: no %r in:\n%s" % (line, r[1]))

expect("HB", doctor("typo standrad\n"),
       "client registry line 1: expected 'NAME CLASS")

expect("HC", doctor("open standard keys=prof\n"
                    "gone standard exe=/nonexistent\n"
                    "mine standard exe=/usr/bin/env\n"
                    "plain standard\n"),
       "client open may press keys but has no exe=",
       "client gone is bound to /nonexistent: No such file",
       "client mine is bound to /usr/bin/env, which is not a root-owned")

expect("HD", doctor(input_gid=0, uinput_ro=False),
       "you are in group input", "can open /dev/uinput directly")

expect("HE", doctor(sock=False), "no daemon is running and there is no socket")

START = "./uictld 30 & sleep 0.2\n"
expect("HF", doctor(daemon=START), "is not confined")

expect("HG", doctor(daemon=START + "touch /etc/uictl/policy"),
       "is not confined", "the configuration changed after the daemon")

print("== PASS ==" if ok else "== FAIL ==")
sys.exit(0 if ok else 1)
