#!/usr/bin/env python3
"""M12 step 5: the boundary holds on this machine.

Checks the INSTALLED system (`make install` + uictld@UID.socket), not the
repo build, so it is a `live` check: it needs the install, and it talks to
the user's real daemon (one HELLO, nothing injected). It must not run
under run_all, which refuses while any uictld is up.

BA  /dev/uinput is root:uictl 0660, and this process, an ordinary process
    of the user, cannot open it (EACCES).
BB  /etc/uictl and everything in it is root-owned, with no group/world write.
BC  /usr/libexec/uictld is root:root 0711, with no setuid or setgid bit.
BD  the daemon serves: a HELLO through the real socket reports a keyboard
    and a pointer, i.e. it holds the device this process could not open.
BE  the running daemon is the user's uid plus the `uictl` group, is
    non-dumpable (/proc/<pid> owned by root), has NoNewPrivs, and runs
    under the uictld AppArmor profile in enforce mode.
BG  every name in /etc/uictl/clients but `uictl` is bound (exe=) to a root-owned
    binary the user cannot replace, and /usr/bin/uictl claiming a name
    bound elsewhere is denied by policy (M13).
BF  this process cannot read /dev/input/event* either: the user is out of
    `input`. Fails until they have left it and logged in again.
"""
import errno, glob, grp, os, stat, subprocess, sys

ok = True


def fail(msg):
    global ok
    print("FAIL:", msg)
    ok = False


def registry_bindings():
    """(name, exe or None) for every entry in /etc/uictl/clients. Tokens
    split on whitespace and `#` starts a comment, as the daemon reads it."""
    out = []
    for line in open("/etc/uictl/clients"):
        toks = line.split("#", 1)[0].split()
        if not toks:
            continue
        exe = [t[4:] for t in toks[2:] if t.startswith("exe=")]
        out.append((toks[0], exe[0] if exe else None))
    return out


def main():
    try:
        uictl_gid = grp.getgrnam("uictl").gr_gid
    except KeyError:
        fail("no `uictl` group: the boundary install is not on this machine")
        return

    # BA
    st = os.stat("/dev/uinput")
    if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, uictl_gid, 0o660):
        fail("BA: /dev/uinput is uid %d gid %d mode %o, want root:uictl 0660"
             % (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)))
    if uictl_gid in os.getgroups():
        fail("BA: this process is in the uictl group itself")
    try:
        os.close(os.open("/dev/uinput", os.O_WRONLY))
        fail("BA: an ordinary process of the user opened /dev/uinput")
    except PermissionError:
        print("BA /dev/uinput refuses an ordinary process of the user")

    # BB
    for path in ["/etc/uictl"] + glob.glob("/etc/uictl/**", recursive=True):
        st = os.lstat(path)
        if st.st_uid != 0 or st.st_mode & 0o022 or stat.S_ISLNK(st.st_mode):
            fail("BB: %s is uid %d mode %o (want root, no group/world write, "
                 "no symlink)" % (path, st.st_uid, stat.S_IMODE(st.st_mode)))

    # BC
    st = os.stat("/usr/libexec/uictld")
    if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, 0, 0o711):
        fail("BC: /usr/libexec/uictld is %d:%d %o, want root:root 0711"
             % (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)))

    # BD: also starts the daemon if the socket has not yet activated it.
    r = subprocess.run(["/usr/bin/uictl", "hello", "m12-boundary-probe"],
                       capture_output=True, text=True, timeout=10)
    if r.returncode != 0 or "keyboard" not in r.stdout or \
            "pointer" not in r.stdout:
        fail("BD: HELLO through the real socket failed or reported no "
             "devices:\n%s%s" % (r.stdout, r.stderr))
    else:
        print("BD the daemon serves, with a keyboard and a pointer")

    # BE
    unit = "uictld@%d.service" % os.getuid()
    pid = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value",
                          unit], capture_output=True, text=True).stdout.strip()
    if not pid or pid == "0":
        fail("BE: %s is not running after the HELLO" % unit)
        return
    status = {}
    for line in open("/proc/%s/status" % pid):
        k, _, v = line.partition(":")
        status[k] = v.split()
    if int(status["Uid"][1]) != os.getuid():
        fail("BE: daemon euid %s, want %d" % (status["Uid"][1], os.getuid()))
    if str(uictl_gid) not in status["Groups"]:
        fail("BE: daemon groups %s lack uictl (%d)" % (status["Groups"],
                                                      uictl_gid))
    if os.stat("/proc/%s/status" % pid).st_uid != 0:
        fail("BE: /proc/%s is not root-owned: the daemon is dumpable" % pid)
    if status.get("NoNewPrivs") != ["1"]:
        fail("BE: NoNewPrivs is %s" % status.get("NoNewPrivs"))
    label = open("/proc/%s/attr/apparmor/current" % pid).read().strip()
    # Enforce, not complain: complain mode logs and allows, so it confines
    # nothing (M15 moved it to enforce after tests/test_m15_confined.py).
    if label != "uictld (enforce)":
        fail("BE: AppArmor label %r, want 'uictld (enforce)'" % label)
    else:
        print("BE daemon pid %s: in uictl, non-dumpable, NoNewPrivs, %s"
              % (pid, label))

    # BG
    bound = registry_bindings()
    for name, exe in bound:
        # `uictl` stays unbound: /usr/bin/uictl does what its argv says and
        # any process can run it, so exe= would add nothing; and the WIRE.md
        # §9 vectors, a commit check against the live daemon, HELLO as it.
        if exe is None and name == "uictl":
            continue
        if exe is None:
            fail("BG: %r is registered without exe=, so any process of the "
                 "user can claim it" % name)
            continue
        try:
            st = os.stat(exe)
        except OSError as e:
            fail("BG: %r is bound to %s, which cannot be read: %s"
                 % (name, exe, e))
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or \
                st.st_mode & 0o022:
            fail("BG: %r is bound to %s (uid %d mode %o): want a root-owned "
                 "regular file with no group/world write, or the user can "
                 "replace it and claim the name"
                 % (name, exe, st.st_uid, stat.S_IMODE(st.st_mode)))
        if exe == "/usr/bin/uictl":
            continue        # the claimer below IS that binary
        r = subprocess.run(["/usr/bin/uictl", "hello", name],
                           capture_output=True, text=True, timeout=10)
        if r.returncode == 0 or "denied by policy" not in r.stdout + r.stderr:
            fail("BG: /usr/bin/uictl claimed %r, which is bound to %s:\n%s%s"
                 % (name, exe, r.stdout, r.stderr))
        else:
            print("BG %r is bound to %s; another binary claiming it is "
                  "denied by policy" % (name, exe))
    if not bound:
        fail("BG: /etc/uictl/clients registers no client")

    # BF
    readable = []
    for node in sorted(glob.glob("/dev/input/event*")):
        try:
            os.close(os.open(node, os.O_RDONLY))
            readable.append(node)
        except PermissionError:
            pass
    if readable:
        fail("BF: this process can read %d event node(s) (%s ...): the user "
             "is still in `input`" % (len(readable), readable[0]))
    else:
        print("BF no event node is readable by an ordinary process")


main()
print("== PASS ==" if ok else "== FAIL ==")
sys.exit(0 if ok else 1)
