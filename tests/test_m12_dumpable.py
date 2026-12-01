#!/usr/bin/env python3
"""M12 step 3: the daemon makes itself non-dumpable.

Under the system unit the daemon runs as the user's uid but holds
/dev/uinput through the `uictl` group. While dumpable, it can be ptraced,
or have /proc/<pid>/mem read, by any process of the same uid, and that
hands over its /dev/uinput fd. uictld calls prctl(PR_SET_DUMPABLE, 0);
this suite runs the repo build, which the user can read, so only the prctl
can make it non-dumpable.

The observable effect: the kernel makes /proc/<pid>/* of a non-dumpable
process owned by root. A dumpable one's files are owned by its own uid.

Starts its own daemon on a private HOME and runtime dir, so it runs beside
a live uictld. It creates the daemon's devices and sends nothing to them.

DA  /proc/<pid>/status of a running daemon is owned by root, not by us.
"""
import os, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DAEMON = os.environ.get("UICTL_TEST_DAEMON", os.path.join(REPO, "uictld"))


def main():
    if os.path.lexists("/etc/uictl"):
        # The plain build refuses to start once /etc/uictl exists (M12):
        # run_all runs this suite only before that install.
        print("FAIL: /etc/uictl exists; this suite needs the per-user mode")
        return False
    root = tempfile.mkdtemp(prefix="u12d-", dir="/tmp")
    home, run = os.path.join(root, "h"), os.path.join(root, "r")
    os.makedirs(run, mode=0o700)
    os.makedirs(home)
    sock = os.path.join(run, "uictld.sock")
    proc = subprocess.Popen([DAEMON], cwd=REPO,
                            env=dict(os.environ, HOME=home, XDG_RUNTIME_DIR=run),
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            text=True)
    try:
        end = time.monotonic() + 5
        while not os.path.exists(sock):
            if proc.poll() is not None:
                print("FAIL: daemon exited: %s" % proc.stderr.read().strip())
                return False
            if time.monotonic() > end:
                print("FAIL: daemon never created its socket")
                return False
            time.sleep(0.05)
        owner = os.stat("/proc/%d/status" % proc.pid).st_uid
        if owner != 0:
            print("FAIL: DA: /proc/%d/status is owned by uid %d, so the "
                  "daemon is dumpable" % (proc.pid, owner))
            return False
        return True
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        shutil.rmtree(root)


ok = main()
print("PASS" if ok else "FAILED")
sys.exit(0 if ok else 1)
