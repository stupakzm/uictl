"""A private uictld for suites that run unattended.

The daemon is the real source with only uinput_open() replaced
(tests/null_device.c), in a private HOME and XDG_RUNTIME_DIR with
/etc/uictl hidden, so it can reach neither a real device nor the live
socket.
"""
import atexit, os, subprocess, sys, tempfile, time

import run_all

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def start():
    """Build and start the null-device daemon. Returns its socket path."""
    root = tempfile.mkdtemp(prefix="unull-", dir="/tmp")
    atexit.register(run_all.remove_tree, root)
    # Not named uictld: run_all refuses to start beside a process of that
    # name, and a leftover of this one is harmless.
    binp = os.path.join(root, "uictld-null")
    b = subprocess.run([os.environ.get("CC", "cc"), "-D_GNU_SOURCE",
                        "-std=c11", "-Wall", "-I", os.path.join(REPO, "src"),
                        os.path.join(REPO, "src", "uictld.c"),
                        os.path.join(REPO, "src", "platform", "uinput.c"),
                        os.path.join(HERE, "null_device.c"),
                        "-Wl,--wrap=uinput_open", "-o", binp],
                       capture_output=True, text=True)
    if b.returncode != 0:
        sys.exit("FAIL: the null-device daemon did not build:\n" + b.stderr)

    run_dir = os.path.join(root, "r")
    os.mkdir(run_dir, 0o700)
    sock = os.path.join(run_dir, "uictld.sock")
    errp = os.path.join(root, "stderr")
    # A fresh environment: NOTIFY_SOCKET or LISTEN_FDS inherited from a
    # service would point the daemon at somebody else's.
    with open(errp, "w") as err:
        d = subprocess.Popen(run_all.wrap([binp], "uictld-null", root),
                             env={"PATH": os.environ["PATH"], "HOME": root,
                                  "XDG_RUNTIME_DIR": run_dir},
                             stdout=subprocess.DEVNULL, stderr=err)

    def stop():
        d.terminate()
        d.wait(timeout=10)
    atexit.register(stop)

    deadline = time.monotonic() + 10
    while "uictld: started" not in open(errp).read():
        if d.poll() is not None or time.monotonic() > deadline:
            sys.exit("FAIL: the null-device daemon did not start:\n" +
                     open(errp).read())
        time.sleep(0.02)
    return sock
