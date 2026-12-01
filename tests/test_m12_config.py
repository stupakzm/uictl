#!/usr/bin/env python3
"""M12 step 2: where the daemon reads its registry and policy from.

/etc/uictl (root-owned) wins whenever it exists, with no fallback to the
per-user ~/.config/uictl, which every process of the uid can edit.

Runs every daemon inside `unshare -rm`, which gives this suite three
things without root:
  - an overlay on /etc, so it can create (or hide) /etc/uictl. Inside the
    namespace the user is uid 0, so files this suite writes count as
    root-owned, which is what the /etc rule asks for;
  - /dev/null bind-mounted over /dev/uinput, so the daemon loads its
    configuration and then fails to create its devices. Nothing is
    created or injected, so this runs unattended, beside a live uictld;
  - its own HOME and XDG_RUNTIME_DIR.
What the daemon made of its configuration is read from its startup
lines on stderr.

CA  no /etc/uictl: the per-user files are used, with a warning that they
    are not a boundary.
CB  /etc/uictl present and correct (0755 dir, 0644 files): its registry,
    policy and policy.d profile are used, the per-user ones are not, and
    there is no "not a boundary" warning.
CC  an /etc file with group write is refused, and the per-user file of the
    same name is NOT used instead.
CD  an /etc/uictl directory with group write: all configuration ignored,
    no per-user fallback.
CE  /etc/uictl as a symlink: refused the same way (O_NOFOLLOW).
CF  /etc/uictl as a regular file: refused the same way.
"""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DAEMON = os.environ.get("UICTL_TEST_DAEMON", os.path.join(REPO, "uictld"))

ok = True


def fail(msg):
    global ok
    print("FAIL:", msg)
    ok = False


def write(path, text, mode):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


USER_CLIENTS = "userclient interactive keys=full\n"
USER_POLICY = "183\n"
SYS_CLIENTS = "sysclient standard keys=sysprof\n"
SYS_POLICY = "183-185\n"
SYS_PROFILE = "+183\n"


def run(tag, etc):
    """Start a daemon with per-user config always present and /etc/uictl
    staged by `etc(root)` (a function that fills root/uictl, or None for
    no /etc/uictl at all). Return its stderr."""
    root = tempfile.mkdtemp(prefix="u12%s-" % tag, dir="/tmp")
    try:
        home = os.path.join(root, "h")
        run_dir = os.path.join(root, "r")
        os.makedirs(run_dir, mode=0o700)
        cfg = os.path.join(home, ".config", "uictl")
        write(os.path.join(cfg, "clients"), USER_CLIENTS, 0o600)
        write(os.path.join(cfg, "policy"), USER_POLICY, 0o600)
        stage = os.path.join(root, "stage")
        os.makedirs(stage)
        if etc:
            etc(stage)
        for d in ("up", "work"):
            os.makedirs(os.path.join(root, d))
        # rm first: hides a real /etc/uictl behind an overlay whiteout, so
        # this suite means the same thing before and after `make install`.
        script = (
            "set -e\n"
            "mount -t overlay overlay -o lowerdir=/etc,upperdir=%(r)s/up,"
            "workdir=%(r)s/work /etc\n"
            "rm -rf /etc/uictl /etc/uictl.real\n"
            "cp -a %(r)s/stage/. /etc/\n"
            "mount --bind /dev/null /dev/uinput\n"
            "exec \"$0\"\n" % {"r": root})
        p = subprocess.run(
            ["unshare", "-rm", "sh", "-c", script, DAEMON], cwd=REPO,
            env=dict(os.environ, HOME=home, XDG_RUNTIME_DIR=run_dir),
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            timeout=10)
        if "pointer fd=" in p.stderr or p.returncode == 0:
            # It created devices: the /dev/uinput bind did not take.
            fail("%s: the daemon got a real device; stopping" % tag)
            print(p.stderr)
            sys.exit(1)
        return p.stderr
    finally:
        shutil.rmtree(root, ignore_errors=True)


def good_etc(stage, dir_mode=0o755, clients_mode=0o644):
    d = os.path.join(stage, "uictl")
    write(os.path.join(d, "clients"), SYS_CLIENTS, clients_mode)
    write(os.path.join(d, "policy"), SYS_POLICY, 0o644)
    write(os.path.join(d, "policy.d", "sysprof"), SYS_PROFILE, 0o644)
    os.chmod(os.path.join(d, "policy.d"), 0o755)
    os.chmod(d, dir_mode)


def expect(tag, err, has=(), lacks=()):
    for s in has:
        if s not in err:
            fail("%s: expected %r in stderr" % (tag, s))
    for s in lacks:
        if s in err:
            fail("%s: did not expect %r in stderr" % (tag, s))


def no_config_at_all(tag, err):
    expect(tag, err,
           has=["/etc/uictl exists but is not a directory owned by root",
                "with no fallback to ~/.config/uictl",
                "every client is 'untrusted'",
                "ALL key injection will be refused"],
           lacks=["registered as", "keycode(s) allowed"])


def main():
    if not shutil.which("unshare"):
        fail("unshare(1) not found; this suite needs util-linux")
        return
    probe = subprocess.run(["unshare", "-rm", "true"], capture_output=True)
    if probe.returncode != 0:
        fail("unprivileged user+mount namespaces unavailable: %s" %
             probe.stderr.decode().strip())
        return

    err = run("a", None)
    expect("CA", err,
           has=["/.config/uictl — this uid can edit it, so it is policy, "
                "not a boundary",
                "client 'userclient' registered as 'interactive'",
                "key policy: 1 keycode(s) allowed"],
           lacks=["sysclient"])

    err = run("b", good_etc)
    expect("CB", err,
           has=["configuration from /etc/uictl\n",
                "client 'sysclient' registered as 'standard'",
                "keys=sysprof",
                "key policy: 3 keycode(s) allowed"],
           lacks=["userclient", "not a boundary"])

    err = run("c", lambda s: good_etc(s, clients_mode=0o664))
    expect("CC", err,
           has=["/etc/uictl/clients must be a regular file owned by root "
                "with no group/world write — ignoring it",
                "key policy: 3 keycode(s) allowed"],
           lacks=["registered as", "userclient"])

    err = run("d", lambda s: good_etc(s, dir_mode=0o775))
    no_config_at_all("CD", err)

    def symlinked(stage):
        # A good directory behind the link, so only the link is wrong.
        good_etc(stage)
        os.rename(os.path.join(stage, "uictl"), os.path.join(stage, "uictl.real"))
        os.symlink("uictl.real", os.path.join(stage, "uictl"))
    err = run("e", symlinked)
    no_config_at_all("CE", err)

    err = run("f", lambda s: write(os.path.join(s, "uictl"), SYS_CLIENTS, 0o644))
    no_config_at_all("CF", err)


main()
print("PASS" if ok else "FAILED")
sys.exit(0 if ok else 1)
