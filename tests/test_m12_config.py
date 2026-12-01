#!/usr/bin/env python3
"""M12 step 2 and M14: where the daemon reads its registry and policy from,
and what the directories holding them must look like.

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
CG  /etc/uictl present, but the daemon is not in the `uictl` group: it
    refuses to start (a copy started by hand, or an unfinished install),
    before reading any configuration, and leaves a socket already at its
    path (the system unit's) untouched.
CH  /etc/uictl present and no `uictl` group at all: the same refusal,
    the socket again untouched.
    CA runs with no `uictl` group too, so the check only applies when
    /etc/uictl exists.
CJ  the group counts as a supplementary group too, which is how the
    system unit grants it (SupplementaryGroups=).
CS  $UICTL_STATE_DIR (set by the system unit), when set, is where the
    audit log goes, instead of ~/.local/state/uictl.
CT  systemd's own $STATE_DIRECTORY is ignored: muvor's user unit sets it
    (StateDirectory=muvor, mode 0755) and a daemon that honoured it
    refused to start there.

M14, the directories (a writer of one can delete or rename the files):
DA  ~/.config/uictl with group write: all configuration ignored, with a
    `chmod 700` hint.
DB  ~/.config/uictl at 0700: used.
DC  ~/.config/uictl as a symlink: ignored the same way as DA.
DD  a per-user policy.d at 0700: its profile is used.
DE  a per-user policy.d with group write: its profiles are ignored and the
    entry naming one is dropped; other entries stay.
DF  /etc/uictl/policy.d with group write: the same, under the /etc rule.

Inside the namespace the daemon's egid is 0 and its one supplementary
group shows as the overflow gid 65534, so "the uictl group" is a staged
/etc/group line naming one of those.
"""
import os, shutil, socket, subprocess, sys, tempfile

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


GROUP_OK = "root:x:0:\nuictl:x:0:\n"
GROUP_WRONG = "root:x:0:\nuictl:x:4242:\n"
GROUP_SUPPLEMENTARY = "root:x:0:\nuictl:x:65534:\n"
GROUP_NONE = "root:x:0:\n"


def hide_etc_uictl(upper):
    """Make the overlay hide /etc/uictl. `rm -rf` inside the namespace
    cannot: it removes the children first, which needs a copy-up of a
    directory whose owner (real root) is not mapped. An xattr whiteout
    placed before the mount needs no copy-up (overlayfs `userxattr`,
    Linux 6.7+)."""
    open(os.path.join(upper, "uictl"), "w").close()
    os.setxattr(os.path.join(upper, "uictl"), "user.overlay.whiteout", b"y")
    os.setxattr(upper, "user.overlay.opaque", b"x")


def run(tag, etc, group=GROUP_OK, env=None, after=None):
    """Start a daemon with per-user config always present and /etc/uictl
    staged by `etc(root)` (a function that fills root/uictl, or None for
    no /etc/uictl at all), and `group` as /etc/group. `env(root)` returns
    extra environment; `after(root)` inspects the temp tree before it is
    removed. Return the daemon's stderr."""
    root = tempfile.mkdtemp(prefix="u12%s-" % tag, dir="/tmp")
    try:
        home = os.path.join(root, "h")
        run_dir = os.path.join(root, "r")
        os.makedirs(run_dir, mode=0o700)
        cfg = os.path.join(home, ".config", "uictl")
        write(os.path.join(cfg, "clients"), USER_CLIENTS, 0o600)
        write(os.path.join(cfg, "policy"), USER_POLICY, 0o600)
        # As a correct install has it (M14), whatever this run's umask
        # made of the directory: under 002 it would be 0775 and refused.
        os.chmod(cfg, 0o700)
        stage = os.path.join(root, "stage")
        os.makedirs(stage)
        if etc:
            etc(stage)
        write(os.path.join(stage, "group"), group, 0o644)
        for d in ("up", "work"):
            os.makedirs(os.path.join(root, d))
        # Hides a real /etc/uictl, so this suite means the same thing
        # before and after `make install`.
        hide_etc_uictl(os.path.join(root, "up"))
        script = (
            "set -e\n"
            "mount -t overlay overlay -o userxattr,lowerdir=/etc,"
            "upperdir=%(r)s/up,workdir=%(r)s/work /etc\n"
            # rm, not overwrite: writing a file the overlay has to copy up
            # fails here, since its real owner is not mapped.
            "rm -f /etc/group\n"
            "cp -a %(r)s/stage/. /etc/\n"
            "mount --bind /dev/null /dev/uinput\n"
            "exec \"$0\"\n" % {"r": root})
        p = subprocess.run(
            ["unshare", "-rm", "sh", "-c", script, DAEMON], cwd=REPO,
            env=dict(os.environ, HOME=home, XDG_RUNTIME_DIR=run_dir,
                     **(env(root) if env else {})),
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            timeout=10)
        if "pointer fd=" in p.stderr or p.returncode == 0:
            # It created devices: the /dev/uinput bind did not take.
            fail("%s: the daemon got a real device; stopping" % tag)
            print(p.stderr)
            sys.exit(1)
        if after:
            after(root)
        return p.stderr
    finally:
        # overlayfs leaves work/work at mode 000.
        for dirpath, dirnames, _ in os.walk(root):
            for d in dirnames:
                os.chmod(os.path.join(dirpath, d), 0o700)
        shutil.rmtree(root)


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

    err = run("a", None, GROUP_NONE)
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

    refused = ["/etc/uictl exists, so this daemon must run in group "
               "'uictl'", "refusing to start"]

    # The socket the system unit listens on sits where a refused copy
    # would bind. A refused copy (muvor's old user unit, restart-looping)
    # once unlinked it every two seconds, leaving the system socket unit
    # listening on an inode nothing could reach.
    live_sock = {}

    def listening_socket(root):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        path = os.path.join(root, "r", "uictld.sock")
        s.bind(path)
        s.listen(1)
        live_sock["s"] = s
        live_sock["ino"] = os.stat(path).st_ino
        return {}

    def socket_survives(tag):
        def check(root):
            live_sock.pop("s").close()
            path = os.path.join(root, "r", "uictld.sock")
            try:
                same = os.stat(path).st_ino == live_sock["ino"]
            except FileNotFoundError:
                same = False
            if not same:
                fail("%s: the refused daemon removed or replaced the socket "
                     "at %s" % (tag, path))
        return check

    err = run("g", good_etc, GROUP_WRONG, env=listening_socket,
              after=socket_survives("CG"))
    expect("CG", err, has=refused,
           lacks=["no such group", "configuration from", "registered as",
                  "keycode(s) allowed"])
    err = run("h", good_etc, GROUP_NONE, env=listening_socket,
              after=socket_survives("CH"))
    expect("CH", err, has=refused + [": there is no such group"],
           lacks=["configuration from", "registered as"])

    err = run("j", good_etc, GROUP_SUPPLEMENTARY)
    expect("CJ", err, has=["configuration from /etc/uictl\n",
                           "client 'sysclient' registered as"],
           lacks=["refusing to start"])

    def state_env(root):
        d = os.path.join(root, "state")
        os.makedirs(d, mode=0o700)
        return {"UICTL_STATE_DIR": d}

    def state_used(root):
        if not os.path.exists(os.path.join(root, "state", "audit.log")):
            fail("CS: no audit.log in $UICTL_STATE_DIR")
        if os.path.exists(os.path.join(root, "h", ".local", "state")):
            fail("CS: ~/.local/state was created although "
                 "$UICTL_STATE_DIR was set")
    run("s", None, GROUP_NONE, env=state_env, after=state_used)

    def foreign_env(root):
        d = os.path.join(root, "muvor-state")
        os.makedirs(d)
        os.chmod(d, 0o755)
        return {"STATE_DIRECTORY": d}

    def foreign_ignored(root):
        if os.path.exists(os.path.join(root, "muvor-state", "audit.log")):
            fail("CT: audit.log written into a foreign $STATE_DIRECTORY")
        if not os.path.exists(os.path.join(root, "h", ".local", "state",
                                           "uictl", "audit.log")):
            fail("CT: no audit.log in ~/.local/state/uictl")
    err = run("t", None, GROUP_NONE, env=foreign_env, after=foreign_ignored)
    expect("CT", err, lacks=["state dir has group/world bits"])

    # M14: the directories, not just the files. A writer of a directory
    # cannot plant a file that passes the owner check, but can delete or
    # rename one: the registry gone drops every client to untrusted, a
    # profile gone fails it.
    def user_cfg(root):
        return os.path.join(root, "h", ".config", "uictl")

    def user_dir_mode(mode):
        def f(root):
            os.chmod(user_cfg(root), mode)
            return {}
        return f

    user_ignored = ["/.config/uictl must be a directory owned by this uid "
                    "with no group/world write",
                    "chmod 700",
                    "every client is 'untrusted'",
                    "ALL key injection will be refused"]

    err = run("da", None, GROUP_NONE, env=user_dir_mode(0o775))
    expect("DA", err, has=user_ignored,
           lacks=["registered as", "keycode(s) allowed"])

    err = run("db", None, GROUP_NONE, env=user_dir_mode(0o700))
    expect("DB", err, has=["client 'userclient' registered as"],
           lacks=["must be a directory"])

    def user_dir_symlink(root):
        d = user_cfg(root)
        os.rename(d, d + ".real")
        os.symlink("uictl.real", d)
        return {}
    err = run("dc", None, GROUP_NONE, env=user_dir_symlink)
    expect("DC", err, has=user_ignored, lacks=["registered as"])

    def user_profile(pd_mode):
        def f(root):
            d = user_cfg(root)
            write(os.path.join(d, "clients"),
                  USER_CLIENTS + "userprof standard keys=myprof\n", 0o600)
            write(os.path.join(d, "policy.d", "myprof"), "+183\n", 0o600)
            os.chmod(os.path.join(d, "policy.d"), pd_mode)
            return {}
        return f

    err = run("dd", None, GROUP_NONE, env=user_profile(0o700))
    expect("DD", err, has=["client 'userprof' registered as 'standard'",
                           "client 'userclient' registered as"],
           lacks=["policy.d must be a directory"])

    err = run("de", None, GROUP_NONE, env=user_profile(0o775))
    expect("DE", err,
           has=["/.config/uictl/policy.d must be a directory owned by this "
                "uid with no group/world write",
                "client 'userclient' registered as"],
           lacks=["userprof"])

    err = run("df", lambda s: (good_etc(s),
                               os.chmod(os.path.join(s, "uictl", "policy.d"),
                                        0o775)))
    expect("DF", err,
           has=["/etc/uictl/policy.d must be a directory owned by root "
                "with no group/world write",
                "configuration from /etc/uictl\n"],
           lacks=["sysclient", "userclient"])


main()
print("== PASS ==" if ok else "== FAIL ==")
sys.exit(0 if ok else 1)
