#!/usr/bin/env python3
"""M15: the installed daemon, under its AppArmor profile, on every path a
click does not take.

The evidence for putting the profile in enforce mode, and afterwards the
proof that enforce broke nothing. Run against the INSTALLED system
(uictld@UID.socket), so it is a `live` check: it stops the user's real
daemon once (muvor reconnects on its own) and reads the kernel log through
`sudo -n journalctl -k`, the one place AppArmor reports without auditd
(run `sudo -v` first: it never prompts).

The suites under run_all are not confined instead, on purpose: the profile
allows only production paths (the socket in /run/user, state in
/var/lib/uictl, config in /etc/uictl), and the suites use /tmp for all
three. Confining them would mean widening the production profile or
keeping a second one in step with it.

Nothing is injected: the one key op names a keycode outside the policy
(194, KEY_F24, harmless even if it were allowed) and must be refused.

XA  an unregistered name handshakes (classified `untrusted`).
XB  a key outside the policy is refused by the daemon (audit line written).
XC  SIGUSR1 dumps the connection table and the daemon keeps serving.
XD  SIGTERM stops it cleanly; the next connect socket-activates a new one,
    still in the `uictl` group, under the uictld profile.
XE  the kernel log since the start of this run has no AppArmor line
    naming uictld: nothing was denied (enforce) or would have been
    (complain).
"""
import os, signal, subprocess, sys, time

ok = True
UNIT = "uictld@%d.service" % os.getuid()
UICTL = "/usr/bin/uictl"


def fail(msg):
    global ok
    print("FAIL:", msg)
    ok = False


def main_pid():
    return int(subprocess.run(["systemctl", "show", "-p", "MainPID",
                               "--value", UNIT], capture_output=True,
                              text=True).stdout.strip() or 0)


def cli(*args):
    return subprocess.run([UICTL] + list(args), capture_output=True,
                          text=True, timeout=10)


def journal_since(since):
    return subprocess.run(["journalctl", "-u", UNIT, "--since", since,
                           "-o", "cat", "--no-pager"], capture_output=True,
                          text=True).stdout


def label(pid):
    return open("/proc/%d/attr/apparmor/current" % pid).read().strip()


def main():
    since = time.strftime("%Y-%m-%d %H:%M:%S")
    time.sleep(1)       # the journal's --since has one-second resolution

    # XA
    r = cli("hello", "m15-unregistered-probe")
    if r.returncode != 0:
        fail("XA: HELLO from an unregistered name failed:\n%s%s"
             % (r.stdout, r.stderr))
    else:
        print("XA an unregistered name handshakes")
    pid = main_pid()
    if not pid:
        fail("XA: %s is not running after a HELLO" % UNIT)
        return since
    print("   daemon pid %d, %s" % (pid, label(pid)))

    # XB
    r = cli("key-tap", "194")
    if r.returncode == 0:
        fail("XB: key-tap 194 was accepted; it is outside the policy")
    else:
        print("XB a key outside the policy is refused")

    # XC
    os.kill(pid, signal.SIGUSR1)
    time.sleep(0.5)
    if main_pid() != pid:
        fail("XC: SIGUSR1 ended the daemon")
    elif "slots used" not in journal_since(since):
        fail("XC: no connection-table dump in the journal after SIGUSR1")
    elif cli("ping").returncode != 0:
        fail("XC: the daemon stopped serving after SIGUSR1")
    else:
        print("XC SIGUSR1 dumps the table and the daemon keeps serving")

    # XD
    os.kill(pid, signal.SIGTERM)
    for _ in range(50):
        if main_pid() != pid:
            break
        time.sleep(0.1)
    else:
        fail("XD: the daemon did not stop on SIGTERM")
        return since
    if "shutting down" not in journal_since(since):
        fail("XD: no clean shutdown line in the journal")
    r = cli("ping")
    new = main_pid()
    if r.returncode != 0 or not new or new == pid:
        fail("XD: the next connect did not start a new daemon (ping rc %d, "
             "pid %d)" % (r.returncode, new))
        return since
    groups = [l for l in open("/proc/%d/status" % new)
              if l.startswith("Groups:")][0].split()[1:]
    uictl_gid = subprocess.run(["getent", "group", "uictl"],
                               capture_output=True, text=True
                               ).stdout.split(":")[2]
    if uictl_gid not in groups:
        fail("XD: the restarted daemon is not in the uictl group")
    if not label(new).startswith("uictld"):
        fail("XD: the restarted daemon is not under the uictld profile (%s)"
             % label(new))
    else:
        print("XD SIGTERM, then socket activation: pid %d, %s"
              % (new, label(new)))
    return since


since = main()

# XE. `sudo -n`: a password prompt has no terminal when this runs from an
# agent's shell, and a prompt that cannot be answered reads as a failure
# of the profile. Cached credentials (`sudo -v` just before) are enough.
print("XE reading the kernel log since %s (sudo -n):" % since)
r = subprocess.run(["sudo", "-n", "journalctl", "-k", "--since", since,
                    "-o", "cat", "--no-pager"], capture_output=True,
                   text=True)
if r.returncode != 0:
    fail("XE: could not read the kernel log (%s). In a terminal, run\n"
         "      sudo -v && python3 tests/test_m15_confined.py\n"
         "    or check by hand:\n"
         "      sudo journalctl -k --since '%s' | grep -i 'apparmor.*uictld'"
         % (r.stderr.strip().splitlines()[-1], since))
else:
    hits = [l for l in r.stdout.splitlines()
            if "apparmor" in l and "uictld" in l]
    for l in hits:
        print("   " + l)
    if hits:
        fail("XE: %d AppArmor line(s) name uictld" % len(hits))
    else:
        print("XE no AppArmor line names uictld")

print("== PASS ==" if ok else "== FAIL ==")
sys.exit(0 if ok else 1)
