#!/usr/bin/env python3
"""M12 step 4: what `make install` stages for the boundary install.

Stages into a temp DESTDIR (files only; the group, udev reload and
daemon-reload run only without DESTDIR), then checks what the boundary
rests on. Needs no root and no device.

IA  uictld is 0711 (a program its caller cannot read starts non-dumpable);
    the CLIs are 0755.
IB  the system template units carry the boundary: run as the user with
    the `uictl` group, socket in the user's runtime dir at 0600 owned by
    them, state in StateDirectory at 0700, and the hardening that enforces
    rules 2 and 7 from outside.
IC  the units pass `systemd-analyze verify` (instantiated), apart from the
    ExecStart binary not existing outside the staging root.
ID  the udev rule gives /dev/uinput to `uictl` with a final (:=)
    assignment, so a later rule cannot hand it back to `input`.
IE  /etc/uictl and policy.d are staged empty; no user units are staged
    (under /etc/uictl a user-unit daemon would refuse to start).
IF  packaging lists match the staged tree both ways: every path in the
    deb .install files and the spec's %files exists, and every staged file
    is in a deb list.
IG  `make install-user` (the boundary-off mode) stages the two user units
    at 0644: the socket as shipped, the service with only ExecStart and
    Documentation rewritten to this checkout; both pass `systemd-analyze
    --user verify`, and the output says the mode is boundary-off.
"""
import fnmatch, os, re, shutil, stat, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
LIBDIR = "/usr/lib/multiarch-test"  # deb lists libdir as usr/lib/*

ok = True


def fail(msg):
    global ok
    print("FAIL:", msg)
    ok = False


def lines(path):
    with open(path) as f:
        return [l.rstrip("\n") for l in f]


def has_lines(tag, path, wanted):
    got = set(lines(path))
    for w in wanted:
        if w not in got:
            fail("%s: %s lacks the line %r" % (tag, os.path.basename(path), w))


def staged_files(root):
    out = set()
    for d, _, files in os.walk(root):
        for f in files:
            out.add(os.path.relpath(os.path.join(d, f), root))
    return out


def main(stage):
    p = subprocess.run(["make", "-s", "install", "DESTDIR=" + stage,
                        "libdir=" + LIBDIR], cwd=REPO,
                       capture_output=True, text=True)
    if p.returncode != 0:
        fail("make install failed:\n" + p.stdout + p.stderr)
        return
    if "installed. per user" in p.stdout:
        fail("make install ran its real-install steps with DESTDIR set")

    # IA
    for rel, mode in (("usr/libexec/uictld", 0o711), ("usr/bin/uictl", 0o755),
                      ("usr/bin/uictl-confirm", 0o755),
                      ("usr/bin/uictl-doctor", 0o755)):
        m = stat.S_IMODE(os.stat(os.path.join(stage, rel)).st_mode)
        if m != mode:
            fail("IA: %s is %o, want %o" % (rel, m, mode))

    # IB
    unitdir = os.path.join(stage, "usr/lib/systemd/system")
    svc = os.path.join(unitdir, "uictld@.service")
    sock = os.path.join(unitdir, "uictld@.socket")
    has_lines("IB", svc, [
        "ExecStart=/usr/libexec/uictld", "User=%i",
        "SupplementaryGroups=uictl",
        "Environment=XDG_RUNTIME_DIR=/run/user/%i",
        "StateDirectory=uictl/%i", "StateDirectoryMode=0700",
        "Environment=UICTL_STATE_DIR=/var/lib/uictl/%i",
        "Type=notify", "NoNewPrivileges=yes", "CapabilityBoundingSet=",
        "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX",
        "DevicePolicy=closed", "DeviceAllow=/dev/uinput rw",
        "Documentation=file:/usr/share/uictl/WIRE.md"])
    has_lines("IB", sock, [
        "ListenStream=/run/user/%i/uictld.sock", "SocketUser=%i",
        "SocketMode=0600", "Accept=no"])

    # IC
    if shutil.which("systemd-analyze"):
        v = tempfile.mkdtemp(prefix="u12v-", dir="/tmp")
        try:
            for name in ("uictld@.socket", "uictld@.service"):
                shutil.copy(os.path.join(unitdir, name), v)
            os.symlink("uictld@.socket", os.path.join(v, "uictld@1000.socket"))
            os.symlink("uictld@.service", os.path.join(v, "uictld@1000.service"))
            r = subprocess.run(["systemd-analyze", "verify",
                                "uictld@1000.socket", "uictld@1000.service"],
                               cwd=v, capture_output=True, text=True)
            for l in (r.stdout + r.stderr).splitlines():
                if "/usr/libexec/uictld is not executable" in l:
                    continue
                # verify also loads the machine's own units and reports
                # on those, by path.
                if l.startswith("/") and not l.startswith(v + "/"):
                    continue
                fail("IC: systemd-analyze verify: " + l)
        finally:
            shutil.rmtree(v)
    else:
        fail("IC: systemd-analyze not found")

    # ID
    rule = [l for l in lines(os.path.join(stage,
            "usr/lib/udev/rules.d/90-uictl.rules"))
            if l and not l.startswith("#")]
    if len(rule) != 1:
        fail("ID: want exactly one rule, got %r" % rule)
    else:
        for part in ('KERNEL=="uinput"', 'GROUP:="uictl"', 'MODE:="0660"',
                     'OPTIONS+="static_node=uinput"'):
            if part not in rule[0]:
                fail("ID: rule lacks %s" % part)

    # IE
    for rel in ("etc/uictl", "etc/uictl/policy.d"):
        d = os.path.join(stage, rel)
        if not os.path.isdir(d) or stat.S_IMODE(os.stat(d).st_mode) != 0o755:
            fail("IE: %s missing or not 0755" % rel)
    if os.listdir(os.path.join(stage, "etc/uictl")) != ["policy.d"]:
        fail("IE: /etc/uictl is not empty: %r" %
             os.listdir(os.path.join(stage, "etc/uictl")))
    if os.path.exists(os.path.join(stage, "usr/lib/systemd/user")):
        fail("IE: user units staged by the system install")

    # IF
    staged = staged_files(stage)
    deb = []
    for f in ("uictl.install", "libuictl-dev.install"):
        deb += [l.strip() for l in
                lines(os.path.join(REPO, "packaging/debian", f)) if l.strip()]
    for pat in deb:
        if not fnmatch.filter(staged, pat):
            fail("IF: debian lists %s, not staged" % pat)
    for f in sorted(staged):
        if not any(fnmatch.fnmatch(f, pat) for pat in deb):
            fail("IF: %s staged, in no debian .install list" % f)
    for d in lines(os.path.join(REPO, "packaging/debian/uictl.dirs")):
        if d.strip() and not os.path.isdir(os.path.join(stage, d.strip())):
            fail("IF: debian dirs lists %s, not staged" % d)

    macros = {"_libexecdir": "/usr/libexec", "_bindir": "/usr/bin",
              "_unitdir": "/usr/lib/systemd/system",
              "_udevrulesdir": "/usr/lib/udev/rules.d",
              "_sysconfdir": "/etc", "_datadir": "/usr/share",
              "_includedir": "/usr/include", "_libdir": LIBDIR}
    in_files = False
    for l in lines(os.path.join(REPO, "packaging/uictl.spec")):
        if l.startswith("%files"):
            in_files = True
            continue
        if in_files and l.startswith("%") and not l.startswith(
                ("%{", "%dir", "%attr", "%config", "%license", "%doc")):
            in_files = False
        if not in_files or "%{_" not in l:
            continue
        path = re.sub(r"%\{(\w+)\}", lambda m: macros[m.group(1)],
                      l.split()[-1])
        if not os.path.exists(os.path.join(stage, path.lstrip("/"))):
            fail("IF: spec lists %s, not staged" % path)


stage = tempfile.mkdtemp(prefix="u12i-", dir="/tmp")
try:
    main(stage)
finally:
    shutil.rmtree(stage)


def install_user(units):
    p = subprocess.run(["make", "-s", "install-user", "USER_UNIT_DIR=" + units],
                       cwd=REPO, capture_output=True, text=True)
    if p.returncode != 0:
        fail("IG: make install-user failed:\n" + p.stdout + p.stderr)
        return
    if "boundary-OFF" not in p.stdout:
        fail("IG: make install-user does not say it is the boundary-off mode")
    if sorted(os.listdir(units)) != ["uictld.service", "uictld.socket"]:
        fail("IG: staged %s, want the socket and the service"
             % sorted(os.listdir(units)))
        return
    for name in ("uictld.socket", "uictld.service"):
        m = stat.S_IMODE(os.stat(os.path.join(units, name)).st_mode)
        if m != 0o644:
            fail("IG: %s is %o, want 644" % (name, m))
    if lines(os.path.join(units, "uictld.socket")) != \
            lines(os.path.join(REPO, "systemd", "uictld.socket")):
        fail("IG: uictld.socket differs from systemd/uictld.socket")
    want = {"ExecStart": "ExecStart=%s/uictld" % REPO,
            "Documentation": "Documentation=file:%s/WIRE.md" % REPO}
    shipped = lines(os.path.join(REPO, "systemd", "uictld.service"))
    staged = lines(os.path.join(units, "uictld.service"))
    expect = [want.get(l.split("=", 1)[0], l) if "=" in l and
              not l.startswith("#") else l for l in shipped]
    if staged != expect:
        fail("IG: uictld.service is not the shipped unit with only ExecStart "
             "and Documentation rewritten")
    if shutil.which("systemd-analyze"):
        r = subprocess.run(["systemd-analyze", "--user", "verify",
                            "uictld.socket", "uictld.service"],
                           cwd=units, capture_output=True, text=True)
        for l in (r.stdout + r.stderr).splitlines():
            fail("IG: systemd-analyze --user verify: " + l)


units = tempfile.mkdtemp(prefix="u12u-", dir="/tmp")
try:
    install_user(units)
finally:
    shutil.rmtree(units)
print("== PASS ==" if ok else "== FAIL ==")
sys.exit(0 if ok else 1)
