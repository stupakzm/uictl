# RPM spec for uictl. Mirrors packaging/debian/ -- the upstream Makefile
# honours DESTDIR and the GNU *dir variables, so both packagings are
# thin.
Name:           uictl
Version:        0.3.0
Release:        1%{?dist}
Summary:        Typed-RPC broker for /dev/uinput

License:        MIT
URL:            https://github.com/stupakzm/uictl
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  python3
Recommends:     apparmor-utils

%description
uictld holds the /dev/uinput file descriptor and mediates every input
injection request over an AF_UNIX socket: rate limits, a static
destructive-key deny-list, a per-user keycode allowlist, an audit log,
and an optional confirmation prompt for flagged clients.

It exists because Linux file permissions are UID+GID+mode, so the kernel
cannot gate /dev/uinput per-binary. This package gives the device to a
`uictl` group that only the broker's service holds, so the broker is the
one way in; remove users from `input` to complete it.

%package        devel
Summary:        C client library for the uictl input broker
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description    devel
Headers, static and shared library for talking to uictld from C.

The library is a convenience, not the contract: %{_datadir}/uictl/WIRE.md
is the normative protocol specification and includes byte-exact
conformance vectors, so a client in any language can be written without
linking this.

%prep
%autosetup

%build
# %%set_build_flags supplies the distribution's hardening; the Makefile's
# `override CFLAGS +=` appends the project's on top rather than
# replacing them.
%make_build all lib

%install
%make_install prefix=%{_prefix} libdir=%{_libdir} libexecdir=%{_libexecdir}

%check
# The device suites need a real /dev/uinput and a session to inject
# into. A build host has neither, and a build that typed into a machine
# it does not own would be a remarkable thing to ship. Only the
# device-free ones run here.
python3 tests/test_wire9_vectors.py

%pre
getent group uictl >/dev/null || groupadd -r uictl

%files
%license LICENSE
%doc README.md
# 0711: a program its caller cannot read starts non-dumpable (plan.md M12).
%attr(0711,root,root) %{_libexecdir}/uictld
%{_bindir}/uictl
%{_bindir}/uictl-confirm
%{_bindir}/uictl-doctor
%{_unitdir}/uictld@.socket
%{_unitdir}/uictld@.service
%{_udevrulesdir}/90-uictl.rules
%dir %{_sysconfdir}/uictl
%dir %{_sysconfdir}/uictl/policy.d
%dir %{_datadir}/uictl
%{_datadir}/uictl/proto.json
%{_datadir}/uictl/vectors.json
%{_datadir}/uictl/WIRE.md
%config(noreplace) %{_sysconfdir}/apparmor.d/usr.libexec.uictld

%files devel
%dir %{_includedir}/uictl
%{_includedir}/uictl/uictl.h
%{_libdir}/libuictl.a
%{_libdir}/libuictl.so
%{_libdir}/pkgconfig/uictl.pc

%post
udevadm control --reload
udevadm trigger --action=change --sysname-match=uinput
# Which users get a broker is the administrator's call.
cat <<'MSG'

uictl is installed. Per user who should have an input broker:

    sudo systemctl enable --now uictld@$(id -u USER).socket

then write their clients and policy into /etc/uictl (root:root, 0644),
and take them out of the `input` group. Until /etc/uictl has a policy,
every client is untrusted and no key can be typed.

MSG

%changelog
* Mon Aug 18 2026 stupakzm <zaharstupak657@gmail.com> - 0.3.0-1
- Initial packaging.
