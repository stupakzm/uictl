# uictl

A typed-RPC broker for `/dev/uinput` on Linux. `uictld` holds the kernel
file descriptor; clients ask it to move the pointer and press keys over
an `AF_UNIX` socket, and it decides whether they may.

## Why this exists

`/dev/uinput` is `0660 root:input`. Linux permissions are UID + GID +
mode, so the kernel cannot gate that device per-binary: **every process
running as a user in the `input` group can inject input and read
`/dev/input/event*`.** Adding one program to that group adds all of
them.

The broker is the per-application boundary plain Unix permissions cannot
provide. `make install` gives `/dev/uinput` to a `uictl` group that no
user is in. systemd grants that group to `uictld` alone, and root owns
its policy in `/etc/uictl`. Every injection request then becomes
something a policy can see: rate-limited by client class, checked
against a static destructive-key deny-list and an allowlist, recorded in
an audit log, and — for clients you flag — answered by a human.

The boundary is only complete once you leave the `input` group too.
Your keyboard and mouse keep working, because the compositor gets them
from logind rather than from your groups. What stops working is every
program of yours reading `/dev/input/event*` or writing `/dev/uinput`
directly, which is the point.

## What it does not do

It is **output-only**. It writes to `/dev/uinput` and never reads
`/dev/input/event*`, so a compromised broker cannot become a keylogger.
Hotkey and evdev logic belongs in clients. The AppArmor profile in
`apparmor/` enforces that from outside the process.

It has **no network surface**, never `fork`s, never `exec`s, and never
runs as root or with setuid, setgid or setcap. It runs as you, plus the
one group systemd grants it, and makes itself non-dumpable so that no
other process of yours can ptrace it for the device.

Client names in the `clients` file are self-asserted, so by
default any process of your uid can claim one. Adding `exe=/abs/path` to
an entry binds that name to a binary, checked against
`/proc/<pid>/exe` at connect time. That raises the cost of claiming a
privileged name from "type it" to "run that program", which is worth
having — but it is checked once, at accept, so treat it as strong
evidence rather than as a capability.

## Installing: the boundary

```
make                                   # as you
sudo make install                      # group uictl, udev rule, units, /etc/uictl
sudo systemctl enable --now uictld@$(id -u).socket
sudo install -m 0644 clients policy /etc/uictl/    # your config, root-owned
sudo gpasswd -d $USER input            # then log out and back in
uictl ping                             # -> PONG
```

`uictld@UID.socket` is a system template unit, one per user, enabled by
root. The socket is still yours: `/run/user/UID/uictld.sock`, mode 0600.
The daemon starts on the first connection. Enable the **socket**, not
the service. Its audit log is in `/var/lib/uictl/UID/`.

Install the AppArmor profile in complain mode first and read its log
before enforcing it; the comments in `apparmor/usr.libexec.uictld` say
how.

## Running without the boundary

For development, or on a machine where you cannot use root:

```
make
sudo usermod -aG input $USER    # log out and back in
./uictld                        # or: make install-user, then
./uictl ping                    #     systemctl --user enable --now uictld.socket
```

This is policy and audit, not a boundary. Every process of yours can
still open `/dev/uinput` and edit `~/.config/uictl`, and the daemon says
so when it starts. It refuses to start this way once `/etc/uictl`
exists.

## Configuration

The files live in `/etc/uictl` when it exists, and only there, with no
fallback. Otherwise they live in `~/.config/uictl`. WIRE.md §3.8 has the
ownership rules for each.

Nothing types anything until you say so, and there are two files to say
it in. The keycode allowlist, `policy`, is strict default-deny, so a
fresh install refuses every key; it is one keycode or `lo-hi` range per
line, and it applies to every client.

Which of those keys a given client may press is its **key profile**, set
with `keys=` on its line in `clients`:

```
dictation  standard  keys=text          # letters, digits, punctuation, space, Shift
muvor      interactive                  # no keys=: pointer only, no keys at all
macros     standard  keys=no-system     # everything but Ctrl/Alt/Meta/F-keys/Esc...
```

A client with no `keys=` — and every unregistered client — gets `none`:
**no keys**. A profile can only narrow the allowlist, never widen it.
Built-in presets are `none`, `text`, `text+nav`, `no-fkeys`, `no-system`
and `full`; for anything else, write a profile of your own in
`policy.d/NAME` (`include text`, `+letters`, `+57`,
`-ctrl`; a removal always wins). Both files are read once at startup, so
restart `uictld` after editing them. The pointer is not governed by either.
WIRE.md §5B.0.1 has the full rules.

`uictl-doctor` checks the result: what each client may do, which lines
the daemon drops and why, and whether the running daemon is confined and
up to date with the files. It changes nothing and exits 1 if it finds a
problem.

## The protocol is the deliverable

**[`WIRE.md`](WIRE.md) is the normative specification** — framing,
handshake, every opcode, every result code, connection lifecycle, and
byte-exact conformance vectors generated from the headers the daemon
compiles against. A client in any language can be written from it
without linking anything.

`proto.json` is the same contract, machine-readable, for code
generators and for LLM tool definitions. `vectors.json` is §9's
conformance vectors in the same spirit — byte strings, expected result
codes, and the byte ranges that vary by environment — so an
implementation in another language self-tests without parsing the
document or copying frames into its own source.

`libuictl` is a convenience for C clients, not the contract. It never
prints, never replays a request whose outcome is unknown, and makes a
reconnect visible to its caller — see `src/lib/uictl.h`.

## Layout

| | |
|---|---|
| `src/uictld.c` | the daemon: socket, policy, audit, held state |
| `src/platform/` | the only place kernel headers appear |
| `src/lib/` | `libuictl` |
| `src/uictl.c` | the CLI, and the library's first consumer |
| `src/uictl-confirm.c` | the human-in-the-loop prompter |
| `src/uictl-doctor.c` | reports what is wrong with a setup |
| `tests/` | 35 suites; `python3 tests/run_all.py` |
| `fuzz/` | libFuzzer harness over the real frame path |
| `systemd/`, `udev/`, `apparmor/`, `packaging/` | deployment |

**The test suites inject into your live session.** They grab both event
nodes with `EVIOCGRAB` so nothing escapes into your desktop, and
`run_all.py` refuses to start if a suite that touches the device has not
taken the grab. Run them on a machine you are sitting at, not over SSH
into something you care about.

`run_all.py` refuses while any `uictld` is running, because many suites
find their device node by name. Stop yours first. After the boundary
install it hides `/etc/uictl` from the suites in a user namespace, and
once you have left `input` it prints the `sudo systemd-run` line that
grants the device groups to that one run. `tests/test_m12_boundary.py`
checks the installed boundary itself, against your running daemon.

## Prior art

Architecture and protocol shape were informed by studying
[ydotool](https://github.com/ReimuNotMoe/ydotool) (AGPL-3.0) as prior
art, and `ydotool-analysis.md` records what that study found. **No code
was copied.** This is a cleanroom implementation with a different wire
protocol, a policy and audit layer ydotool does not have, and a
permissive licence chosen so that dependent projects are not
contaminated.

## Licence

MIT. See [LICENSE](LICENSE).
