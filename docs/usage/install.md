English | [Русский](../ru/usage/install.md)

# Installation and first run

ours runs only on Linux: a build for any other target (macOS, Windows, BSD, Android) stops with an
error from `ours-net-sys`. Prebuilt binaries are published with releases and installed by the
installer below; otherwise the binary is built from source.

## Installer

On Linux x86_64 and aarch64 the quickest way is the interactive installer, run as root:

```sh
curl -fsSL https://janeblower.github.io/ours/install.sh | sh
```

It detects the system (Debian-based with systemd, or OpenWrt with procd), the architecture and
the free space, and asks about each setting; Enter accepts the default in brackets: the
architecture, the build (the UPX-compressed binary is the default when less than 20 MiB is free, as
on a small OpenWrt overlay), the version (`latest` or a tag), the binary path (`/usr/local/bin/ours`
on Debian, `/usr/bin/ours` on OpenWrt), the configuration directory (`/etc/ours`) and whether to
install and enable the service. After a summary it asks `Install? [Y/n]`. Without a terminal it
accepts all defaults.

The installer downloads the binary from the GitHub release, checks it against `SHA256SUMS`, and
installs the [systemd unit](#running-as-a-service) or the procd script
[`dist/openwrt/ours.init`](../../dist/openwrt/ours.init) of the same release, checked the same
way. An existing configuration is never overwritten; the new binary checks it first, with the
environment of the running service (where `${NAME}` values come from), and if it refuses it,
nothing is replaced (`--force` installs anyway). They are taken only from the `ours` service of
systemd or procd, running the installed binary as root: with `${NAME}` in the configuration, start
it before the update; if it is stopped, runs as another user or is started otherwise, use `--force`.
On OpenWrt they are also taken from [the env file](#on-openwrt) when the service is not running, and
`--force` is not needed. Variables written into the init script or the unit itself, which an update
writes anew, stop it too: move them to the env file or a drop-in. With `--force` the update drops
them and keeps the old script or unit in the configuration directory, readable by root only, as
`ours.old.*` or `ours.service.old.*`; the installer names the file, and only `--uninstall --purge`
removes it. An env file also stops, without `--force`, the installation of a version whose init
script does not read it (v0.1.3 and before). With `--no-service` the script or unit stays as it is,
and the check is with what that script reads. Interrupted or out of space before it replaces the
binary, the installer changes nothing. If it then cannot replace the script or unit, it says that
the update is half done: run it again to finish. A unit masked by `systemctl mask` stops the
installation: `systemctl unmask ours` first; an empty file in its place does not, and is replaced.
A symbolic link in place of the script or unit becomes a regular file, and what it points to stays
as it is. A service that does not start is an error: on OpenWrt, when no
process of it lasts 4 seconds within 12. A later failure is not noticed: see `logread -e ours`.
If there is no configuration, the installer writes the one from [First run](#first-run), readable
by root only, and checks it with `ours check`. If the configuration has no
[`admin`](config/admin.md) section, the last lines say how to turn the [dashboard](dashboard.md)
on; that takes a restart, not a reload. Without `systemctl` (Alpine, Void) it asks for `--no-service`.

| Flag | Meaning |
|---|---|
| `--yes` | Accept all defaults without asking |
| `--arch x86_64\|aarch64` | Architecture |
| `--upx`, `--plain` | UPX-compressed or plain binary |
| `--version <tag>` | Release tag instead of the latest |
| `--bin <path>`, `--conf-dir <dir>` | Binary path, configuration directory |
| `--no-service` | Do not install the service |
| `--force` | Install even if the new binary rejects the existing configuration |
| `--uninstall` | Remove the binary and the service, keep the configuration |
| `--purge` | With `--uninstall`: remove the configuration directory too |

To read the script before running it, download `install.sh` and run `sh install.sh`.

## Requirements

- [rustup](https://rustup.rs). The Rust version is pinned in `rust-toolchain.toml`; on the first
  build rustup installs it by itself, together with the `x86_64-unknown-linux-musl` target.
- A C compiler (`gcc` or `clang`) and `make`: part of the cryptography is written in C and
  assembly, and on x86_64 and aarch64 the jemalloc allocator is built into the binary (feature
  `jemalloc`; without it, and on other architectures, the system malloc is used).
- [Bun](https://bun.sh) 1.5.0 or newer: cargo calls it to build the dashboard. The first build
  downloads the packages of the dashboard. A build without the `dashboard` feature does not need it.
- For a static build, `musl-gcc` (the `musl-tools` package on Debian and Ubuntu).

## Platforms

| Platform | How it is checked |
|---|---|
| Linux x86_64, glibc | the full test suite and Clippy |
| Linux x86_64, musl (static) | end-to-end scenarios in Docker, against sing-box as well; a release runs them on the binary it publishes |
| Linux aarch64, glibc | cross build, `ours version` under qemu; the tests are not run there |
| Linux aarch64, musl (static): the release binary | a request through it on an aarch64 runner; the tests are not run there |
| Other Linux architectures (MIPS, ARMv7) | not checked: they may build, nothing is promised |

Rust: 1.100.1 or newer (`rust-version` in `Cargo.toml`, checked with that toolchain); the version
the repository is developed with is pinned in `rust-toolchain.toml`.

QUIC comes from a fork of quinn 0.11 pinned in `[patch.crates-io]`, so ours builds from git only:
`cargo install ours` from crates.io does not work. Why the fork exists and what it changes:
[quinn fork](../architecture/build.md#the-quinn-fork).

## Kernel requirements

Developed on kernel 6.18. What individual features need:

| Feature | What it needs from the kernel and permissions |
|---|---|
| Network inbounds and outbounds, routing, DNS | Nothing special |
| [`tproxy`](protocols/tproxy.md) | Modules `nft_tproxy`, `nf_tproxy_ipv4`, `nf_tproxy_ipv6`; with `auto_nft` also `nf_tables`, `nft_fib_inet` and `nf_conntrack_netlink`, and `CAP_NET_ADMIN` |
| [`redirect`](protocols/redirect.md) | Your own `redirect`/`dnat` rules in nftables or iptables |
| [`tun`](protocols/tun.md) | `/dev/net/tun`, `CAP_NET_ADMIN`; with `auto_redirect` also `nf_tables`, `nft_redir`, `nft_nat`, `nft_reject_inet` |
| [WireGuard](protocols/wireguard.md) | `mode: userspace` — `/dev/net/tun`, `CAP_NET_ADMIN`, UDP segmentation on the device since Linux 6.2 (works without it on an older kernel); `mode: kernel` — the `wireguard` or `amneziawg` module |
| [kTLS](blocks/tls.md#ktls-unstable) (unstable, separate build) | The `tls` module; TLS 1.3 key updates in the kernel need Linux 6.14, on an older kernel a connection that gets one is closed with an error |

To load the modules: `sudo modprobe -a nft_tproxy nf_tproxy_ipv4 nf_tproxy_ipv6 nft_fib_inet nf_conntrack_netlink`.

## Building

From the repository root:

```sh
cargo build -p ours --release
```

The binary is `target/release/ours`. It is dynamically linked against the glibc of the system it
was built on.

A static binary that runs on any Linux of the same architecture, OpenWrt included:

```sh
cargo build -p ours --release --target x86_64-unknown-linux-musl
```

The binary is `target/x86_64-unknown-linux-musl/release/ours`.

For aarch64 (Raspberry Pi, routers, ARM servers), cross-build on x86_64 with `gcc-aarch64-linux-gnu`:

```sh
rustup target add aarch64-unknown-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
cargo build -p ours --release --target aarch64-unknown-linux-gnu
```

Or build directly on an aarch64 machine with the same command as on x86_64. Which platforms are
checked and how is listed in [Platforms](#platforms).

To check the build:

```sh
./target/release/ours version
```

`version` prints the version and the list of features built in.

## Building without unneeded protocols

To leave out protocols you don't need, see [Build your own](build.md).

## Installing

The binary needs no other files; copy it into `PATH`:

```sh
sudo install -m 755 target/release/ours /usr/local/bin/ours
```

Permissions: a port below 1024 requires `CAP_NET_BIND_SERVICE`; `tun` and `auto_nft` require
`CAP_NET_ADMIN`; `tproxy` and `dial.fwmark` require `CAP_NET_ADMIN` or `CAP_NET_RAW`;
`dial.interface` on Linux before 5.7 requires `CAP_NET_RAW`. Without these an ordinary user is
enough. `ours check` warns of what the configuration needs and the process lacks; at startup a
refused operation names the capability it needs.

## First run

The minimal configuration is a local SOCKS5 and HTTP proxy that connects directly.
`config.yaml`:

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080

outbounds:
  direct:
    direct:

route:
  final:
    outbound: direct
```

Check the configuration without opening anything, then run it:

```sh
ours check -c config.yaml
ours run -c config.yaml
```

Check it from another terminal:

```sh
curl -x socks5h://127.0.0.1:1080 https://www.example.com/
curl -x http://127.0.0.1:1080 https://www.example.com/
```

Without `-c`, `config.yaml` in the current directory is used. The other flags are in
[Command line](cli.md).

## Running as a service

The systemd unit is [`dist/systemd/ours.service`](../../dist/systemd/ours.service): the binary
in `/usr/local/bin/ours`, the configuration in `/etc/ours/config.yaml`.

```sh
sudo install -m 644 dist/systemd/ours.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ours
sudo systemctl reload ours   # reread the configuration (SIGHUP)
```

What matters in it:

- `Type=notify` marks the service ready after the listeners and optional dashboard start.
- `TimeoutStopSec=15s` gives systemd a deadline for stopping the process.
- `Restart=always` and `StartLimitIntervalSec=0` — the process is restarted after any exit, no
  matter how many times it has failed.
- `ExecStopPost=-ours clean` — after an exit, including one by SIGKILL or OOM, removes the
  nftables tables and the routing rules of `auto_nft` and `tun`. Otherwise they keep steering the
  host's and the LAN's traffic into a closed port. The next `ours run` removes them too, but
  without a supervisor there may be no next run.
- `LimitNOFILE=1048576` — the open file limit. `ours run` itself raises the soft limit to the hard
  one at startup (as the Go runtime does), but only whoever starts the process sets the hard limit.

The process runs as root: `tun`, `tproxy` and `auto_nft` need `CAP_NET_ADMIN`. The unit keeps it
to the capabilities a proxy needs (the network ones, the owner of a file it rewrites, reading other
processes for process rules), without new privileges, with `/usr`, `/boot` and `/etc` read-only
except the configuration directory, and files created readable by root only. A configuration that
writes elsewhere under `/etc` needs that path in `ReadWritePaths=`.

`netns` in [`dial`](blocks/dial.md) or [`listener`](blocks/listen.md) needs `CAP_SYS_ADMIN` too,
which the unit leaves out: with it the process could mount over what the unit keeps read-only. The
installer adds it in a drop-in when the configuration mentions `netns`; otherwise add it yourself:

```sh
mkdir -p /etc/systemd/system/ours.service.d
printf '[Service]\nCapabilityBoundingSet=CAP_SYS_ADMIN\n' >/etc/systemd/system/ours.service.d/netns.conf
systemctl daemon-reload && systemctl restart ours
```

The capabilities of a drop-in add to those of the unit. The installer writes the unit anew on each
update, and leaves drop-ins alone: keep changes there (`systemctl edit ours`) — `ReadWritePaths=`,
and `Environment=` or `EnvironmentFile=` for the `${NAME}` values of the configuration.
`ExecStopPost` gets them too.

### On OpenWrt

The installer writes `/etc/init.d/ours` anew on each update. The variables for the `${NAME}` values
go into the file `env` in the configuration directory, `/etc/ours/env`, which it leaves alone:

```sh
(umask 077; cat >/etc/ours/env) <<'EOF'
# a comment
SS_PASSWORD=any text, "quotes" and $signs included
EOF
/etc/init.d/ours restart
```

- A line is `NAME=value`, the name of letters, digits and `_`, not starting with a digit. Empty
  lines and those starting with `#` are skipped; any other line is left out with a warning in the
  log (`logread -e ours`).
- The value is everything after the first `=` to the end of the line, as it is written: quotes,
  spaces and `\` are part of it, and nothing is expanded or run. Only the carriage return of a
  Windows line end is dropped. In an `EnvironmentFile=` of
  systemd quotes are removed. Of two lines with one name the last counts.
- The file is read at a start: after a change `restart`, not `reload`. `ours clean`, which the
  script runs after a stop, gets the same variables.
- Keep it readable by root only (`chmod 600`); otherwise the script warns. A file or directory
  that is not root's or that others may write, and a file that is a link, is not read at all, with a
  warning.
- During a start the values are for a moment in the arguments of `ubus`, which procd's scripts call:
  another user of the router could catch them there.
- To move variables out of an init script that does not read the file yet, write them to it, delete
  their lines from the script and run the installer. Do not restart the service before that: it
  would not have them.

`sysupgrade` keeps neither the configuration nor this file unless told to:
`echo /etc/ours/ >>/etc/sysupgrade.conf`. The binary and the init script are not kept: run the
installer again after it.

## Server and client

An example pair of a VLESS/REALITY server and a client, with key generation, is in
[Server](examples/server.md). Other protocols are in
[Protocols](protocols/README.md).

## Next

- [Configuration](config/README.md) — how the file is laid out, routing, DNS.
- [Dashboard and Admin API](dashboard.md) — watch a running process from a browser.
