# ours

[Русская версия](README.ru.md)

ours is a proxy platform for Linux, written in Rust. It speaks the protocols of sing-box and
Xray (VLESS with REALITY and Vision, Trojan, Shadowsocks 2022, Hysteria 2, TUIC, AnyTLS,
ShadowTLS, WireGuard and others) and interoperates with them on the wire, so either side of a
connection can be ours, sing-box or Xray.

What it adds: a single binary, static with musl, its own TLS 1.3 stack with browser
fingerprints for uTLS and REALITY, kernel TLS and `splice` where the kernel can carry the data,
transparent proxying (TPROXY, redirect, TUN) with nftables set up by the process, routing and DNS
rules, subscriptions, and a dashboard built into the binary.

Status: version 0.1.0, no releases yet. Until 1.0 a minor release may change the configuration
format, the command line or the Admin API; every such change is listed in
[CHANGELOG.md](CHANGELOG.md) with what to write instead.

Linux only. The data path is built on Linux interfaces (`splice`, kernel TLS, netlink, TPROXY,
nftables), and the stream types the protocols share carry them, so there is no build for macOS,
Windows, BSD or Android; any other target stops with an error from `ours-net-sys`.

The configuration is a YAML file of its own: the protocols match sing-box and Xray, but a
sing-box JSON file is neither accepted nor converted. How the formats correspond is in
[Migrating from sing-box](docs/usage/migration.md).

## Protocols

| Protocol | Inbound | Outbound |
|---|---|---|
| VLESS (Vision, REALITY, XUDP, mux.cool, VLESS Encryption) | yes | yes |
| Trojan | yes | yes |
| Shadowsocks (AEAD, 2022) | yes | yes |
| Hysteria, Hysteria 2 | yes | yes |
| TUIC v5 | yes | yes |
| AnyTLS | yes | yes |
| ShadowTLS v1–v3 | yes | yes |
| WireGuard | endpoint | endpoint |
| SOCKS 4/4a/5, HTTP | yes | yes |
| mixed (HTTP and SOCKS on one port) | yes | — |
| direct | yes | yes |
| TPROXY, redirect, TUN | yes | — |

Transports: WebSocket, gRPC, HTTP, HTTPUpgrade, XHTTP; multiplexing: sing-mux (smux, yamux,
h2mux). The full list with every option is in [docs/usage/protocols](docs/usage/protocols/README.md).

## Platforms

| Platform | How it is checked |
|---|---|
| Linux x86_64, glibc | the full test suite and Clippy |
| Linux x86_64, musl (static) | end-to-end scenarios in Docker, against sing-box as well |
| Linux aarch64, glibc | cross build, `ours version` under qemu; the tests are not run there |
| Other Linux architectures (aarch64 musl, MIPS, ARMv7) | not checked: they may build, nothing is promised |

The kernel modules and versions each feature needs are listed in
[installation](docs/usage/install.md#kernel-requirements).

Rust: 1.99 or newer (`rust-version` in `Cargo.toml`, checked with that toolchain); the version
the repository is developed with is pinned in `rust-toolchain.toml`. The minimum is raised only
when a change needs it, never past the stable release before the pinned one, and each raise is
noted in the [changelog](CHANGELOG.md).

## Build

There are no prebuilt binaries yet: they will come with releases, once CI is enabled. You need [rustup](https://rustup.rs), a C compiler (`gcc` or `clang`) and `make`. The Rust version is
pinned in `rust-toolchain.toml`, and rustup installs it on the first build.

From a checkout of this repository:

```sh
cargo build -p ours --release
./target/release/ours version
```

The binary is `target/release/ours`. A static binary, which runs on any Linux of the same
architecture, OpenWrt included, also needs `musl-gcc` (the `musl-tools` package on Debian and
Ubuntu):

```sh
cargo build -p ours --release --target x86_64-unknown-linux-musl
```

Unneeded protocols can be left out with Cargo features: see
[installation](docs/usage/install.md).

QUIC comes from a fork of quinn 0.11 pinned in `[patch.crates-io]`, so ours builds from git only:
`cargo install ours` from crates.io does not work. Why the fork exists and what it changes:
[quinn fork](docs/architecture/build.md#the-quinn-fork).

## Quick start

A local SOCKS5 and HTTP proxy that connects directly. Save as `config.yaml`:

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

```sh
ours check -c config.yaml
ours run -c config.yaml
```

From another terminal:

```sh
curl -x socks5h://127.0.0.1:1080 https://www.example.com/
```

## Server and client: VLESS over REALITY

REALITY needs no certificate: the server answers anyone without the key as a real site would
(here `www.example.com`; pick a TLS 1.3 site that is not yours). Generate the keys and IDs on
any machine:

```sh
ours generate reality-keypair   # PrivateKey goes to the server, PublicKey to the client
ours generate uuid
ours generate rand 8 --hex      # short_id
```

The server, `server.yaml` (port 443 needs root or `CAP_NET_BIND_SERVICE`):

```yaml
inbounds:
  vless-in:
    vless:
      listen: ":443"
      users:
        - name: alice
          uuid: <uuid>
          flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        reality:
          handshake:
            server: www.example.com:443
          private_key: <PrivateKey>
          short_id: ["<short_id>"]

outbounds:
  direct:
    direct:

route:
  final:
    outbound: direct
```

The client, `client.yaml`, with the local proxy of the quick start in front:

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080

outbounds:
  proxy:
    vless:
      server: <server address>:443
      uuid: <uuid>
      flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        utls:
          fingerprint: chrome
        reality:
          public_key: <PublicKey>
          short_id: "<short_id>"

route:
  final:
    outbound: proxy
```

Run `ours run -c server.yaml` on the server and `ours run -c client.yaml` on the client, then
check with the same `curl`. Either side can be sing-box or Xray with the matching settings.

## Documentation

The documentation is in Russian.

- [Installation and first run](docs/usage/install.md)
- [Ready configurations](docs/usage/examples/README.md): a VPS server, a router, a client with a
  subscription
- [Troubleshooting and FAQ](docs/usage/troubleshooting.md)
- [Limitations](docs/usage/limitations.md): what sing-box and Xray have and ours does not
- [Usage](docs/usage/README.md): command line, configuration, protocols, transports, dashboard
- [Migrating from sing-box](docs/usage/migration.md): how the configuration formats correspond
- [Architecture](docs/architecture/README.md): for those changing the code
- [Running the tests](docs/architecture/testing/first-run.md): from a fresh clone, what needs root,
  kernel modules or Docker

## Contributing

Bug reports, fixes and protocol work are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) for how
to report a bug, the checks before a pull request and the commit style.

## Security

Report vulnerabilities privately, not in public issues: see [SECURITY.md](SECURITY.md).

## License and disclaimer

ours is distributed under GPL-3.0-or-later without warranty. See [LICENSE](LICENSE).
Parts of the code were written from the sources of sing-box, the sing-* libraries,
Xray-core, REALITY, miekg/dns, and other projects. Third-party authors and licenses are listed
in [NOTICE](NOTICE), with the license texts in [LICENSES](LICENSES).

ours is an independent project. It has no affiliation with or endorsement from sing-box,
Xray, WireGuard, or AmneziaWG. Third-party trademarks belong to their respective owners.

ours is intended for proxying and routing network traffic. It includes cryptography and traffic
obfuscation. Users are responsible for checking which rules apply to their use and to any
import or export.
The project has no published independent audit covering its TLS 1.3, WireGuard, or HTTP/2
implementations.
