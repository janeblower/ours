# Changelog

Notable changes of ours, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Versions

ours follows [Semantic Versioning](https://semver.org/). Its public surface is the configuration
format, the command line, the Admin API (`/api/v1/`) and the behaviour on the wire towards
sing-box and Xray; the Rust crates of the workspace are internal and promise nothing.

- Before 1.0 (`0.y.z`), a minor release (`0.2.0`) may break the configuration format, the command
  line or the Admin API; a patch release (`0.1.1`) does not. Every such break is listed here under
  "Changed" or "Removed" with what to write instead, and the configuration format keeps reading
  the previous names with a warning where it can (see
  [docs/usage/migration.md](docs/usage/migration.md)).
- From 1.0, a breaking change of any of them needs a new major version.
- Raising the oldest supported Rust (`rust-version`) is not a breaking change, but it is listed.

## Unreleased

### Fixed

- `ours` ends quietly instead of panicking when the reader of its output leaves early
  (`ours version | head -1`).

## [0.1.3] - 2026-12-20

### Added

- Dashboard: a Filters menu on the connections list (network, protocol, inbound, outbound, failed
  only); DNS queries are hidden by default.

### Changed

- The rules added for a DNS listener sniff first: only what is recognized as a DNS query goes to
  `hijack-dns`, anything else is blocked.
- Fake-ip answers take the `rewrite_ttl` of the rules' `options`, as real answers do.

### Fixed

- OpenWrt: stopping the service waits for the instance to exit before cleaning up after it.

## [0.1.2] - 2026-12-19

### Added

- Dashboard: the state of WireGuard peers (last handshake, traffic); endpoints are drawn as
  exits in the graph.

### Changed

- The oldest supported Rust (`rust-version`) is 1.100.1.
- `domain_keyword` rules are matched with Aho-Corasick: one pass however many keywords there are.
- Dashboard: each list is fetched only on the page that shows it.

### Fixed

- WireGuard: padding goes no further than the MTU.
- OpenWrt: procd gets both `nofile` limits; auto-nft names the conntrack module it needs.

### Removed

- `allocator.kind: mimalloc` in `build.toml` and `dist/build.py`: use `jemalloc` or `system`.

## [0.1.1] - 2026-12-09

### Changed

- WireGuard: a peer given by domain is looked up again whenever a handshake starts, so an
  address change (DDNS) is picked up without a reload.
- yamux grows the windows of busy streams within a memory budget.

## [0.1.0] - 2026-12-02

### Added

- Linux proxy platform speaking the protocols of sing-box and Xray: VLESS (Vision, REALITY,
  XUDP, mux.cool, VLESS Encryption), Trojan, Shadowsocks (AEAD and 2022), Hysteria and
  Hysteria 2, TUIC v5, AnyTLS, ShadowTLS v1–v3, WireGuard, SOCKS, HTTP, mixed, direct; TPROXY,
  redirect and TUN for transparent proxying.
- `mtproto` inbound: the Telegram proxy (MTProxy) with `ee` secrets behind fake TLS, reaching
  the datacenters directly over IPv4 or IPv6 through any outbound, with `fallbacks` for strangers.
- Transports WebSocket, gRPC, HTTP, HTTPUpgrade and XHTTP; sing-mux multiplexing.
- Own TLS 1.3 stack with browser fingerprints for uTLS and REALITY.
- Routing and DNS rules, rule sets, groups, subscriptions, the dashboard and the Admin API.
- The YAML configuration format, version 1.
- Build profiles: `build.toml` and `dist/build.py`; the inbound and outbound of a protocol build
  separately (`<protocol>-inbound`, `<protocol>-outbound`).
- The dashboard in English: a language switch next to the theme one.
- The dashboard on SolidJS: one layout for every section, centred on a wide screen, with a
  tab bar at the bottom on a phone.
- Oldest supported Rust: 1.99.
- Release binaries for x86_64 and aarch64 (static musl, plain and UPX-packed) built from
  `build.toml` by a GitHub Actions workflow that a fork can run for its own feature set.

### Removed

- Shadowsocks `aes-192-gcm`: a configuration with it fails with `unsupported method`; use
  `aes-128-gcm`, `aes-256-gcm` or a 2022 method.
