English | [Русский](../../ru/architecture/libs/README.md)

# Libraries `libs/`

Reusable parts with no knowledge of the proxy kernel: formats, low-level protocols, system
calls. Each is an `ours-<name>` crate in `libs/<name>`.

## Layer rules

- A library does not depend on any workspace crate outside `libs/` — neither on `ours-api`, nor on
  modules, nor on `crates/`. Checked by `tests/layers.py` (see [Layers](../layers.md),
  [Checks](../testing.md)). Libraries may depend on each other (`ours-codec` → `ours-json`,
  `ours-tls13` → `ours-ktls-sys`, `ours-quinn-ext` → `ours-h2`).
- External dependencies — through the root `Cargo.toml`'s `[workspace.dependencies]`.
- Anything that depends on a module (for example, on `ours-mod-tls`) lives not here but in
  [`crates/`](../crates/README.md).

## `unsafe`

The workspace has `unsafe_code = "forbid"` (`[workspace.lints.rust]` of the root `Cargo.toml`); every
library enables it through `[lints] workspace = true`. The exceptions are
[`ours-ktls-sys`](ktls-sys.md), [`ours-tun-sys`](tun-sys.md), [`ours-sys`](sys.md) and `ours-alloc`
(jemalloc's options and `mallctl`): they have their own `[lints]` without `forbid`,
but with `unsafe_op_in_unsafe_fn = "deny"` and Clippy's `undocumented_unsafe_blocks = "deny"`.

`ours-net-sys` is **not** an exception: system calls go through the safe wrappers of `rustix` and
`socket2`, and the few they lack through `ours-sys`; control messages are read and written in safe
code over bytes. Where a new API requires `unsafe`, the old safe one is kept: `watch.rs` registers the
inotify fd through the deprecated `AsyncFd::new` (`#[allow(deprecated)]`), not through the `unsafe` replacement
`register`. `ours-h2` and `ours-vlessenc` additionally
write `#![forbid(unsafe_code)]` in `lib.rs`.

## List

| Library | Purpose |
|---|---|
| [atomic64](atomic64.md) | a 64-bit counter on any target, including MIPS32 |
| [clock](clock.md) | the process time: the system clock moved by the `ntp` offset |
| [bufpool](bufpool.md) | buffers with headroom and their pools |
| [codec](codec.md) | decoding/encoding options by Go's `encoding/json` rules |
| [codec-derive](codec-derive.md) | `#[derive(Options)]` for `ours-codec` |
| [dns-wire](dns-wire.md) | RFC 1035 DNS messages |
| [h2](h2.md) | HTTP/2 for transports, without copies on the data path |
| [http-client](http-client.md) | HTTP/1.1 and an HTTP/2 connection pool over its own stream |
| [journal](journal.md) | an append-only journal of records with CRC |
| [json](json.md) | JSON as sing-box reads and writes it, with positions |
| [ktls-sys](ktls-sys.md) | the only `unsafe`: kTLS system calls |
| [net-info](net-info.md) | the host's network: netlink, `INET_DIAG`, `/proc`, nftables, conntrack |
| [net-sys](net-sys.md) | Linux sockets: tproxy, mark, splice, zerocopy, netns |
| [ntp-wire](ntp-wire.md) | the SNTP packet, computing the clock offset |
| [quinn-ext](quinn-ext.md) | what quinn lacks for hysteria/hysteria2/tuic |
| [sniff](sniff.md) | detecting the protocol and domain from the first bytes |
| [srs](srs.md) | the binary `.srs` rule-set format and its matchers |
| [sys](sys.md) | `unsafe`: socket options by number, `recvmsg`/`recvmmsg` with control messages, a thread's CPU clock |
| [tls13](tls13.md) | our own TLS 1.3: uTLS fingerprints, REALITY, kTLS, fragmentation |
| [tun-sys](tun-sys.md) | `unsafe`: TUN device ioctls |
| [vlessenc](vlessenc.md) | VLESS encryption (Xray): ML-KEM-768 + X25519 |
| [wire](wire.md) | sans-IO codecs of what proxy protocols put on the wire: binary address layouts, UUIDs, varints |
| [wireguard](wireguard.md) | the WireGuard protocol without I/O, TUN offloads |
| [yaml](yaml.md) | YAML 1.2 → a tree of values with positions |

## Tests and fuzzing

Unit tests are in `src/`, integration tests — in each library's `tests/`; they are run with
`cargo test -p ours-<name>` (through `tests/run.py`, see [Checks](../testing.md)).

Fuzzing — separate cargo-fuzz projects with their own `[workspace]`, not part of the main
workspace (the workspace members are only `libs/*`, not `libs/*/fuzz`):

- `libs/h2/fuzz` — the targets `hpack`, `frame`, `conn`;
- `libs/srs/fuzz` — the target `read`;
- `libs/tls13/fuzz` — `client_hello` (a ClientHello as the REALITY server reads it) and
  `server_message` (server messages and certificate decompression on the client), through the
  `fuzzing` feature;
- `libs/wire/fuzz` — `addr` (the address layouts under every variant), `text` (`host:port`),
  `uuid`, `varint`;
- `libs/wireguard/fuzz` — `awg_classify` (parsing AmneziaWG datagrams).

Run from the library's directory: `cargo +nightly fuzz run <target>`. Ordinary tests partially check the same
properties without a fuzzer (for example, `libs/srs/tests/mutations.rs`).

The corpus (`fuzz/corpus/`) and libFuzzer findings (`fuzz/artifacts/`) are not stored in git: the corpus
takes thousands of files per target and changes with every run, while coverage from an empty corpus
builds up in minutes. In git — `fuzz/regressions/<target>/`: inputs on which a target once crashed,
after the fix. A found crash is copied there together with the fix; checking all
saved inputs without fuzzing:

```sh
cargo +nightly fuzz run conn fuzz/regressions/conn -- -runs=0
```
