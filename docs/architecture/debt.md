English | [Русский](../ru/architecture/debt.md)

# Known architectural debt

Places where the design diverges from what [Layers](layers.md) and
[Contract](contract/README.md) describe, and which are deliberately left as they are. For each: what the
divergence is, why it is acceptable now, how to close it and what will signal that it is time.

Common to all four: there are no external modules or embedding applications yet, all implementations live in
this tree, so a rework is mechanics inside one workspace, with no compatibility concerns. The cost grows
with the first external consumer of the contract, not with time.

At the end — internal places with extra work on the hot path that are known and left alone: they do not
affect behaviour, only CPU.

## XHTTP over HTTP/3 in Trojan

`ours-transport-api` opens client streams through `connect_client`, `ours-mod-transport` accepts QUIC through
the `QuicListener` of its variant `quic`, and hands logical streams to the protocol through `Incoming`. The calling
module supplies its protocol framing, dialer, and TLS settings.

VLESS uses the QUIC listener. Trojan would need a separate policy for `anti_replay`, which
checks the TLS ClientHello on TCP. `transport-xhttp` enables QUIC in the transport module.
Protocols use the same listener API in builds with and without QUIC.

## `ours-api` component types and compatibility

`ComponentKind` lists the built-in categories. Modules can identify other components through
`ComponentKind::Other`. The contract evolves with the modules in this repository. An API for
out-of-tree modules would need a versioning and compatibility policy.

## No library entry point; the supervisor loop lives in the binary

**Divergence.** `app/ours` is only a binary, without `lib.rs`. The loop "start an instance and keep
it up to date" (signals, `--watch`, subscriptions, `auto_nft`, Admin API) is a `select!` in
`run_instance` (`app/ours/src/main.rs`), not a type. The state of an instance is its own: the
subscriptions' manager, store and change stream (a unit of `subscriptions`, in the instance's
`Services`), the own fwmark (`Instance::own_mark`, carried by `SocketOptions`), the clock the
`ntp` service corrects (`Instance::clock`) and the QUIC window budget are kept by the instance,
and a second `Instance` in the process has its own (`crates/kernel/tests/instances.rs`). One per
process on purpose: `MODULES` (the modules built in), the owners of the host's nft tables, rules and
WireGuard interfaces (`OWNERS`, `LINKS`: one host, one table), the zerocopy machinery and its extent,
the buffer pools and the kernel capability caches. The binary keeps the subscriptions of the
instance it runs for its configuration loads.

**Why.** The process runs one instance, and the loop in `main.rs` is its only consumer. There are no
embedding applications.

**Plan.** Move the loop into a supervisor crate (`ours::run(Config, Hooks)` or `crates/supervisor`)
with hooks for what the binary does now (the log, `auto_nft`, Admin API). Size M, compatibility is
not needed.

**When.** The first request to embed the kernel in another application (a GUI client, like sing-box's
libbox, or a library for a mobile wrapper).

## Shadowsocks UDP: copies of the body and a walk over all sessions per packet

**Divergence.** A Shadowsocks datagram is copied several times: on send the plaintext
is assembled into a `Vec`, `seal` returns a new `Vec`, which is copied into `out`, then into the packet's
pooled buffer; on receive — `to_vec()` of the ciphertext, `to_vec()` of the plaintext and the pooled buffer again
(`modules/protocols/shadowsocks/src/udp.rs`, `crypto.rs`, `inbound.rs`). `Sessions::with`
(`udp.rs`) runs `retain` over all of the inbound's sessions on every packet to throw out stale ones.

**Why.** Session ciphers and PSK hashes are already cached — that was the main per-packet cost
(server CPU for UDP through Shadowsocks 2022 −20 %). The copies are memcpy the length of a datagram;
there are usually dozens of sessions per inbound, and `retain` over them is cheaper than one AEAD.

**Plan.** Seal and open in place in the pooled buffer (`seal_in_place` with room left in advance
for the header and the tag), without intermediate `Vec`s; clean up stale sessions on a
timer or once every N packets, not on every one. Size M.

**When.** A profile of UDP through Shadowsocks where `memcpy`/allocations or `Sessions::with` are noticeable
next to AEAD; an inbound with thousands of concurrent UDP sessions.
