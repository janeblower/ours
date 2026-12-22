English | [Русский](../ru/architecture/debt.md)

# Known architectural debt

Places where the design diverges from what [Layers](layers.md) and
[Contract](contract/README.md) describe, and which are deliberately left as they are. For each: what the
divergence is, why it is acceptable now, how to close it and what will signal that it is time.

Common to all of them: there are no external modules or embedding applications yet, all implementations live in
this tree, so a rework is mechanics inside one workspace, with no compatibility concerns. The cost grows
with the first external consumer of the contract, not with time.

At the end — internal places with extra work on the hot path that are known and left alone: they do not
affect behaviour, only CPU.

## XHTTP over HTTP/3 in Trojan

**Divergence.** A Trojan inbound refuses a transport over QUIC (XHTTP with `http_version: h3`):
`check` fails with `transport: over QUIC only with vless`. VLESS takes the QUIC listener of
`ours-mod-transport` through the same `Incoming` API.

**Why.** Trojan's `anti_replay` checks the TLS ClientHello of a TCP connection; over QUIC it needs a
policy of its own, and nobody has asked for Trojan over HTTP/3.

**Plan.** Decide what `anti_replay` means for a QUIC connection, then take the listener as VLESS does.

**When.** A request for Trojan over XHTTP/HTTP3.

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

## Section order in the loader

**Divergence.** The sections register in their modules, but their order (`TOP_LEVEL`, the two passes
in `crates/native-config/src/entity.rs`) is the loader's. It sets the order of the schema and of the
error for an unknown key.

**Why.** The order cannot be derived from the registration without changing both.

**When.** A section of an out-of-tree module.

## Layers tested through a full instance

**Divergence.** Many module tests build an `Instance` and take another module's implementation as a
dev dependency (over a hundred module → module dev edges); `ours_testkit::serve` covers a few inbounds.
The dev edges widen what a change rebuilds for tests.

**Why.** The tests check behaviour end to end and are cheap to write so.

**Plan.** Move inbound tests to `ours_testkit::serve` and fakes when a test is touched anyway.

**When.** Test rebuild time becomes the bottleneck (see the build measurements of round 2).

## Shared crates on the runtime

**Divergence.** The order under `crates/` has no rule: the transport contract `ours-transport-api`
depends on the implementations `ours-runtime` and (under a feature) `ours-quic`, `ours-proto` on
`ours-relay` and `ours-runtime`. Thirteen modules call `ours-runtime` directly (`listen::accept`,
`balance::spawn*` with per-thread state) rather than the `Host` of their context, so an inbound
cannot be built in a test without the real runtime.

**Why.** One implementation of the runtime; a rule now would only freeze today's edges.

**Plan.** Reach accept and placement through the context, then let `layers.py` keep contracts off
implementations.

**When.** A module or a test that needs an inbound without the runtime.

## `CONFIG_READERS`

**Divergence.** Seven shared crates read `ours-config` (`tests/layers.py`, P-6). The list only shrinks.

**When.** A crate in it is reworked for another reason.

## Connection context in task-locals

**Divergence.** The handshake's deadline and permit (`listen::HANDSHAKE`), the hook a transport gives
its protocol (`listen::authenticated`) and the socket under a dial (`stream::capture_socket`) travel in
task-locals, not in signatures. Tasks are spawned only through `ours_api::task` (clippy refuses
`tokio::spawn`), and a stream of a transport runs under `listen::timed`/`authenticating`.

**Why.** The deadline is read by every read step of every protocol; the socket only by TCP Brutal.
Passing them as values changes the signature of every protocol's serve and of `Outbound::connect_*`.

**When.** A context of the same kind is lost by a task again.

## More state per process

Beside what the supervisor section lists: the yamux window pool (`PROCESS_POOL`, 256 MiB), the
handshake limits and refusal counters of `listen` by inbound name, the metrics tables, the panic stop
(`ours_api::panic`), `ours_api::memory::set_purge` and the binary's `HELD`, log level and output.
Two instances in one process share them; they move with the supervisor loop.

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
