English | [Русский](../../ru/architecture/how-to/protocol.md)

# Add a protocol (inbound and/or outbound)

Models: `modules/protocols/block` (an outbound in 50 lines), `modules/protocols/socks` (inbound and
outbound with a `dial` block), `modules/protocols/trojan` (plus the `tls` and `transport` blocks).
First — the crate and build steps from [module.md](module.md).

## 1. Options

`src/options.rs` — structures with `#[derive(ours_codec::Options)]` (see
[codec-derive](../libs/codec-derive.md)). Shared parts come from `ours_config::options` and are embedded with
`#[config(flatten)]`:

```rust
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct SocksInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub users: Vec<User>,
    // ...
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct SOCKSOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    // ...
}
```

Field names are as in sing-box: the protocol members are the same in both formats.

## 2. The block decoder

An entity's protocol block is decoded by the ready functions of `ours_config`
(`crates/config/src/blocks.rs`):

- `listener::<T>` — for an inbound: the address `listen: host:port` is split into `listen` +
  `listen_port`, the shared listening members are checked;
- `listener_with_users::<T>` — the same for an inbound with `users` that it can change on the fly
  (`hot_changed`): `users` are not part of the cold form, and changing them does not rebuild the inbound;
- `dialer::<T>` — for an outbound: `server: host:port` → `server` + `server_port`,
  `udp_over_tcp` is enabled by presence, dialer members are forbidden in the protocol block (their
  place is the `dial` block).

## 3. Building the component

- An outbound implements `ours_api::Outbound` (`crates/api/src/adapter.rs`): `kind`, `tag`,
  `connect_stream`, `connect_packet`; the rest have defaults (`supports` — which networks it
  carries). The dialer to the server is taken from the context: `cx.dialer(tag, blocks)` (the
  `ours_config::dial::DialerContext` trait; it calls the factory the `dial` module publishes) — then
  `detour`, `netns`, `interface`, `fwmark` mean the same as in `direct`. Hence `requires: &["dial"]`;
  the crate does not depend on `ours-mod-dial` (`MODULE_EDGES` in `tests/layers.py`).
- An inbound implements `ours_api::Inbound`: `start(dispatcher, shard, sockets)` — open the shard's
  sockets and pass connections to `dispatcher.route_stream`/`route_packet`; `close`. Reload
  starts the replacement before closing the old one: listening sockets are handed over through `Handover`
  (`ours_net_sys::inherited_tcp_listener` and others), and only to a successor that reports the same
  `socket_identity` (`ListenOptions::socket_identity`). `validate_hot`/`hot_changed` — changes without
  a rebuild (users); `attach` — if the inbound dials itself; `inject` — if it
  can be another inbound's `detour`.
- Factories have the type `fn(tag, &Blocks, &Context) -> Result<Arc<dyn …>, String>`; the options —
  `blocks.protocol::<T>()?`.

## 4. `MODULE`

```rust
pub const MODULE: ours_api::Module = ours_api::Module {
    name: "trojan",
    requires: &["dial", "tls", "transport"],
    provides: &[
        ours_api::Provide::Blocks { section: "inbounds", key: "trojan", blocks: &["tls", "transport"] },
        ours_api::Provide::Blocks { section: "outbounds", key: "trojan", blocks: &["tls", "transport", "dial"] },
        ours_api::Provide::Schema { name: "inbounds.trojan", schema: |_| ours_config::schema::inbound::<options::TrojanInboundOptions>() },
        ours_api::Provide::Inbound { key: "trojan", decode: ours_config::listener_with_users::<options::TrojanInboundOptions>,
            build: |tag, blocks, _cx| build_inbound(tag, blocks.protocol()?, blocks) },
        ours_api::Provide::Schema { name: "outbounds.trojan", schema: |_| ours_config::schema::outbound::<options::TrojanOutboundOptions>() },
        ours_api::Provide::Outbound { key: "trojan", decode: ours_config::dialer::<options::TrojanOutboundOptions>,
            build: |tag, blocks, cx| build_outbound(tag, blocks.protocol()?, blocks, cx) },
    ],
};
```

- `key` — the key of the protocol block in YAML (`outbounds: { name: { trojan: {...} } }`) and the type in
  sing-box.
- `Provide::Blocks` — which other blocks the entity accepts (`tls`, `transport`, `dial`, `mux`).
  A type that did not declare them accepts no block decoded by modules. The
  `tls`/`transport`/`mux` blocks are taken from `Blocks` at build time: `ours_transport_api::client(blocks,
  &setup, Caps::STREAM)` (see [transport.md](transport.md)), TLS — through the factory
  `ours_tls_options::Tls::of(cx.services)` (`client`, `server`) and `ours_api::tls`.
- `Provide::Schema` named `inbounds.<key>`/`outbounds.<key>` — a JSON Schema part;
  `ours_config::schema::inbound/outbound::<T>()` build it from the field table.

## 5. Outside the module

- The binary: the `<protocol>` feature (with `"tls"` if TLS is needed) and a line in `LIST` — [module.md](module.md).
- Subscriptions: for a server of this protocol to be imported, the protocol must be in `PROTOCOLS`
  (`modules/config/subscriptions/src/lib.rs`), and the formats must be able to read it
  ([subscription-format.md](subscription-format.md)).

## 6. Tests

- `modules/protocols/<name>/tests/` — an end-to-end test on loopback: its own module `LIST`
  (`dispatch`, `dial`, `tls`, `cache`, `direct`, the new one), `ours_testkit::config(...)`,
  `ours_kernel::Instance`; the port — `ours_testkit::free_port()`. The model is
  `modules/protocols/socks/tests/socks.rs`.
- Compatibility with sing-box in both directions — `tests/interop/protocols_singbox.py` (the pair
  description in `tests/interop/pair.py`) and benchlab `--mode compat`.
- An E2E scenario `tests/e2e/scenarios/<name>/` — `check.sh`, `ours.yaml`, `sing-box.json`;
  it must pass with `PROXY=sing-box` and `PROXY=ours` — see [E2E](../testing/e2e.md).
