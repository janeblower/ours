English | [Русский](../../ru/architecture/config/nesting.md)

# Nesting and shared blocks

The rules of form by which every key of the native config is written. A new field is checked against them
before it gets into the decoder and the schema.

## A dependent field goes one level down

If a field makes sense only together with a neighbour, it is written inside it, not next to it with a prefix:

| Instead of (sing-box, Xray) | Ours |
|---|---|
| `tls` next to `vless` | `vless: {…, tls: {…}}` — not every protocol takes `tls` |
| `update`, `via` next to `remote` | `remote: {url, update, via}` — only a download has them |
| `kernel_tx`, `kernel_rx` | `ktls: {tx, rx}` |
| `server_ports`, `hop_interval` | `hop: {ports, interval}` |
| `udp_relay_mode` + `udp_over_stream` | `relay: native \| quic \| stream` — mutually exclusive ones become one field |
| `sc_max_each_post_bytes`, … | `posts: {max_bytes, …}` |

The reference's flat name is not accepted: the error says where the field has moved
(`` `kernel_tx` is `ktls.tx` ``). This way every field has one spelling. The option types of the shared
blocks (`tls`, `dial`, `listener`, `route.dial`) have the native names and nesting themselves, so these
blocks are decoded as written; the hints are tables of the flat names alone.

## The kind is a key

Where a block selects a variant, the variant is the block's key, without a `type` field: `transport: {ws: …}`,
`obfs: {salamander: {password}}`, `mux: {smux: …}`. A `type` field inside is an error
(`` the kind is the key, no `type` ``). Parsing — `config::unkind`, `variant_block`.

## Shared blocks depend on the side, but not on the protocol

A shared block (`tls`, `transport`, `mux`, `dial`, `listener`, `tcp`, `udp`, `quic`, `reload`) has
one form in all protocols that take it. It may differ only by side:

| Block | Inbound | Outbound | Rule (`do: options`) |
|---|---|---|---|
| `tls` | `client_auth`, the server certificate | `client`, `utls`, `spoof`, `fragment` | `fragment`, `spoof` |
| `udp` | `timeout`, `fragment` | `fragment` | `timeout`, `connect`, `disable_domain_unmapping` |
| `tcp` | `fast_open`, `multi_path`, `keep_alive` | the same | — |
| `quic` | the same in `hysteria`, `hysteria2`, `tuic` | the same | — |

A protocol module decides only whether it takes the block as a whole (`Provide::Blocks`, `decoders.takes`);
it does not change the block's form. Where a field's meaning is the same, the name is the same on all sides
(`udp.timeout` on an inbound and in a rule).

What only one protocol has is written in its own block under its own name, not inside a shared
block: `nat` in `tproxy`, `relay` in `tuic`, `udp_over_tcp` in `socks` and `shadowsocks`, `fallback`
in `trojan`, `handshake` in `shadowtls`.

## Where shared blocks live

- Inside the protocol block — blocks that not every protocol takes: `tls`, `transport`, `mux`,
  `quic`. The loader takes out the first three (`PROTOCOL_BLOCKS` in `entity.rs`); `quic` is a member of
  the protocol's options type (`QUICOptions`), whose decoder refuses its flat names beside it
  (`nested(…, "quic", QUIC)`).
- Next to the protocol, at the entity level — socket and lifecycle blocks: `dial` on an outbound,
  `listener` on an inbound, `reload`. The address stays in the protocol: `server` on an outbound,
  `listen` on an inbound.
- `tcp` and `udp` — inside `dial` and `listener`.

## Default values

A dial setting can be given at three levels; the one closest to the outbound wins:

1. the outbound's own `dial`;
2. `outbounds.defaults.dial` — a template for outbounds, merged field by field;
3. `route.dial` — for all of the kernel's sockets, including DNS upstreams and rule-set downloads.

The merge rules of `outbounds.defaults` — [entities](entities.md#outboundsdefaults).

## Code

- `ours_config` (`crates/config`): `ungroup` (a protocol's block → flat option names, refusing flat
  names), `unkind`, `override_address`, `cache`, the tables `INTERFACES` (rule options) and `QUIC`;
  `dial_members`, `listener_block`, `route_dial` and `flat` refuse sing-box's flat names of the shared
  blocks (`DIAL_FLAT` and the like in `blocks.rs`).
- `ours_config::options`: the shared blocks' types — `Tcp`, `KeepAlive`, `Interfaces`, `Bind`,
  `Listener`, `RouteDial`; `ours_tls_options`: `Fragment`, `Ktls`, `Spoof`, `ClientCertificate`,
  `ClientAuth`.
- `ours_config::schema`: `grouped`, `kinded`, `replaced`, `dial`, `listener_block`, `tcp`,
  `route_dial`, `cache` — the same form in JSON Schema, from those types.
- `crates/native-config/src/entity.rs`: `split_entity` (blocks inside the protocol), `listener`
  (an inbound's `listener` block).
