English | [Русский](../../ru/architecture/modules/socks.md)

# `socks`

SOCKS4, SOCKS4a and SOCKS5: an inbound (one TCP port, CONNECT and UDP ASSOCIATE) and an outbound client over
TCP and UDP, like sing-box 1.14.4's `protocol/socks` on top of `sing/protocol/socks`. The inbound and the
wire formats are `ours_proto::socks` (the `socks-server` feature of `ours-proto`), shared with the
[`mixed`](mixed.md) inbound.

| | |
|---|---|
| Crate | `ours-mod-socks`, `modules/protocols/socks` |
| Binary features | `socks-inbound`, `socks-outbound` (`socks` enables both) |
| Crate features | none |

## `requires`

`dial` — the outbound connects to the SOCKS server through a `Dialer`.

## `provides`

- `Provide::Blocks { section: "outbounds", key: "socks", blocks: ["dial"] }` — SOCKS has no TLS.
- `Provide::Inbound`/`Provide::Outbound { key: "socks" }`, the schemas `inbounds.socks`,
  `outbounds.socks`.

Syntax: [`socks`](../../usage/protocols/socks.md).

## Dependencies

`ours-proto` (`socks-server`), `ours-uot`, `ours-api`, `ours-codec`.

## Design

- `src/lib.rs` — `MODULE`; the inbound is `ours_proto::socks::build`.
- `src/outbound.rs` — the client for all versions (`ClientConn`).

The server and the wire formats, in `crates/proto/src/socks/`:

- `inbound.rs` — `SocksInbound`: the version by the first byte, authentication, CONNECT,
  UDP ASSOCIATE; `SocksStream` implements `Splice`. `Accepted` serves SOCKS on a connection
  that another inbound accepted and whose beginning it has already read: this is how the SOCKS side of
  [`mixed`](mixed.md) works.
- `associate.rs` — UDP ASSOCIATE frames and the connection over which the session's datagrams go
  (`Associate`, `RoutedAssociate`).
- `socks4.rs`, `socks5.rs` — reading and writing as in sing-box, including the reply codes.
- `wire.rs` — reading a message as its bytes arrive (`Reader`, `Wire`); the SOCKS5 address
  itself is `ours_api::Destination` in the `SOCKS5` variant of `ours-wire`, the SOCKS4a host its
  `text::host`.
- `options.rs` — `SocksInboundOptions`.

## Reload

Users are an `ArcSwap<Users>`, and `hot_changed` replaces them. The decoder
`ours_config::listener_with_users` moves `users` out of the block's cold form, so changing them does not
rebuild the inbound (as in [`http`](http.md#reload)).

## Limitations

The inbound's `detour`, `netns` and `domain_resolver` are rejected at build time.

## Tests

`modules/protocols/socks/tests/`: `socks.rs` (all versions, CONNECT and ASSOCIATE, our outbound
against servers and a recording mock), `associate_isolation.rs`, `detour.rs`; unit tests in
`socks4.rs`, `socks5.rs`, `associate.rs`. Changing users without a rebuild —
`app/ours/tests/users.rs`.
