English | [Русский](../../ru/architecture/modules/transport-http.md)

# `transport-http`

The V2Ray HTTP transport: HTTP/1.1 camouflage, HTTP/1.1 tunnels and multiplexed HTTP/2 bodies.
A registration only: its HTTP/2 layer (the connection, flow control, keepalive, gRPC-lite framing)
lives in `ours-proto` under the `h2` feature (`crates/proto/src/h2/`) and is shared with
[`transport-grpc`](transport-grpc.md) and [`transport-xhttp`](transport-xhttp.md).

| | |
|---|---|
| Crate | `ours-mod-transport-http`, `modules/transports/http` |
| Binary feature | `transport-http` |
| Crate features | none |

## `requires`

`transport` — extends its point.

## `provides`

- `Provide::Block { block: "transport", key: "http" }`.
- `Provide::Schema { name: "transport.http" }` — the fields of `V2RayHTTPOptions`.

Syntax: [HTTP](../../usage/transports/http.md).

## Dependencies

`ours-transport-api`, `ours-proto` (feature `h2`), `ours-config`, `ours-api`.

## Design

- `src/lib.rs` — `KIND` and `MODULE`; the rest is in `ours-proto`, `src/h2/mod.rs`: `Config` (the block), `Options` (the checked parameters; `Options::grpc` — the form of
  a gRPC-lite request on the same HTTP/2 layer), `Client` (reusable HTTP/2 sessions, laid out as
  `SessionMode` says, or transparent HTTP/1.1. A session is driven by one task, and its
  streams together with its TLS are bound by one core at both ends. `PerShard`, the default, keeps one
  session per shard (the key is the shard's OS thread), and a shard's streams do not move between OS threads;
  `Shared` — one per outbound; `PerStream` does not share a busy session, and a session beyond the first one
  is held only by its own streams and is closed with a GOAWAY together with the last of them. `SessionMode::resolve`
  translates the deprecated `session_per_shard`/`share_session`), `Server` (HTTP/1.1 and HTTP/2 with prior knowledge),
  `H2Io` (the server's connection as HTTP/2 reads it).
- `src/h2/tunnel.rs` (`ours-proto`) — an HTTP/2 stream as a duplex byte stream (raw or as gRPC-lite
  messages); writes are handed to the connection in pooled buffers as they are, reading gives out what the
  connection received; `Tunnel` implements `Splice`.
- `src/h2/grpc.rs` (`ours-proto`) — gRPC-lite framing: every message is protobuf field 1 of type bytes.
- `src/h2/keepalive.rs` (`ours-proto`) — an HTTP/2 ping when reading is idle; the connection keeps being polled while it
  waits for the pong.

## Tests

`modules/transports/http/tests/transport.rs`; unit tests in `crates/proto/src/h2/grpc.rs`.
