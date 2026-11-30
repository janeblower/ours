English | [Русский](../../ru/usage/blocks/README.md)

# Shared blocks

An inbound or outbound is written as an object with **one protocol block** and, next to it,
general-purpose blocks. The kind of a block is its key; the `type` and `enabled` fields are not
written: the presence of a block enables it.

```yaml
outbounds:
  proxy:
    vless:                 # the protocol block, exactly one
      server: de.example.com:443
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      tls:                   # a shared block
        sni: de.example.com
      transport:             # a shared block, the kind is a key inside
        ws:
          path: /ws
    dial:                  # outbound only
      interface: eth0
route:
  final:
    outbound: proxy
```

| Block | Where | What it sets |
|---|---|---|
| [`tls`](tls.md) | inbound, outbound | TLS: certificates, SNI, ALPN, uTLS, fragmentation, kTLS |
| [`tls.reality`](reality.md) | inbound, outbound | REALITY over TLS 1.3 |
| [`transport`](../transports/README.md) | inbound, outbound | The V2Ray/Xray transport: `ws`, `grpc`, `http`, `httpupgrade`, `xhttp` |
| [`dial`](dial.md) | outbound | How the outbound opens a connection: interface, fwmark, `detour`, timeouts, `tcp`, `udp` |
| [`listener`](listen.md) | inbound | The listening socket: interface, fwmark, `tcp`, `udp` |
| [`mux`](mux.md) | inbound, outbound (VLESS) | sing-mux multiplexing: `h2mux`, `smux`, `yamux` |
| [`reload`](reload.md) | inbound, outbound, group | What a configuration reload does to live connections |

Shared blocks inside the protocol block are of the same kind for every protocol that takes them:

| Block | Where | What it sets |
|---|---|---|
| [`quic`](quic.md) | `hysteria`, `hysteria2`, `tuic` | Receive windows, keep-alive, idle timeout, MTU |
| [`udp_over_tcp`](udp_over_tcp.md) | outbound `socks`, `shadowsocks` | UDP inside a TCP connection (UoT) |

Shared blocks are the same for all protocols and differ only by side (inbound, outbound, rule):
the server's and the client's `tls` differ, but trojan and vless on the same side have the same
one. What only one protocol has is written in its block under its own name.

## Which protocol takes which blocks

A block the protocol does not take is a load error (`outbound `x`: `socks` takes no `tls`
block`).

| Protocol | inbound | outbound |
|---|---|---|
| `anytls` | `tls` | `tls`, `dial` |
| `direct` | — | `dial` |
| `http` | `tls` | `tls`, `dial` |
| `mixed` | `tls` | — |
| `hysteria`, `hysteria2`, `tuic` | `tls` | `tls`, `dial` |
| `shadowsocks` | — | `dial` |
| `shadowtls` | — | `tls`, `dial` |
| `socks` | — | `dial` |
| `tproxy` | — | — |
| `trojan` | `tls`, `transport` | `tls`, `transport`, `dial` |
| `vless` | `tls`, `transport`, `mux` | `tls`, `transport`, `mux`, `dial` |

Every inbound and outbound takes `reload`.

## What cannot be written where

- An inbound has no `dial` block: the parameters of the listening socket are the
  [`listener`](listen.md) block.
- The protocol block of an outbound cannot contain `dial` fields (`interface`, `fwmark`,
  `detour`…), nor `tls`, `transport`, `multiplex`: each field lives in its own block, and the
  loader says which one (`` `detour` belongs in the `dial` block ``).
- `outbounds.defaults` is a reserved name: all outbounds inherit its blocks. More in
  [dial.md](dial.md#outboundsdefaults).

The description of the modules for developers is in `../../architecture/modules/`.
