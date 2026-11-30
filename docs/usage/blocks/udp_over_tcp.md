English | [Русский](../../ru/usage/blocks/udp_over_tcp.md)

# `udp_over_tcp`

sing-box UDP-over-TCP (UoT): UDP packets travel inside a TCP connection to the server, through the
special destination address `sp.v2.udp-over-tcp.arpa`. It is needed when the server or the path to
it does not let UDP through. The server must understand UoT (sing-box, ours).

The field is written in the protocol block of an outbound. It works for
[`socks`](../protocols/socks.md) and [`shadowsocks`](../protocols/shadowsocks.md). For
`shadowsocks` with UoT the `mux` block has no effect, as in sing-box.

The presence of the field enables UoT: `udp_over_tcp: {}` is version 2; `enabled` is not
written. `udp_over_tcp: true` works too.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `version` | `1` or `2` | `2` | The UoT protocol version; versions above 2 are an error |

The incoming side of UoT is understood by the [`socks`](../protocols/socks.md),
[`mixed`](../protocols/mixed.md) and [`shadowsocks`](../protocols/shadowsocks.md) inbounds: a
connection to `sp.v2.udp-over-tcp.arpa` (or `sp.udp-over-tcp.arpa` for version 1) becomes a UDP
session.

## Example

```yaml
outbounds:
  socks-uot:
    socks:
      server: 192.0.2.10:1080
      udp_over_tcp:
        version: 2
route:
  final:
    outbound: socks-uot
```
