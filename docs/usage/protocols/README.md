English | [Русский](../../ru/usage/protocols/README.md)

# Protocols

An inbound accepts connections, an outbound sends them. The protocol is the key of the block inside
an inbound/outbound; the `type` field is not written; next to it are the
[shared blocks](../blocks/README.md) (`tls`, `transport`, `dial`, `mux`, `reload`). How the
`inbounds` and `outbounds` sections, groups and routing work is in the
[configuration](../config/README.md).

```yaml
inbounds:
  local:              # the inbound's name (tag)
    mixed:            # the protocol
      listen: 127.0.0.1:1080
outbounds:
  proxy:              # the outbound's name
    shadowsocks:      # the protocol
      server: ss.example.com:8388
      method: 2022-blake3-aes-128-gcm
      password: 8JCsPssfgS8tiRwiMlhARg==
route:
  final:
    outbound: proxy
```

Addresses are written as one string: `listen: host:port` for an inbound, `server: host:port` for
an outbound (`[2001:db8::1]:443` for IPv6). Separate `listen_port`/`server_port` fields are an
error.

## List

| Protocol | inbound | outbound | Description |
|---|---|---|---|
| [`anytls`](anytls.md) | yes | yes | AnyTLS: TLS with padding against length analysis |
| [`block`](block.md) | — | — | Refusing a connection: the route action `to: block`, not an outbound |
| [`direct`](direct.md) | yes | yes | A direct connection / an inbound with a fixed destination address |
| [`http`](http.md) | yes | yes | HTTP proxy (`CONNECT` and plain requests) |
| [`mixed`](mixed.md) | yes | — | HTTP and SOCKS on one port |
| [`hysteria`](hysteria.md) | yes | yes | Hysteria v1 over QUIC |
| [`hysteria2`](hysteria2.md) | yes | yes | Hysteria 2 over QUIC |
| [`mtproto`](mtproto.md) | yes | — | The Telegram proxy (MTProxy) behind fake TLS |
| [`shadowsocks`](shadowsocks.md) | yes | yes | Shadowsocks AEAD and 2022 |
| [`shadowtls`](shadowtls.md) | yes | yes | ShadowTLS v1–v3: a handshake with a real site |
| [`socks`](socks.md) | yes | yes | SOCKS4/4a/5 |
| [`redirect`](redirect.md) | yes | — | Linux transparent proxy for TCP via `redirect`/`SO_ORIGINAL_DST` |
| [`tproxy`](tproxy.md) | yes | — | Linux TPROXY transparent proxy, `auto_nft` |
| [`tun`](tun.md) | yes | — | A TUN device with `auto_route` and `auto_redirect` |
| [`trojan`](trojan.md) | yes | yes | Trojan over TLS |
| [`tuic`](tuic.md) | yes | yes | TUIC v5 over QUIC |
| [`vless`](vless.md) | yes | yes | VLESS: Vision, REALITY, XUDP, mux, VLESS Encryption |
| [`wireguard`](wireguard.md) | endpoint | endpoint | WireGuard: the `endpoints` section, both inbound and outbound |

There are no `vmess`, `naive`, `ssh`, `tor` or `selector`/`urltest` protocols (for choosing there
are [groups](../config/README.md)).

## Common to all

- An inbound's address `listen: host:port` is in the protocol block; socket settings (`interface`,
  `fwmark`, `tcp`, `udp`) are the `listener` block, [listen.md](../blocks/listen.md).
- An outbound's dial parameters are the [`dial`](../blocks/dial.md) block.
- `network` (for the protocols that have it) is `tcp`, `udp` or a list; both by default.
- The `users` field of inbounds: each user may have a `name`, which labels the log and the
  statistics; without a `name` the user is denoted by a number.
- Deprecated sing-box fields (`sniff`, `domain_strategy` on inbounds, see
  [listen.md](../blocks/listen.md); `override_*` on the `direct` outbound) are rejected at load
  time.
