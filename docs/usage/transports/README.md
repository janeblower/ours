English | [Русский](../../ru/usage/transports/README.md)

# Transports

A transport is a layer between the protocol and TCP/TLS: the protocol (VLESS, Trojan) writes its
stream not directly into TLS but inside WebSocket, gRPC, HTTP/2 or XHTTP. This lets it pass
through CDNs and reverse proxies that understand only HTTP.

The transport is set by the `transport` block inside the protocol block. The kind of transport is
the key inside the block; there is no `type` field (`transport: {type: ws}` gives
``unknown transport `type` ``).

```yaml
outbounds:
  proxy:
    trojan:
      server: cdn.example.com:443
      password: secret
      tls:
        sni: cdn.example.com
      transport:
        ws:
          path: /ws
route:
  final:
    outbound: proxy
```

| Transport | File | Compatibility | TLS needed |
|---|---|---|---|
| `ws` | [ws.md](ws.md) | sing-box, Xray, V2Ray | no |
| `grpc` | [grpc.md](grpc.md) | sing-box, Xray (gun) | no (without TLS, unencrypted HTTP/2) |
| `http` | [http.md](http.md) | sing-box (`http`), V2Ray `h2` | no (without TLS, HTTP/1.1) |
| `httpupgrade` | [httpupgrade.md](httpupgrade.md) | sing-box, Xray | no |
| `xhttp` | [xhttp.md](xhttp.md) | Xray (SplitHTTP/XHTTP); not in sing-box | no |

Only the [`vless`](../protocols/vless.md) and [`trojan`](../protocols/trojan.md) protocols take a
transport, on inbound and outbound. The sing-box `quic` transport is not supported.

## Common behavior

- TLS is set by the ordinary [`tls`](../blocks/tls.md) block next to `transport`. If `tls` has no
  `alpn`, the transport's ALPN is used: `h2` for `grpc` and `http`, `http/1.1` for `ws` and
  `httpupgrade`, and for `xhttp` according to the chosen HTTP version.
- VLESS `flow: xtls-rprx-vision` cannot be used with a transport (except with [VLESS Encryption](../protocols/vless.md#vless-encryption)):
  `flow: Vision over transports is not supported`.
- The transport's multiplexing (HTTP/2 sessions of gRPC/HTTP, `xmux` of XHTTP) is inside the
  transport; the [`mux`](../blocks/mux.md) block works on top of it independently.
- Durations are strings like `15s`, `1m`; headers (`headers`) are a mapping "name → string or list
  of strings".

## Client address behind a proxy

The `ws`, `httpupgrade`, `http`, `grpc` and `xhttp` servers report the client's address to the
inbound: the log, the [`source_ip_cidr`](../config/route/conditions.md) rules and the statistics see it. A
reverse proxy or a CDN in front of ours connects from its own address and names the client in
`X-Forwarded-For`; the server believes that header only from the peers listed in
`trusted_proxies` (addresses and prefixes), and from loopback when the list is empty. A list
replaces loopback: add `127.0.0.1` and `::1` to it if a local proxy is in front as well.

Each proxy appends the address it got the request from, so the server walks the header from the
right past trusted addresses and takes the first one that is not trusted; the leftmost address is
whatever the client sent and is not taken. An address that does not parse stops the walk at the
last one that did. Other headers (`Forwarded`, `X-Real-IP`, `CF-Connecting-IP`) are not read.

```yaml
inbounds:
  vless-cdn:
    vless:
      listen: 127.0.0.1:10002
      users:
        - uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      transport:
        ws:
          path: /ws
          trusted_proxies:
            - 173.245.48.0/20
            - 2400:cb00::/32
            - 127.0.0.1
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
```
