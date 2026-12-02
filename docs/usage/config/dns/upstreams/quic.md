English | [Русский](../../../../ru/usage/config/dns/upstreams/quic.md)

# `quic`

DNS over QUIC.

The value is an address: `host` or `host:port`, port 853 by default (`dns.adguard-dns.com`).

## Fields

The common fields (`via`, `bootstrap`, `tls`, `dial`, `skip_adblock`) are in [DNS upstreams](../upstreams.md#fields-next-to-the-kind).

## Example

```yaml
dns:
  upstreams:
    router:
      udp: 192.168.1.1
    main:
      quic: dns.adguard-dns.com
      bootstrap: router
  final:
    upstream: main
```

Build key: `dns.quic`, see [Build your own](../../../build.md).
