English | [Русский](../../../../ru/usage/config/dns/upstreams/dot.md)

# `dot`

DNS over TLS.

The value is an address: `host` or `host:port`, port 853 by default (`dns.google`).

## Fields

The common fields (`via`, `bootstrap`, `tls`, `dial`, `skip_adblock`) are in [DNS upstreams](../upstreams.md#fields-next-to-the-kind).

## Example

```yaml
dns:
  upstreams:
    router:
      udp: 192.168.1.1
    main:
      dot: dns.google
      bootstrap: router
  final:
    upstream: main
```

Build key: `dns.tls`, see [Build your own](../../../build.md).
