English | [Русский](../../../../ru/usage/config/dns/upstreams/dot.md)

# `dot`

DNS over TLS. The kind is called `dot` because `tls` is the TLS settings block next to it.

The value is an address: `host` or `host:port`, port 853 by default (`dns.google`).

## Fields

| Field | Meaning |
|---|---|
| `via` | The outbound or group the queries go through. Without it, directly |
| `bootstrap` | What resolves the name of the server itself, see [`bootstrap`](../upstreams.md#bootstrap) |
| `tls` | TLS settings, the outbound [tls](../../../blocks/tls.md) block |
| `dial` | Socket parameters, the [dial](../../../blocks/dial.md) block (`interface`, `fwmark`, `connect_timeout`, …) |
| `skip_adblock` | `true` means [`adblock`](../../adblock.md#where-adblock-does-not-apply) does not filter queries to it; the field exists only if the module is in the build |

The common fields and `bootstrap` are in [DNS upstreams](../upstreams.md).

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
