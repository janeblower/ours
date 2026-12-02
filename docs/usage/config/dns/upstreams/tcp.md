English | [Русский](../../../../ru/usage/config/dns/upstreams/tcp.md)

# `tcp`

Plain DNS over TCP.

The value is an address: `host` or `host:port`, port 53 by default (`192.168.1.1`).

## Fields

| Field | Meaning |
|---|---|
| `via` | The outbound or group the queries go through. Without it, directly |
| `bootstrap` | What resolves the name of the server itself, see [`bootstrap`](../upstreams.md#bootstrap) |
| `dial` | Socket parameters, the [dial](../../../blocks/dial.md) block (`interface`, `fwmark`, `connect_timeout`, …) |
| `skip_adblock` | `true` means [`adblock`](../../adblock.md#where-adblock-does-not-apply) does not filter queries to it; the field exists only if the module is in the build |

The common fields and `bootstrap` are in [DNS upstreams](../upstreams.md).

## Example

```yaml
dns:
  upstreams:
    main:
      tcp: 192.168.1.1
  final:
    upstream: main
```

Build key: `dns.tcp`, see [Build your own](../../../build.md).
