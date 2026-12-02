English | [Русский](../../../../ru/usage/config/dns/upstreams/mdns.md)

# `mdns`

Multicast DNS on the local network. The value is a settings block or empty.

## Fields

| Field | Meaning |
|---|---|
| `interface` | Interfaces for queries; all suitable ones by default |
| `skip_adblock` | `true` means [`adblock`](../../adblock.md#where-adblock-does-not-apply) does not filter queries to it; the field exists only if the module is in the build |

## Example

```yaml
dns:
  upstreams:
    lan:
      mdns:
        interface: [eth0]
  final:
    upstream: lan
```

Build key: `dns.mdns`, see [Build your own](../../../build.md).
