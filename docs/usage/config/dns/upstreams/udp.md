English | [Русский](../../../../ru/usage/config/dns/upstreams/udp.md)

# `udp`

Plain DNS over UDP.

The value is an address: `host` or `host:port`, port 53 by default (`192.168.1.1`).

## Fields

The common fields (`via`, `bootstrap`, `dial`, `skip_adblock`) are in [DNS upstreams](../upstreams.md#fields-next-to-the-kind).

## Example

```yaml
dns:
  upstreams:
    main:
      udp: 192.168.1.1
  final:
    upstream: main
```

Build key: `dns.udp`, see [Build your own](../../../build.md).
