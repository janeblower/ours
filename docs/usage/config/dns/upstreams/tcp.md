English | [Русский](../../../../ru/usage/config/dns/upstreams/tcp.md)

# `tcp`

Plain DNS over TCP.

The value is an address: `host` or `host:port`, port 53 by default (`192.168.1.1`).

## Fields

The common fields (`via`, `bootstrap`, `dial`, `skip_adblock`) are in [DNS upstreams](../upstreams.md#fields-next-to-the-kind).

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
