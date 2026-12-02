English | [Русский](../../../../ru/usage/config/dns/upstreams/https.md)

# `https`

DNS over HTTPS.

The value is an address: `host` or `host:port`, port 443 by default (`1.1.1.1`).

## Fields

| Field | Meaning |
|---|---|
| `via` | The outbound or group the queries go through. Without it, directly |
| `bootstrap` | What resolves the name of the server itself, see [`bootstrap`](../upstreams.md#bootstrap) |
| `tls` | TLS settings, the outbound [tls](../../../blocks/tls.md) block |
| `dial` | Socket parameters, the [dial](../../../blocks/dial.md) block (`interface`, `fwmark`, `connect_timeout`, …) |
| `path` | The request path; `/dns-query` by default |
| `method` | `POST` (default) or `GET` |
| `headers` | Additional headers |
| `skip_adblock` | `true` means [`adblock`](../../adblock.md#where-adblock-does-not-apply) does not filter queries to it; the field exists only if the module is in the build |

The common fields and `bootstrap` are in [DNS upstreams](../upstreams.md).

## Example

```yaml
dns:
  upstreams:
    main:
      https: 1.1.1.1
      tls:
        sni: cloudflare-dns.com
  final:
    upstream: main
```

Build key: `dns.https`, see [Build your own](../../../build.md).
