English | [Русский](../../../ru/usage/config/dns/upstreams.md)

# DNS upstreams

`dns.upstreams` is a mapping "name → upstream". The kind of an upstream is the key, exactly one:

| Key | What it is | The key's value |
|---|---|---|
| `udp` | DNS over UDP | the server address, port 53 by default |
| `tcp` | DNS over TCP | an address, port 53 |
| `dot` | DNS over TLS | an address, port 853 |
| `https` | DNS over HTTPS | an address, port 443 |
| `quic` | DNS over QUIC | an address, port 853 |
| `h3` | DNS over HTTP/3 | an address, port 443 |
| `local` | The system resolver: `/etc/hosts`, then the servers of `/etc/resolv.conf` | a settings block or empty |
| `hosts` | Answers from hosts files and a list in the configuration | a settings block |
| `mdns` | Multicast DNS on the local network | a settings block or empty |

An address is `host` or `host:port`: `1.1.1.1`, `[2606:4700:4700::1111]:53`, `dns.google`.
DNS over TLS is called `dot` because `tls` is the TLS settings block next to it.

```yaml
dns:
  upstreams:
    router:
      udp: 192.168.1.1
    cloudflare:
      https: 1.1.1.1
      tls:
        sni: cloudflare-dns.com
    google:
      dot: dns.google
      bootstrap: router
    system:
      local:
    lan-hosts:
      hosts:
        predefined:
          nas.lan: [192.168.1.10]
          printer.lan: 192.168.1.20
  final:
    upstream: cloudflare
```

## Fields next to the kind

| Field | For | Meaning |
|---|---|---|
| `via` | all network ones | The outbound or group the queries go through. Without it, directly |
| `bootstrap` | those given by name | What resolves the name of the server itself, see below |
| `tls` | `dot`, `https`, `quic`, `h3` | TLS settings, the outbound [tls](../../blocks/tls.md) block |
| `dial` | network ones | Socket parameters, the [dial](../../blocks/dial.md) block (`interface`, `fwmark`, `connect_timeout`, …) |
| `path` | `https`, `h3` | The request path; `/dns-query` by default |
| `method` | `https`, `h3` | `POST` (default) or `GET` |
| `headers` | `https`, `h3` | Additional headers |
| `skip_adblock` | all | `true` means [`adblock`](../adblock.md#where-adblock-does-not-apply) does not filter queries to it; the field exists only if the module is in the build |

`via` is how the query itself is delivered, not a setting of an outbound: an upstream with
`via: proxy` asks the server through `proxy`.

### `local`

| Field | Meaning |
|---|---|
| `prefer_go` | Accepted for compatibility; does not change behavior, `check` warns |
| `neighbor_domain` | Suffixes like `.lan`: names of clients from DHCP leases (`route.dhcp_lease_files`) in these zones are answered with their addresses. A value without a leading dot is an error |

`local` passes queries for link-local zones (`.local`) to mDNS.

### `hosts`

| Field | Meaning |
|---|---|
| `path` | Hosts files; reread when they change. `/etc/hosts` by default |
| `predefined` | A mapping "domain → an address or a list of addresses" |

### `mdns`

| Field | Meaning |
|---|---|
| `interface` | Interfaces for queries; all suitable ones by default |

## `bootstrap`

An upstream given by name (`https: dns.google`) has to learn the address of its server somehow.
The bootstrap upstream does this, directly, without `dns.rules`:

```yaml
dns:
  upstreams:
    router:
      udp: 192.168.1.1
    google:
      https: dns.google
    adguard:
      quic: dns.adguard-dns.com
      bootstrap:
        upstream: router
        strategy: ipv4_only
  bootstrap: router
  final:
    upstream: google
```

- `dns.bootstrap` applies to all upstreams given by name; an upstream's own `bootstrap` field
  replaces it.
- The value is the name of an upstream or an `upstream:` block with query parameters: `strategy`,
  `timeout`, `cache` (`false` or `{optimistic: false}`), `rewrite_ttl`, `client_subnet`.
- The bootstrap upstream itself must be given by IP address or be `local`: there are no chains or
  loops.
- An upstream given by name without a bootstrap is a load error.

## Unsupported kinds

`dhcp`, `resolved`, `tailscale` and other sing-box kinds are an error: only the ones listed above
are allowed.
