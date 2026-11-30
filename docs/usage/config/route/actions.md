English | [Русский](../../../ru/usage/config/route/actions.md)

# Rule actions

## `to` — final actions

After `to` the rules are no longer checked.

| Entry | What happens |
|---|---|
| `to: {outbound: <name>}` | The connection goes to an outbound |
| `to: {group: <name>}` | The connection goes to a group, and the group chooses a member |
| `to: block` | Refusal: a TCP connection is reset (RST), a UDP flow is closed |
| `to: {block: drop}` | A "silent" refusal: a TCP connection is closed without RST, a UDP flow is closed |
| `to: {block: default}` | The same as `to: block` |
| `to: hijack-dns` | The built-in DNS serves the connection: the queries in it are answered by [`dns.rules`](../dns/rules.md) |
| `to: bypass` | Past the process: `auto_nft` does not intercept such a destination, the kernel routes it |

```yaml
- match:
    domain_suffix: ads.example.org
  to: block
- match:
    port: 25
  to:
    block: drop
- match:
    domain_suffix: example.org
  to:
    outbound: proxy
```

A name without a kind (`to: proxy`) is an error: the kind is written explicitly, `outbound:` or
`group:`.

For a connection that has already reached the process, `block` resets TCP (RST), and
`block: drop` closes it without RST. In DNS with `auto_nft` the difference is this: for a domain
all of whose paths lead to a refusal, with `block` the client gets a REFUSED answer, with
`block: drop` no answer.

`block: reply` is accepted, but is not supported for TCP and UDP: TCP is reset (RST), the UDP flow
is closed, and an error is written to the log.

`to: bypass` makes sense together with `auto_nft` on a `tproxy` inbound: destinations for which all
paths by the rules lead to `bypass` or to a plain `direct` are not brought into the process. If
such a connection still reaches the process, the rule with `bypass` is skipped and the check goes
on. With `final: bypass` such a connection goes directly: the loader adds a plain `direct` outbound
named `bypass` for it.

## `do` — intermediate actions

After `do` the check continues from the next rule.

### Sniffing: `sniff`

Reads the start of the connection and determines the protocol, the domain (SNI for TLS and QUIC,
`Host` for HTTP) and the client. After that the `protocol` and `client` conditions and the domain
conditions for connections to an IP address start working. The destination address does not
change: the connection goes where it was going.

```yaml
- do: sniff
- match:
    network: udp
  do:
    sniff:
      protocols: [tls, http, quic]
      timeout: 300ms
```

| Field | Meaning | Default |
|---|---|---|
| `protocols` | Which protocols to recognize: `tls`, `http`, `quic`, `dns`, `stun`, `bittorrent`, `dtls`, `ssh`, `rdp`, `ntp` | all |
| `timeout` | How long to wait for the first data | `300ms` |

`dns` recognizes DNS queries both in TCP and in UDP.

Sniffing is skipped on ports where the server speaks first (SMTP, for example), and for a
connection that has already been sniffed.

### Resolving: `resolve`

Resolves the destination domain with the built-in DNS, so that the next rules with `ip_cidr` and
`ip_is_private` see the IP address.

```yaml
- do: resolve
- match:
    ip_cidr: 10.0.0.0/8
  to:
    outbound: direct
```

| Field | Meaning |
|---|---|
| `strategy` | `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only` |
| `cache` | `false` — do not take the answer from the cache; `{optimistic: false}` — do not answer with stale cache records |
| `rewrite_ttl` | Replace the answer's TTL |
| `timeout` | The query timeout |
| `client_subnet` | The subnet for EDNS Client Subnet |

The upstream is not given here (a `server` field is an error): [`dns.rules`](../dns/rules.md)
choose it by the `outbound` condition.

### Connection parameters: `options`

Sets the parameters with which the connection will be established once it gets a route.

```yaml
- match:
    network: udp
    port: 443
  do:
    options:
      udp:
        timeout: 30s
```

| Field | Meaning |
|---|---|
| `override` | Connect to this `host:port` instead of the original one; `":53"` replaces only the port |
| `interfaces` | Through which networks to connect: a block `{strategy, type, fallback}`, like [`dial.interfaces`](../../blocks/dial.md#interfaces) |
| `fallback_delay` | The pause before the fallback, a duration (`300ms`) |
| `udp` | UDP of the connection: `timeout` — the idle time of a flow before it is closed; `connect` — a connected UDP socket; `disable_domain_unmapping` — do not substitute the domain back for the address in answers |
| `tls` | `fragment: {packet, record, fallback_delay}` and `spoof: {sni, method}`, as in the outbound [`tls`](../../blocks/tls.md) block |
| `reload` | The reload policy for such connections: `reroute_changed`, `keep`, `close`, see [`reload`](../reload.md) |

The sing-box names (`override_address`, `udp_timeout`, `network_strategy`, `tls_fragment`, …) are
an error with a hint of where the field moved: `` `udp_timeout` is `udp.timeout` ``.

An empty `options` is an error. Several `do: options` in a row complement each other, and the last
value of a field wins.

`tls.fragment` and `tls.spoof` are accepted by the parser, but a configuration with them does not
load: they are not implemented yet (`tls.fragment: not implemented yet`).

To make the parameters apply to one route only, put `do: options` immediately before the `to` rule
with the same `match`, see [Rules](rules.md#do-options-before-to).
