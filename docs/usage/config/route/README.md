English | [Русский](../../../ru/usage/config/route/README.md)

# `route` — routing

The section decides where each connection accepted by an inbound goes: to which outbound or group,
whether to refuse it, or whether to hand it to the built-in DNS.

```yaml
groups:
  main:
    members: [proxy-de, direct]

rule_sets:
  ads:
    remote: https://example.org/ads.srs

route:
  rules:
    - do: sniff
    - match:
        protocol: dns
      to: hijack-dns
    - match:
        rule_set: ads
      to: block
    - match:
        domain_suffix: [lan, local]
      to:
        outbound: direct
  final:
    group: main
```

Order of processing: the rules are checked from top to bottom; a rule with `do` performs an
intermediate action and the check goes on, a rule with `to` ends the route. If no `to` matched,
`final` applies.

- [Rules](rules.md) — how a rule is built: `match`, `do`, `to`, the logic `any`, `all`, `not`.
- [Conditions](conditions.md) — everything that can be written in `match`.
- [Actions](actions.md) — `to` and `do`: outbounds, refusal, sniffing, resolving, connection
  parameters.
- [Rule-sets](../rule-sets.md) — sets of conditions that `rule_set` refers to.

## `final`

A required field: what to do with a connection that no rule ended. It takes the same values as a
rule's `to`:

| `final` | Meaning |
|---|---|
| `outbound: <name>` | To an outbound |
| `group: <name>` | To a group |
| `block` | Refuse |
| `block: drop` / `block: reply` | Refuse in the given way |
| `hijack-dns` | Answer with the built-in DNS |
| `bypass` | Past the proxy; what reaches the process goes directly |

The outbound or group from `final` is also the default outbound: everything that connects without
a route goes through it, for example downloading rule-sets without `via`. `final: block` refuses
such connections too. For `final: bypass` the loader adds a plain `direct` outbound named `bypass`
(`bypass-1`, … if the name is taken) and makes it the default outbound. The other values work as a
last rule without conditions.

## Other fields

| Field | Meaning |
|---|---|
| `find_process` | Determine the owning process of every connection, even if no rule needs it (visible in the dashboard). The `process_*`, `package_*`, `user` conditions look up the process without this flag too |
| `find_neighbor` | The same for the source's MAC address and host name (the neighbor table and DHCP leases), which the `source_mac_address` and `source_hostname` conditions need |
| `dhcp_lease_files` | DHCP lease files for `find_neighbor` and for the `local` upstream with `neighbor_domain`; the known dnsmasq/odhcpd paths by default |
| `auto_detect_interface` | Watch the default interface and bind outgoing sockets to it |
| `tcp_half_close_timeout` | A duration, `60s` by default. When one side of a TCP connection has finished sending (FIN), the other direction keeps being forwarded, but the connection is closed if nothing goes over it for longer than this. Long silent answers to a half-closed request (`ssh host cmd < /dev/null`) need a larger value, for example `1h` |
| `dial` | How all sockets of the kernel dial by default — outbounds, DNS upstreams, rule-set downloads: `interface`, `fwmark` (for sockets without a mark of their own), `interfaces` — a block `{strategy, type, fallback}` like [`dial.interfaces`](../../blocks/dial.md#interfaces), and the strategy requires `auto_detect_interface` or `dial.interface`; `fallback_delay`; `tcp` — a block `{congestion}`, the congestion control algorithm for sockets without their own ([`dial.tcp.congestion`](../../blocks/dial.md#tcpcongestion)). Priority: the outbound's own `dial`, then [`outbounds.defaults.dial`](../outbounds.md), then `route.dial` |
| `default_http_client` | The name of a client from [`http_clients`](../http-clients.md) through which rule-sets without a client of their own are downloaded |
| `override_android_vpn` | Accepted for compatibility; has no effect on Linux, `check` warns |

```yaml
route:
  final:
    outbound: direct
  auto_detect_interface: true
  dial:
    fwmark: 0xff
  find_process: true
```

## What `route` does not have

| sing-box field | What instead |
|---|---|
| `rule_set` | The top-level section [`rule_sets`](../rule-sets.md) |
| `default_domain_resolver` | A `dns.rules` rule with `match: {outbound: "*"}`, see [Resolvers for outbounds](../dns/rules.md#resolvers-for-outbounds) |
| `geoip`, `geosite` | There is no built-in database; the `geoip`/`geosite` conditions refer to rule-sets, including ones from `geosite.dat`/`geoip.dat` ([the `dat` format](../rule-sets.md#v2rayxray-databases-dat)) |

Such fields are a load error with a hint.

## Checking a route

`ours explain` shows which rules would match for a given connection
([Command line](../../cli.md#explain)); in the dashboard the same is the route check.
