English | [Русский](../../ru/usage/protocols/tun.md)

# `tun` (inbound only)

A Linux TUN device: everything the system routes into it reaches the rules as ordinary
connections. With `auto_route` the process sets up routes and `ip rule` by itself, and with
`auto_redirect` also an nftables table that steers TCP past the device straight to a local socket.
Compatible with sing-box 1.14 `tun` on Linux: the same fields, the same table, rule and mark
numbers.

It needs `CAP_NET_ADMIN`; `auto_redirect` needs nftables in the kernel (`nf_tables`, `nft_redir`,
`nft_nat`, `nft_reject_inet`). The `ip` and `nft` binaries are not run: everything is written over
netlink.

## Fields

| Field | Type | Default | Meaning |
|---|---|---|---|
| `interface_name` | string | `tunN`, N one more than the largest | The device name |
| `address` | list of prefixes | required | The device's addresses, IPv4 and/or IPv6, for example `172.19.0.1/30` |
| `mtu` | number | `65535` | The device's MTU |
| `auto_route` | bool | `false` | A default route through the device: the `iproute2_table_index` table and rules |
| `strict_route` | bool | `false` | A family without an address is unreachable; with `auto_redirect`, the same for redirection |
| `route_address` | list of prefixes | the whole address range | What to route into the device instead of the default route |
| `route_exclude_address` | list of prefixes | — | What to exclude from the device's routes |
| `include_interface` | list | — | Intercept only traffic that came from these interfaces; together with `exclude_interface` it is an error |
| `exclude_interface` | list | — | Do not intercept traffic from these interfaces |
| `include_uid`, `include_uid_range` | number / string `from:to` | — | Intercept only the traffic of these users |
| `exclude_uid`, `exclude_uid_range` | number / string `from:to` | — | Do not intercept the traffic of these users |
| `include_mac_address`, `exclude_mac_address` | list of MACs | — | Only with `auto_redirect`: intercept (do not intercept) by the sender's MAC |
| `loopback_address` | list of addresses | — | TCP to this address connects back to the sender (like SideStore/StosVPN) |
| `dns_mode` | `disabled`, `native`, `hijack` | `hijack` with `auto_route`, otherwise `disabled` | DNS interception, see below |
| `dns_address` | list of addresses | the one after the first `address` | The device's DNS server |
| `iproute2_table_index` | number | `2022` | The `auto_route` route table |
| `iproute2_rule_index` | number | `9000` | The first priority of the `auto_route` rules; priorities up to `+10` are taken |
| `auto_redirect` | bool | `false` | nftables redirection; requires `auto_route` |
| `auto_redirect_input_mark` | mark | `0x2023` | The mark by which UDP and ICMP go to the device's table |
| `auto_redirect_output_mark` | mark | `0x2024` | The mark of the process's own sockets |
| `auto_redirect_iproute2_fallback_rule_index` | number | `32768` | A rule after `main` and `default`: to the device's table if there are no other routes |
| `auto_redirect_reset_mark`, `auto_redirect_nfqueue` | mark, number | `0x2025`, `100` | Accepted; there is no pre-matching through nfqueue |
| `exclude_mptcp` | bool | `false` | MPTCP bypasses the proxy; by default it is dropped |
| `nat` | block | see [`tproxy`](tproxy.md#nat) | UDP NAT: `mapping`, `filtering`, `max_flows` |
| `stack` | `system`, `gvisor`, `mixed` | `system` | Accepted; the stack is always the system one |

The lifetime of a UDP flow without packets is `udp.timeout` of the
[`listener`](../blocks/listen.md) block (`5m` by default; the sing-box `udp_timeout`); other `listener` fields are an error for
`tun`. Marks are written as a number or a string (`"0x2023"`). Deprecated sing-box fields
(`inet4_address` and the other `inet4_*`/`inet6_*`, `gso`, `endpoint_independent_nat`) are an
error with a hint; Android fields (`include_package`, `exclude_package`, `include_android_user`)
and `platform` are an error.

## How traffic reaches the rules

A system stack, as in sing-tun: TCP from the device is rewritten to a kernel listener on the
device's address, UDP is read and answered by the process itself, and ICMP echo is answered on the
spot. The inbound in the rules is `inbound: <name>`, of type `tun`; the source and destination are
the original ones.

**`auto_route`.** A default route (or `route_address` without `route_exclude_address`) in the
`iproute2_table_index` table and rules starting from priority `iproute2_rule_index`: the host's own
traffic without a bound address and transit traffic go into the device, more specific `main`
routes (except DNS to port 53) do not. The process's own connections must not get back in; that
needs `route.auto_detect_interface: true` (or `auto_redirect`, which marks the sockets by itself).

**`auto_redirect`.** The nftables table `inet ours-tun`: TCP from the intercepted interfaces and
from the host itself is redirected (`redirect`) to a local listener, while UDP and ICMP are marked
with `auto_redirect_input_mark` and go into the device. All of the process's sockets get
`auto_redirect_output_mark`, so `route.default_mark` and the outbounds' `dial.fwmark` together with
`auto_redirect` are an error; so is `auto_nft` on `tproxy`. The host's addresses in the table are
updated every 5 seconds. On OpenWrt (where there is `fw4`) the rules that let the device's traffic
through are written to `/etc/nftables.d` with `fw4 reload`.

**DNS.** With `dns_mode: hijack` (and `native`), DNS to `dns_address` — by default the address
after the device's address (`172.19.0.2` for `172.19.0.1/30`) — is answered as the `hijack-dns`
action before all rules. If `dns_address` is set, such DNS is ordinary and needs its own
`hijack-dns` in the rules. With `auto_redirect` and `hijack`, DNS to port 53 to any server from the
intercepted interfaces and from the host itself is redirected to this address. `native` does not
configure systemd-resolved.

On stop the routes, rules and the nftables table are removed, and the device disappears. A reload
with a changed inbound picks up the device without interruption. If the process is killed
(SIGKILL, OOM), the kernel removes the device with its routes, but the `inet ours-tun` table and
the rules stay and, with `auto_redirect`, steer all of the host's TCP into a closed port. The next
`ours run` or [`ours clean`](../cli.md#clean) removes them; see
[running as a service](../install.md#running-as-a-service).

## Performance limitations

The process exchanges packets with the device one at a time: a separate `read` for each packet and
a separate `write` for each answer. The device is opened without a vnet header, so offload
(GSO/GRO, TSO) is off on it and the kernel does not coalesce packets: each is no larger than
`mtu`. The process rewrites every TCP packet that passes through the device by itself, in both
directions, and for each one takes the TCP connection table, one for all
[shards](../config/runtime.md) of the inbound, under a shared lock. sing-tun on Linux reads the
device in batches and enables offload, so under the same load `tun` in ours spends more system
calls and CPU per byte transferred. How much more has not been measured.

It is noticeable when speed is bound by the processor rather than the link:

- transit traffic on a router: packets arrive the size of the network's MTU (usually 1500 bytes),
  with a call for each. The host's own traffic with the default `mtu` (65535) goes in large
  packets, with fewer calls per byte;
- a weak router processor, or speeds around a gigabit and above;
- many parallel TCP connections on several shards: the shards wait for each other on the table;
- dense UDP (QUIC, games, calls): each datagram goes through the process separately in both
  directions.

How to work around it:

- `auto_redirect: true`: nftables steers TCP past the device straight to the kernel listener, and
  only UDP and ICMP go through the device;
- on a router, the [`tproxy`](tproxy.md) (TCP and UDP) or [`redirect`](redirect.md) (TCP only)
  inbound instead of `tun`: the kernel accepts the TCP connections, and the process does not touch
  their individual packets;
- do not reduce `mtu` without need: for the host's own traffic it sets the number of packets per
  byte.

A vnet header with offload on the device and a TCP table without a shared lock are planned.

## Not supported

`netns`, `route_address_set`, `route_exclude_address_set` — `not implemented yet`.
Pre-matching of `auto_redirect` through nfqueue and rules for Docker are not set up.

## Example

```yaml
inbounds:
  tun-in:
    tun:
      interface_name: tun0
      address: [172.19.0.1/30, "fdfe:dcba:9876::1/126"]
      auto_route: true
      auto_redirect: true
      strict_route: true
      route_exclude_address: [192.168.0.0/16]
outbounds:
  direct:
    direct:
  proxy:
    socks:
      server: 192.0.2.10:1080
dns:
  upstreams:
    local:
      udp: 1.1.1.1
  final:
    upstream: local
route:
  auto_detect_interface: true
  rules:
    - match:
        ip_is_private: true
      to:
        outbound: direct
  final:
    outbound: proxy
```
