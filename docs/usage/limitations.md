English | [Русский](../ru/usage/limitations.md)

# Limitations and differences

What ours does not have, or what works differently than in sing-box and Xray. This page lists
what is noticeable when moving over and choosing; the full list by field, with the place in the
code, is in the [differences for developers](../architecture/differences/README.md).

## Platform

- Linux only. There are no builds for macOS, Windows, BSD, Android or iOS, and there will be
  none: the data path is built on `splice`, netlink, TPROXY and nftables. There are no graphical
  clients.
- x86_64 (tests and end-to-end scenarios) and aarch64 (build and run) are checked; other
  architectures are not ([Platforms](install.md#platforms)).
- Prebuilt binaries are for x86_64 and aarch64 only; other architectures build from source
  ([Installation](install.md)). `cargo install` from crates.io does not work: QUIC is built from
  a fork of quinn.

## Configuration

- A YAML format of its own. A sing-box JSON file is neither accepted nor converted; how to move
  over is in [Migrating from sing-box](migration.md).
- `selector` and `urltest` are [groups](config/groups.md) with `rank`; `block` is the route action
  `to: block`, not an outbound.
- Until version 1.0 the format may change in minor releases; the changes and what to write instead
  are in the [CHANGELOG](../../CHANGELOG.md).

## Protocols

Missing:

- VMess (inbound, outbound, and in subscriptions: such servers are skipped, with the reason in
  `ours check --fetch`);
- NaiveProxy, SSH, Tor;
- Tailscale, OpenConnect and OpenVPN endpoints (WireGuard is there);
- the V2Ray QUIC and mKCP transports;
- `managed` (SSM API) and `destinations` on the `shadowsocks` inbound;
- `realm` on Hysteria 2.

Different or partial:

- The HTTP proxy (inbound and outbound) is HTTP/1.1 `CONNECT` only, without HTTP/2, HTTP/3 or
  CONNECT-UDP.
- SOCKS over TLS is not accepted on the `mixed` inbound.
- XHTTP over HTTP/3 and `download` are VLESS only.
- The `trojan`, `vless` and `anytls` inbounds without `fallbacks` answer a foreign client as the
  Caddy web server rather than closing the connection
  ([TLS](blocks/tls.md#built-in-answer-to-a-foreign-client)).

## TLS

- No ECH, ACME (issuing certificates) or `certificate_providers`: an inbound's certificate is a
  file.
- uTLS fingerprints are browser TLS 1.3 only; there are no `360` and `android` (TLS 1.2)
  fingerprints.
- REALITY and uTLS do not apply to QUIC (Hysteria, TUIC, DNS over QUIC), as in sing-box.
- TLS versions below 1.2 are not supported.
- kTLS is unstable and exists only in a separate build ([TLS](blocks/tls.md#ktls-unstable)).

## Other

- No `experimental.clash_api` and `v2ray_api`: instead there is its own [Admin API](dashboard.md)
  (`/api/v1/`, an OpenAPI schema) and Prometheus metrics.
- No sing-box `services` (`ssm-api`, `resolved`, `derp` and others).
- The `tun` inbound has no `route_address_set`, `route_exclude_address_set` or `netns`;
  `dns_mode: native` is accepted with a warning. `tun` spends more CPU per byte than sing-tun:
  packets go one at a time, without offload; where speed is bound by the processor, `tproxy` or
  `auto_redirect` is better ([tun](protocols/tun.md#performance-limitations)). The `tun` stack
  does not reassemble fragments: an IPv4 or IPv6 datagram from a client larger than the device's
  MTU, which the kernel hands in fragments, is dropped. Replies go out unfragmented but without DF,
  so the host can cut those it forwards to a LAN of a smaller MTU.
- No `merge` of several configuration files: the configuration is one file.

## Network changes

- The address of a [WireGuard](protocols/wireguard.md) peer given as a name is first resolved
  by the system resolver when the configuration is built. If DNS is unavailable at that moment
  (the router booted before the WAN came up, `/etc/resolv.conf` points to ours itself), startup,
  `ours check` and a configuration reload fail with an error; where this can happen, give the
  peer an IP address. After startup the name is looked up again whenever a handshake starts, so
  an address change (DDNS) is picked up without a reload. Remote rule-sets do not have this
  dependency: without a network they start empty and are downloaded later
  ([rule-sets](config/rule-sets.md)).
- ours does not watch for network changes (address, route, interface). DNS connections over
  TCP/DoT left over from the previous network are detected by their silence: the first query
  after the change waits up to 3 s and goes to a new connection, and connections older than 60 s
  are not reused.

## Log and metrics

- Time in the log is UTC; the local time zone is not supported ([log](config/log.md)).
- Not every log line has a connection id: the `inbound connection from` lines of `trojan`,
  `anytls` and `shadowtls` are printed before the protocol is parsed (`vless` and `shadowsocks`
  have none), and errors before routing have no id either.
- Prometheus metrics are served by the same listener as the Admin API (`admin.listen`); there is
  no separate address just for metrics. There are no metrics for selection changes and failed
  probes of `urltest` groups, handshake time or the state of DNS servers ([dashboard](dashboard.md)).

## Performance

The [comparison](../index.md#compared) with sing-box and Xray holds for its setup only: one core per proxy, two cloud machines, iperf3, the versions named
there. The method and how to repeat it on your hardware are in
[Benchmarks](../architecture/testing/benchmarks.md).
