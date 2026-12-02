English | [Русский](../../ru/architecture/modules/README.md)

# Modules

A module is an `ours-mod-*` crate in `modules/<group>/<directory>` that describes itself with the constant
`MODULE: ours_api::Module` (`name`, `requires`, `provides`), or with `INBOUND` and `OUTBOUND` when the
inbound and the outbound are separate features. The binary lists the modules in
`app/ours/src/modules.rs`, each under its own feature; the kernel builds a slot registry from the list
(`ours_kernel::Modules`). The `Module`/`Provide` contract — [contract](../contract/README.md), how the kernel
builds and reloads an instance — [kernel](../kernel/README.md), how modules take part in loading
YAML — [configuration](../config/README.md).

One file per crate; the file name is the module name, without `-inbound`/`-outbound`. Each has: the purpose, `requires` and
why, what it `provides`, features, dependencies on `libs/` and `crates/`, the `src/` files, specifics,
tests.

The terms the pages rely on: [`Module` and `Provide`](../contract/module.md),
[`requires`](../contract/requires.md), [points and extensions](../contract/points.md),
[services](../contract/services.md), [units and the dispatcher](../contract/unit-dispatcher.md),
[entity blocks](../config/blocks.md), [reload](../kernel/reload.md). Libraries —
[`libs/`](../libs/README.md), auxiliary crates — [`crates/`](../crates/README.md).

## Composition checks

- `requires_are_listed` in `app/ours/src/modules.rs` — a `const` check: a module whose
  `requires` did not get into the build breaks compilation, not startup.
- `every_module_of_the_workspace_is_listed_or_left_out_by_its_feature` — every `MODULE`
  found by the binary's `build.rs` in the sources is either in the list or turned off by the feature with its name.
- `a_module_requires_the_modules_its_crate_depends_on` — a crate that calls another module's crate
  must require it (an optional dependency — only if that module is in the build). The converse
  is not needed: a module may use another's point or service by name (this is how `dns` requires
  `router`).

## System

Always in the build (except `ntp`); the rest rely on them.

- [`dispatch`](dispatch.md) — the dispatcher: rules, sniffing, choosing the outbound, relay, reload policy.
- [`dial`](dial.md) — `Dialer`, `detour`, the `dial` block, network namespaces.
- [`tls`](tls.md) — the root store, the `tls` block, client/server, uTLS, REALITY, kTLS.
- [`cache`](cache.md) — the cache file (the `cache` section).
- [`ntp`](ntp.md) — the SNTP client and the clock offset.

## Protocols

- [`anytls`](anytls.md) — AnyTLS: sessions over TLS with padding.
- [`block`](block.md) — an outbound that refuses everyone.
- [`direct`](direct.md) — the direct outbound and the `direct` inbound.
- [`http`](http.md) — the HTTP proxy inbound/outbound.
- [`mixed`](mixed.md) — an HTTP and SOCKS inbound on one port.
- [`mtproto`](mtproto.md) — the MTProto proxy inbound for Telegram, behind fake TLS.
- [`hysteria`](hysteria.md) — Hysteria v1 over QUIC.
- [`hysteria2`](hysteria2.md) — Hysteria2 over QUIC/HTTP/3.
- [`shadowsocks`](shadowsocks.md) — AEAD and 2022.
- [`shadowtls`](shadowtls.md) — ShadowTLS v1–v3.
- [`socks`](socks.md) — SOCKS4/4a/5.
- [`redirect`](redirect.md) — a transparent TCP proxy through `SO_ORIGINAL_DST`.
- [`tproxy`](tproxy.md) — a transparent proxy through nftables `tproxy`.
- [`tun`](tun.md) — a TUN device: the system stack, `auto_route`, `auto_redirect`.
- [`trojan`](trojan.md) — Trojan.
- [`tuic`](tuic.md) — TUIC v5.
- [`vless`](vless.md) — VLESS, Vision, XUDP, mux.cool, VLESS encryption.
- [`wireguard`](wireguard.md) — the WireGuard endpoint: TUN and the kernel stack, inbound and outbound.
- [`mux`](mux.md) — sing-mux: smux, yamux, h2mux (the `mux` block).

## Transports

- [`transport`](transport.md) — the `transport` point and the transport interface.
- [`transport-ws`](transport-ws.md) — WebSocket.
- [`transport-http`](transport-http.md) — HTTP/1.1 and HTTP/2 registration; the shared HTTP/2 layer is `ours-proto` with `h2`.
- [`transport-grpc`](transport-grpc.md) — gRPC-lite on top of the HTTP/2 layer of `ours-proto`.
- [`transport-httpupgrade`](transport-httpupgrade.md) — HTTP Upgrade.
- [`transport-xhttp`](transport-xhttp.md) — Xray's XHTTP (split HTTP).

## Routing

- [`router`](router.md) — route rules, rule-sets, conditions, analysis for `auto_nft`.
- [`rule-process`](rule-process.md) — conditions on the process and the user.
- [`group`](group.md) — outbound groups: manual choice, probes, distribution.

## DNS

- [`dns`](dns.md) — servers, the cache, the DNS router, FakeIP, `dns.listen`.
- [`adblock`](adblock.md) — filtering client DNS queries by AdGuard/hosts lists.

## Configuration and subscriptions

- [`subscriptions`](subscriptions.md) — subscriptions: formats, the store, on-the-fly updates.
- [`clients`](clients.md) — what is handed out to clients: WireGuard peers and their configurations, links.

## The `requires` graph

```
dispatch, dial, tls, cache, mux, block, tproxy, redirect, tun,
mtproto                                                     — nothing
direct, socks, ntp, wireguard                               — dial
shadowsocks                                                 — dial (+ mux with `mux`; + tls, transport, transport-ws with `v2ray-plugin`)
transport, http, mixed, anytls, shadowtls, hysteria,
hysteria2, tuic                                             — dial, tls
trojan, vless                                               — dial, tls, transport (+ mux with the `mux` feature)
transport-ws, transport-http, transport-httpupgrade,
transport-grpc                                              — transport
transport-xhttp                                             — transport, tls
router, group                                               — tls, cache
rule-process                                                — router
dns                                                         — router, dial, tls, cache
adblock                                                     — dns, dial, tls
subscriptions                                               — tls, cache, dial
clients                                                     — wireguard
```

The start order follows this graph: a required module is built and started earlier.
