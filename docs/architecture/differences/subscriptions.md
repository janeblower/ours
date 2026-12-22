English | [Русский](../../ru/architecture/differences/subscriptions.md)

# Subscriptions

Ours: `modules/config/subscriptions` — the readers `links.rs`, `xray.rs`, `clash.rs` (+ `common.rs`,
`xhttp.rs`), applying to the configuration — `config.rs`, downloading — `runtime.rs`. sing-box has no
subscriptions; the reference here is what panels serve: share links, Xray JSON, Clash/mihomo YAML.
A server that cannot be expressed is skipped with a reason (`Skipped`), the others are imported.

## Formats

| What | Status | Where | Verdict |
|---|---|---|---|
| sing-box JSON (outbounds with `type`) | **no**: not recognized | `modules/config/subscriptions/src/lib.rs` (`READERS`) | missing: panels serve it to sing-box clients; the format is close to our options |
| SIP008 (Shadowsocks JSON) | **no** | the same place | missing: simple |
| Clash `proxy-providers`, `rule-providers`, Clash rules | **no**: only `proxies` and `proxy-groups` are taken | `clash.rs` (`read`) | providers — do; rules — junk (we have our own rule-sets) |
| Xray `routing` from a subscription | **no**: `outbounds`, balancers and `observatory` are taken | `xray.rs` | junk: routes are set by the user |

## Protocols

| What | Where it is skipped | Verdict |
|---|---|---|
| VMess | `links.rs`, `clash.rs`, `xray.rs` | missing: together with the protocol ([protocols.md](protocols.md)) |
| WireGuard | `clash.rs` (`REMOVED`) | missing: map Clash `wireguard` proxies to a `wireguard` endpoint |
| naive, mieru, Snell, SSH, TrustTunnel, `http2://`, `http3://` | `links.rs`, `clash.rs` | naive/SSH/Snell — with the protocols; mieru, TrustTunnel — rarely needed |
| ShadowsocksR | `links.rs`, `clash.rs` (`REMOVED`) | junk: removed in sing-box 1.6 |
| ShadowQUIC, GOST relay, ZeroTier | `clash.rs` (`REMOVED`) | junk |
| TUIC v4 | `links.rs`, `clash.rs` | junk: v4 is obsolete |
| SOCKS over TLS (Clash `tls: true`) | `clash.rs` | rarely needed |
| A protocol not in the build | `lib.rs` (`finish`, `is not built in`) | — |

## Server parameters

| What | Status | Where | Verdict |
|---|---|---|---|
| VLESS `flow` other than `xtls-rprx-vision` (`-udp443` → vision) | **no** | `common.rs` (`vless_flow`) | junk: the other flows were removed in Xray |
| The trojan-go Shadowsocks layer | **no** | `clash.rs` | junk: trojan-go is abandoned |
| Clash `shadow-tls-opts`, `restls-opts`, `jls-opts` as a layer | **no**: "changes the handshake" | `clash.rs` | `shadow-tls-opts` — do through `shadowtls` + `detour`; restls/jls — rarely needed |
| Clash's `http` disguise for Shadowsocks | **no** | `clash.rs` | rarely needed |
| Transports: V2Ray QUIC, unknown ones; the `http` TCP header over TLS | **no** | `links.rs`, `xray.rs` | see [transports.md](transports.md) |
| Xray transports/security for Shadowsocks | **partial** | `links.rs` | — |
| XHTTP `download-settings` in Clash (mihomo writes them differently from Xray's `downloadSettings`) | **no**: the server drops out | `clash.rs`, `xhttp.rs` (`download_settings`) | rarely needed |
| Xray's `finalmask`: `sudoku`, `header-custom`, `salamander` outside Hysteria 2 | **no**; `fragment`, `noise` are ignored | `common.rs` (`masks`), `links.rs`, `xray.rs` | see [transports.md](transports.md) |
| Hysteria (v1) `protocol` other than `udp` (`wechat-video`, `faketcp`) | **no** | `links.rs`, `clash.rs` | junk: `faketcp` requires raw sockets, `wechat-video` is a pointless disguise |
| Options that refer to files (`cert`, `ca` in links) | **no** | `links.rs` | junk: paths on someone else's machine |
| REALITY with a uTLS fingerprint we do not have | **no** | `common.rs` | missing: together with the `libs/tls13` presets |
| A chain to a server outside the subscription (Xray `proxySettings`, Clash `dialer-proxy`) | **no**: the server is skipped | `lib.rs` (`finish`), `config.rs` (`drop_dependents`) | — (design: a subscription's composition is self-contained) |
| `vcn`/`verifyPeerCertByName`, `pcs`/`pinnedPeerCertSha256` | present: `tls.verify_names`, `tls.certificate_sha256` | `common.rs` | — |

## The provider's groups

| What | Status | Where | Verdict |
|---|---|---|---|
| Clash `relay` | **no** (a chain, not a choice) | `clash.rs` (`read_group`) | missing: through a `dial.detour` chain |
| Clash `url-test`/`fallback`: `lazy`, `timeout`, `max-failed-times`, `expected-status` | **silent** | `clash.rs` | rarely needed |
| Xray `leastLoad`: `baselines`, `costs`, `maxRTT`, `tolerance` | **silent**: only `expected` and `sampling` are taken | `xray.rs` (`balancer_rank`) | rarely needed |

## Downloading

| What | Status | Where | Verdict |
|---|---|---|---|
| The default `User-Agent` | **present**: `ours/<version>` (see [other.md](other.md)); a panel that does not recognize the client serves links | `modules/config/subscriptions/src/runtime.rs` | — |
| Parsing `subscription-userinfo` | **present**: shown in the dashboard | `runtime.rs` (`userinfo`) | — |
| `profile-update-interval`, `profile-title` and other panel headers | **no** | `runtime.rs` | missing: `profile-update-interval` could set the default `update` |
| Downloading through `http_clients` | **no**: our own client, only `via` and `headers` | `runtime.rs` (`get`) | rarely needed |
| `headers` on a redirect | **different**: a redirect to another host (a subdomain stays) or from `https` to `http` carries only `User-Agent`; Go's client, and so sing-box, drops only `Authorization` and cookies, so the device id and a token in another header reach the new host | `crates/http/src/lib.rs` (`moved_away`) | — |
| `check --fetch` prints the names before `rename` and the filters | **different** | `app/ours/src/subscriptions.rs` (`check_fetch`) | missing: show the final names too |
