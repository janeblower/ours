English | [Русский](../../ru/architecture/contract/options.md)

# Contract options

`crates/config/src/options/` (`ours_config::options`), the values the contract's traits name in `crates/api/src/options.rs` (`ours_api::options`), and `crates/config/src/defaults.rs`
(`ours_config::defaults`).

The contract holds only the option types read by the kernel or by more than one module. Options
needed by one module live in its crate (`ours_mod_vless::options`, `ours_mod_group::options` …).
The types are described with `#[derive(Options)]` (`ours-codec`): decoding from a YAML/JSON node with positions,
canonical encoding for fingerprints ([Graph](../kernel/graph.md)) and collecting references
(`References`, the attribute `#[config(reference = "outbound")]` and so on).

| File | Types | Who reads them |
| --- | --- | --- |
| `route.rs` | `RouteOptions` — `route` without rules and rule-sets: `final`, `find_process`, `find_neighbor`, `dhcp_lease_files`, `auto_detect_interface`, `default_interface`, `default_mark`, `default_domain_resolver`, `default_network_strategy`/`type`/`fallback_*` (in the config — `route.dial`, `config::route_dial`), `default_http_client` | the kernel (decodes it itself), `Host`, dialers |
| `reload.rs` | `ReloadOptions { connections }`, `ReloadPolicy` (`reroute_changed`, `keep`, `close`) | the kernel, the dispatcher ([Reload](../kernel/reload.md)) |
| `log.rs` | `LogOptions` | the kernel (the `log` section), the binary's logger |
| `dial.rs` | `DialerOptions`, `AbstractDialerOptions`, `DomainResolveOptions` | `dial` and protocols, DNS transports, NTP |
| `listen.rs` | `ListenOptions`, `ServerOptions`, `UDPNATBehavior`, `UDPTimeoutCompat`, `StubOptions` (a type without options) | protocol inbounds |
| `tls.rs` | `InboundTLSOptions`, `OutboundTLSOptions` and containers, REALITY, ECH, uTLS, `CurvePreference`, `ClientAuthType` | `tls`, protocols, `subscriptions` |
| `v2ray_transport.rs` | `V2RayTransportOptions` and variants (`HTTP`, `Websocket`, `QUIC`, `GRPC`, `HTTPUpgrade`, `XHTTP`, `XHTTPMuxOptions`) | the `transport-*` modules, subscriptions |
| `multiplex.rs` | `InboundMultiplexOptions`, `OutboundMultiplexOptions`, `BrutalOptions` | `mux`, protocols |
| `cache.rs` | `CacheFileOptions`, `file_options(sections)` — the `cache` section's file options | `cache`, `dns`, `group`, `router`, `subscriptions` |
| `udp_over_tcp.rs` | `UDPOverTCPOptions` | outbounds with `udp_over_tcp`, the schema (`schema::outbound`) |
| `http.rs` | `HTTPClient`, `HTTPClientOptions` (a tag or inline options), `HTTP2Options`, `QUICOptions` | `router` (`http_clients`, remote rule-sets), downloads |
| `direct.rs` | `DirectInboundOptions`, `DirectOutboundOptions` | `direct`; the kernel for the implicit `direct` |
| `fwmark.rs` | `FwMark` — a number or a string in any base of `strconv.ParseUint`, encoded in hex | `route.default_mark`, `routing_mark` |
| `types.rs` | `NetworkList`, `DomainStrategy`, `DNSQueryType` and others | various |

## Dial options and dialers

`ours_config::dial` (`crates/config/src/dial.rs`) lowers a component's `dial` block: `DialOptions`
(`from_abstract`, `from_options*`), `options(blocks)` with the `domain_resolver` the DNS rules add
(`RESOLVER`), and `namespaces(services)`. It also names the factory the `dial` module publishes —
the `Dialers` trait (`dialer`, `with_detour`), `publish`, `dialers(services)` — and `DialerContext`
(`dialer`, `dialer_of`), which builds an outbound's dialer from its `Context`. The dialer itself is
the contract's `ours_api::dial::Dialer`, so no module names `ours-mod-dial`.

## Extension defaults

`ours_config::defaults` — values for this implementation's extension fields that are not set in the
configuration. They live next to the options, not in the crates that apply them: several
crates read them (`ours-relay`, `group`, `subscriptions`, `cache`, `transport-xhttp`).

| Constant | Value | Meaning |
| --- | --- | --- |
| `UDP_NAT_MAX` | 4096 | flows per inbound with an empty `udp_nat_max` (the lower bound of the sing-box range, fits a small router) |
| `FAKEIP_FLUSH_INTERVAL_SECS` | 1 | how long to accumulate issued fake addresses before writing to the cache |
| `GROUP_TEST_URL`, `GROUP_TEST_INTERVAL_SECS`, `GROUP_IDLE_TIMEOUT_SECS`, `GROUP_TOLERANCE_MS`, `GROUP_SAMPLES`, `GROUP_MAX_FAILURES`, `GROUP_STICKY_TTL_SECS`, `FALLBACK_RECOVERY_SUCCESSES` | | probes and selection in `urltest`/`fallback` groups |
| `XHTTP_*` | | the mode, HTTP version, POST sizes, padding and `xmux` of the `xhttp` transport |

## Other shared values

- `ours_api::dispatch::UDP_TIMEOUT` — 300 s, sing-box's default `udp_timeout`.
- `ours_api::route::Sniff::DEFAULT_TIMEOUT` — 300 ms (`C.ReadPayloadTimeout`).
