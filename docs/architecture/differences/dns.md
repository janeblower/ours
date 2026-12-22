English | [Русский](../../ru/architecture/differences/dns.md)

# DNS

Ours: the syntax — `modules/dns/dns/src/syntax.rs`, the servers — `modules/dns/dns/src/transport*`,
`local.rs`, `hosts.rs`, `mdns.rs`, `fakeip.rs`; the query router — `router.rs`; the conditions of
DNS rules are compiled by `modules/routing/router/src/dns.rs`. The reference: `dns/*`, `option/dns.go`,
`option/rule_dns.go` of sing-box v1.14.4.

## Servers

| What | Status | Where | Verdict |
|---|---|---|---|
| `dhcp` | **no**: YAML has no such kind; at run time — ``DNS server type `dhcp` is not supported (deferred)`` | `modules/dns/dns/src/transport.rs` | missing |
| `resolved` (systemd-resolved) and the `resolved` service | **no** | — | rarely needed: on desktop Linux |
| `tailscale`, `openconnect`, `openvpn` | **no** | — | rarely needed: together with the endpoints |
| `local.prefer_go` | **silent**: a warning | `modules/dns/dns/src/syntax.rs` | junk: in the reference it chooses the Go resolver over cgo |
| `local` with systemd-resolved | **different**: always `/etc/resolv.conf` and `/etc/hosts`, like the reference without resolved | `modules/dns/dns/src/local.rs` | rarely needed |
| `h3`: the request's fields | **different**: `:method`, `:scheme`, `:authority`, `:path`, the headers, `content-type`, `accept`, but every field is a literal with a literal name, where quic-go refers to QPACK's static table; quic-go also sends `content-length`, `accept-encoding: gzip` and `user-agent` | the same place | rarely needed: the field section is under QUIC's encryption |
| `h3`: GOAWAY | **different**: the server's GOAWAY is read and ignored; the next query takes a new connection once the server closes this one. quic-go opens no stream past GOAWAY | the same place | rarely needed: a server closes the connection after GOAWAY |

## Actions

The router has the reference's `route`, `route-options` and `reject` (`router.rs`), and the
`fakeip` label of its own:

| What | Status | Where | Verdict |
|---|---|---|---|
| `predefined` (an answer from the configuration: `rcode`, `answer`, `ns`, `extra`) | **no**: not supported; YAML has no syntax for it, the rule compiler refuses it (`unknown DNS rule action`) | `modules/dns/dns/src/syntax.rs` (`dns_rule`), `modules/routing/router/src/dns.rs` | rarely needed: a `hosts` upstream answers with fixed addresses |
| `evaluate` + `respond`, `race`, `speculative`, response conditions (`match_response`, `response_rcode`, `response_answer/ns/extra`) | **no**: not supported; in YAML `match_response`, `response_*` in `match` and `race` are a load error, `speculative` is accepted with a warning that it has no effect | the same places (`refuse_response_conditions`); the schema hides them — `modules/dns/dns/src/schema.rs` (`DNS_RESPONSE_CONDITIONS`) | — (design): a rule picks the upstream before there is an answer; the legacy address conditions check the answer of the rule's own upstream |
| `reject` `reply` | **no**, as in the reference | `modules/routing/router/src/dns.rs` | — |
| `reject.no_drop` | **no**: not in YAML | `syntax.rs` (`reject`) | rarely needed |
| `route` to a `fakeip` server | **different**: the `do: fakeip` label | design | — |

## Conditions

| What | Status | Where | Verdict |
|---|---|---|---|
| The same platform-specific and unimplemented ones as in `route` (`wifi_*`, `clash_mode`, `*_interface_address`, `preferred_by`, …) | **no** | `modules/routing/router/src/dns.rs` (`unsupported`) | see [routing.md](routing.md) |
| `outbound` | **different**: in the reference deprecated since 1.12 and removed in 1.14 (the `OUTBOUND_ITEM` message in `router/src/dns.rs`); ours — the main mechanism of outbound resolvers, with globs | `modules/dns/dns/src/syntax.rs` (`resolver_prefix`) | — (design) |
| Address conditions (`ip_cidr`, `ip_is_private`, `ip_accept_any`, `rule_set_ip_cidr_accept_empty`) | **different**: the reference's "legacy mode" — checking the chosen server's answer; accepted, with the reference's deprecation warnings | `modules/dns/dns/src/router.rs`, `crates/dns-types/src/rules.rs` | — (design): the only way to check an answer, as `evaluate` is not supported |
| `strategy` in the `route` action | **present**: deprecated in the reference (`LEGACY_RULE_STRATEGY`) | `crates/dns-types/src/rules.rs` | — |

## Client and cache

| What | Status | Where | Verdict |
|---|---|---|---|
| `independent_cache` | **different**: always `true` (deprecated in reference 1.14); the field is an error with an explanation | `modules/dns/dns/src/syntax.rs` | — |
| `cache_capacity` below 1024 | **present**: raised to 1024, as in the reference | `modules/dns/dns/src/client.rs` | — |
| `store_rdrc` | **present**: with a deprecation warning | `modules/system/cache/src/enabled.rs` | junk after removal in the reference |
| A negative answer in the cache | **different**: kept for its SOA's TTL and minimum, but no longer than 3 h (RFC 2308 §5); the reference keeps it as long as the SOA says | `modules/dns/dns/src/client.rs` (`MAX_NEGATIVE_TTL`) | — |
| Cache storage | **different**: journals in a directory, not bbolt | `modules/system/cache/src/enabled.rs` | — (design) |
| Negative answers (NXDOMAIN, NODATA) | **different**: kept for the SOA's TTL, at most 3 hours (RFC 2308 §5); the reference keeps them as long as the SOA says | `modules/dns/dns/src/client.rs` (`MAX_NEGATIVE_TTL`) | — (a server's SOA must not pin a missing name for days) |

## Beyond the reference

`dns.listen` (own listeners), `bootstrap` instead of a server's `domain_resolver`, the
`fakeip` label with honest NXDOMAIN/NODATA, a live connection's fake address is not given to another domain
(`modules/dns/dns/src/fakeip.rs`, `Hold`), PTR for pool addresses is answered from the table and does not go
to the upstream (`answer_ptr`), labelled HTTPS/SVCB — without `ipv4hint`/`ipv6hint`
(`client.rs`, `without_address_hints`), answers with real addresses under `auto_nft`
(`RealAnswers`, `crates/api/src/dns.rs`).
