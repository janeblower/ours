English | [Русский](../../ru/architecture/differences/groups.md)

# Groups

Ours: the `modules/routing/group` module (`options.rs`, `lib.rs`, `probe.rs`, `spread.rs`,
`interrupt.rs`), parsing `members` — `crates/native-config/src/entity.rs` (`group_members`,
`group`). The reference: `protocol/group/selector.go`, `urltest.go` of sing-box v1.14.4; Xray's balancers
and `observatory`.

## Correspondence

| Reference | Ours |
|---|---|
| `selector` (`outbounds`, `default`, `interrupt_exist_connections`) | `rank: manual` (`default`), `interrupt_exist_connections` |
| `urltest` (`url`, `interval`, `tolerance`, `idle_timeout`) | `rank: delay` with `probe` |
| Clash `fallback` | `rank: order` (+ `recovery`) |
| Clash `load-balance`, Xray `random`/`roundRobin` | `order` + `pick: all` + `spread` |
| Xray `leastPing` | `delay` |
| Xray `leastLoad` (`expected`, `baselines`, `costs`, `tolerance`) | `stable` (`pick`, `samples`, `max_failures`) — **partial** |

## Divergences

| What | Status | Where | Verdict |
|---|---|---|---|
| A manual choice in a group with probes (Clash `url-test` with pinning) | **no**: ``the group chooses by … itself`` | `modules/routing/group/src/lib.rs` (`select`) | low priority |
| Choosing separately for TCP and UDP | as in the reference (`selectedOutboundTCP/UDP`): probes over TCP, the UDP choice skips members without UDP | `modules/routing/group/src/probe.rs` (`choose`) | — |
| The probe | HTTP(S) `HEAD` to a URL with a 15 s timeout, no more than 10 at once per group; no Clash `unified delay` | `modules/routing/group/src/probe.rs` | low priority |
| Xray `leastLoad`: `baselines`, `costs`, `maxRTT`, `tolerance` | **no**: on import only `expected` and `sampling` are taken | `modules/config/subscriptions/src/xray.rs` (`balancer_rank`) | do on demand |
| Xray's balancer `fallbackTag` | **no** | the same place | do: the counterpart is an `order` group on top |
| Clash `relay` | **no** (a chain, not a choice) | `modules/config/subscriptions/src/clash.rs` (`read_group`) | do through a `dial.detour` chain |
| Clash `exclude-filter`, `filter`, `use` (providers) in groups | **no** on import | `modules/config/subscriptions/src/clash.rs` | low priority: we have filters at the subscription level |
| Saving the choice | the `manual` choice in `cache_file` by the group's name; the Clash API's `store_selected` — **different** (always, if the cache is enabled) | `modules/routing/group/src/lib.rs` (`attach_services`) | — |
| Build errors | `no members`, ``default `y` is not a member`` — at build time, without a position | `modules/routing/group/src/lib.rs` | do: a check in the loader |
| An empty group | allowed only for groups from subscriptions (`allow_empty` is set by the loader) | `crates/native-config/src/entity.rs` (`group`) | — (design) |

## Beyond the reference

`pick` greater than 1 and `spread` (`hash`, `sticky`, `round-robin`, `random`), `stable` with
`max_failures`, `recovery`, patterns in `members`, groups as members of groups with cycle checks,
inheriting the manual choice across a reload (`inherit_selection`).
