English | [Русский](../../ru/architecture/crates/auto-nft.md)

# ours-auto-nft

`crates/auto-nft` is the tproxy inbound's `auto_nft`: a table that sends to tproxy what the
process must see, policy routing that delivers it to a local socket, and removal of conntrack
entries that became stale after the capture set changed.

## Design

- Everything is written over netlink through [`ours-net-info`](../libs/net-info.md): nf_tables batches
  (`ours_net_info::nft`), rtnetlink rules and routes (`ours_net_info::policy`), ctnetlink
  (`ours_net_info::conntrack`). The `nft`, `ip`, `conntrack` programs are not run.
- `table.rs` — the `inet ours` table (`TABLE`): the decision is made on the first packet of a
  flow and stored in `ct mark`; every following packet of a captured flow takes the first
  `prerouting` rule, any other returns at the second. The first packet is looked up once in
  `@capture4`/`@capture6` — elements `source . destination . protocol . port` (ranges).
  `Plan` — the marks (`own_mark`, `router_mark`) and parameters; `Element` — a set element.
- `AutoNft::apply(plan, elements, forget_flows)` — the first call, or a call with a different plan,
  replaces the whole table and writes the routing; otherwise only the capture sets change.
  With `forget_flows` the flows that went past the process and are now captured are forgotten.
  `remove` — remove the table and the routing; `is_applied`.
- `clean(plan)` — remove the table (whoever wrote it) and the routing: what was left
  after a crashed process.

## Who uses it

Only the binary: `app/ours/src/auto_nft.rs` (the `auto-nft` feature, pulls in `tproxy` and
`router`); without the feature — `app/ours/src/auto_nft_disabled.rs`.

## Why not a module

The table is a property of the process, not of one configuration: the binary writes the capture set
requested by the running configuration's rules at start, after reload and after a rule-set update, and
removes it on exit, including on an error after start (`app/ours/src/auto_nft.rs`);
`clean` removes leftovers after a crash — on the `ours clean` command and at `run` start (`clean_left`:
only if the `inet ours` table is in place — routing table 100 may belong to the host too), if there is
no other ours process in the network namespace (`app/ours/src/leftovers.rs`: every `run` holds
the abstract Unix socket `ours/run/<pid>`, which the kernel closes on any death of the process, and
`/proc/net/unix` shows only the sockets of its own namespace). The set needs the tproxy options (`ours-mod-tproxy`) and the router's rules (`ours_mod_router::bypass`)
— hence the binary and not a module.

## Tests

`crates/auto-nft/tests/netns.rs` — the table as the kernel holds it (`nft list table`), against
the reference in `crates/auto-nft/tests/data/`. The tests change netfilter, so they run only in their own network
namespace and with `OURS_NETNS_TESTS=1`:

```sh
cargo test -p ours-auto-nft --test netns --no-run
unshare -rn sh -c 'ip link set lo up && OURS_NETNS_TESTS=1 "$1" --ignored --test-threads 1' sh /path/to/test-binary
```

Use the executable path printed by Cargo. For the TUN tests, use `-p ours-mod-tun` in the
first step, then run the resulting binary in a separate netns.

The end-to-end scenario without root is `tests/e2e/netns/auto-nft.sh`, see [E2E](../testing/e2e.md).
