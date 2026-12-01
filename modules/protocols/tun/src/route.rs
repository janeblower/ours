//! `auto_route`: the routes of the device's table and the `ip rule` entries that send traffic
//! to it, as sing-tun writes them on Linux (`tun_linux.go`, `rules`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ours_net_info::policy::{self, AF_INET, AF_INET6, FibRule, RuleAction};

use crate::settings::{Net, Settings, masked};

const MAIN_TABLE: u32 = 254;
/// sing-tun's `redirectRouteRulePriority`: the rule of `auto_redirect`'s local routes.
pub const REDIRECT_RULE_PRIORITY: u32 = 1;

fn bounds(v6: bool) -> u128 {
    if v6 { u128::MAX } else { u128::from(u32::MAX) }
}

/// The last offset of a block of `2^size` addresses.
fn block(size: u32) -> u128 {
    if size >= 128 {
        u128::MAX
    } else {
        (1u128 << size) - 1
    }
}

fn value(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn address(value: u128, v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::from(value))
    } else {
        IpAddr::V4(Ipv4Addr::from(value as u32))
    }
}

/// The first and last address of a prefix.
pub fn range((start, prefix): Net) -> (u128, u128) {
    let v6 = start.is_ipv6();
    let width = if v6 { 128 } else { 32 };
    let host = block(width - u32::from(prefix));
    let base = value(masked((start, prefix)).0) & bounds(v6);
    (base, base | host)
}

/// `include` without `exclude`, as the fewest prefixes in order (netipx's `IPSet.Prefixes`).
pub fn subtract(include: &[Net], exclude: &[Net], v6: bool) -> Vec<Net> {
    let mut ranges: Vec<(u128, u128)> = include
        .iter()
        .filter(|net| net.0.is_ipv6() == v6)
        .map(|net| range(*net))
        .collect();
    ranges.sort();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if last.1.checked_add(1).is_none_or(|after| start <= after) => {
                last.1 = last.1.max(end)
            }
            _ => merged.push((start, end)),
        }
    }
    for removed in exclude
        .iter()
        .filter(|net| net.0.is_ipv6() == v6)
        .map(|net| range(*net))
    {
        merged = merged
            .into_iter()
            .flat_map(|(start, end)| {
                if removed.1 < start || removed.0 > end {
                    return vec![(start, end)];
                }
                let mut kept = Vec::new();
                if start < removed.0 {
                    kept.push((start, removed.0 - 1));
                }
                if end > removed.1 {
                    kept.push((removed.1 + 1, end));
                }
                kept
            })
            .collect();
    }
    let bits: u32 = if v6 { 128 } else { 32 };
    let mut prefixes = Vec::new();
    for (mut start, end) in merged {
        loop {
            // The largest block aligned at `start` that stays inside the range.
            let mut size = if start == 0 {
                bits
            } else {
                start.trailing_zeros().min(bits)
            };
            while size > 0 && start.checked_add(block(size)).is_none_or(|last| last > end) {
                size -= 1;
            }
            prefixes.push((address(start, v6), (bits - size) as u8));
            let last = start + block(size);
            if last >= end {
                break;
            }
            start = last + 1;
        }
    }
    prefixes
}

/// The routes of the device's table (sing-tun's `BuildAutoRouteRanges` and `routes`).
pub fn routes(settings: &Settings) -> Vec<Net> {
    let mut routes = Vec::new();
    for v6 in [false, true] {
        if settings.prefixes(v6).is_empty() {
            continue;
        }
        let configured: Vec<Net> = settings
            .route_address
            .iter()
            .copied()
            .filter(|net| net.0.is_ipv6() == v6)
            .collect();
        let default = (address(0, v6), 0);
        let wanted = if !configured.is_empty() {
            configured
        } else if settings.auto_route {
            vec![default]
        } else {
            Vec::new()
        };
        let excluded = settings
            .route_exclude_address
            .iter()
            .any(|net| net.0.is_ipv6() == v6);
        if excluded {
            routes.extend(subtract(&wanted, &settings.route_exclude_address, v6));
        } else {
            routes.extend(wanted);
        }
    }
    if !settings.auto_route
        && !settings.inet6.is_empty()
        && !settings.route_address.iter().any(|net| net.0.is_ipv6())
    {
        routes.push((address(0, true), 0));
    }
    routes
}

fn rule(family: u8, priority: u32, action: RuleAction) -> FibRule {
    FibRule::new(family, priority, action)
}

/// The rules of the device (sing-tun's `rules`). `free_v6` is the priority below the first
/// IPv6 rule after the redirect rule, which the rule without `auto_route` takes.
pub fn rules(
    settings: &Settings,
    name: &str,
    table: u32,
    free_v6: impl FnOnce() -> u32,
) -> Vec<FibRule> {
    let (p4, p6) = (!settings.inet4.is_empty(), !settings.inet6.is_empty());
    let to_table = RuleAction::Table(table);
    if !settings.auto_route {
        if p6 {
            let mut only = rule(AF_INET6, free_v6(), to_table);
            only.oif = Some(name.to_string());
            return vec![only];
        }
        return Vec::new();
    }
    let mut rules = Vec::new();
    let start = settings.rule_index;
    let (mut priority, mut priority6) = (start, start);
    let families: Vec<u8> = [(p4, AF_INET), (p6, AF_INET6)]
        .into_iter()
        .filter(|(on, _)| *on)
        .map(|(_, family)| family)
        .collect();
    if settings.auto_redirect {
        for &family in &families {
            let mut output = rule(family, start, RuleAction::Goto(start + 2));
            output.mark = Some((settings.output_mark, None));
            let mut input = rule(family, start + 1, to_table);
            input.mark = Some((settings.input_mark, None));
            rules.extend([output, input, rule(family, start + 2, RuleAction::Nop)]);
        }
        for &family in &families {
            let mut fallback = rule(family, settings.fallback_rule_index, to_table);
            fallback.mark = Some((settings.output_mark, None));
            fallback.invert = true;
            rules.push(fallback);
        }
        return rules;
    }
    let nop = start + 10;
    let excluded = settings.excluded_uids();
    for &(from, to) in &excluded {
        for &family in &families {
            let mut skip = rule(
                family,
                if family == AF_INET {
                    priority
                } else {
                    priority6
                },
                RuleAction::Goto(nop),
            );
            skip.uid_range = Some((from, to));
            rules.push(skip);
        }
    }
    if !excluded.is_empty() {
        if p4 {
            priority += 1;
        }
        if p6 {
            priority6 += 1;
        }
    }
    if !settings.include_interface.is_empty() {
        let (matched, matched6) = (priority + 2, priority6 + 2);
        for interface in &settings.include_interface {
            if p4 {
                let mut include = rule(AF_INET, priority, RuleAction::Goto(matched));
                include.iif = Some(interface.clone());
                rules.push(include);
            }
            if p6 {
                let mut include = rule(AF_INET6, priority6, RuleAction::Goto(matched6));
                include.iif = Some(interface.clone());
                rules.push(include);
            }
        }
        if p4 {
            priority += 1;
        }
        if p6 {
            priority6 += 1;
        }
        if p4 {
            rules.push(rule(AF_INET, priority, RuleAction::Goto(nop)));
            priority += 1;
            rules.push(rule(AF_INET, matched, RuleAction::Nop));
            priority += 1;
        }
        if p6 {
            rules.push(rule(AF_INET6, priority6, RuleAction::Goto(nop)));
            priority6 += 1;
            rules.push(rule(AF_INET6, matched6, RuleAction::Nop));
            priority6 += 1;
        }
    } else if !settings.exclude_interface.is_empty() {
        for interface in &settings.exclude_interface {
            for &family in &families {
                let mut exclude = rule(
                    family,
                    if family == AF_INET {
                        priority
                    } else {
                        priority6
                    },
                    RuleAction::Goto(nop),
                );
                exclude.iif = Some(interface.clone());
                rules.push(exclude);
            }
        }
        if p4 {
            priority += 1;
        }
        if p6 {
            priority6 += 1;
        }
    }
    if settings.strict_route {
        if !p4 {
            rules.push(rule(AF_INET, priority, RuleAction::Unreachable));
            priority += 1;
        }
        if !p6 {
            rules.push(rule(AF_INET6, priority6, RuleAction::Unreachable));
            priority6 += 1;
        }
    }
    if p4 {
        for net in settings.prefixes(false) {
            let mut own = rule(AF_INET, priority, to_table);
            own.destination = Some(masked(net));
            rules.push(own);
        }
        priority += 1;
        let mut specific = rule(AF_INET, priority, to_table);
        specific.suppress_prefixlen = Some(0);
        rules.push(specific);
        priority += 1;
    }
    if p6 {
        let mut specific = rule(AF_INET6, priority6, to_table);
        specific.suppress_prefixlen = Some(0);
        rules.push(specific);
        priority6 += 1;
    }
    for &family in &families {
        let mut local = rule(
            family,
            if family == AF_INET {
                priority
            } else {
                priority6
            },
            RuleAction::Table(MAIN_TABLE),
        );
        local.invert = true;
        local.dport_range = Some((53, 53));
        local.suppress_prefixlen = Some(0);
        rules.push(local);
    }
    if p4 {
        let mut through = rule(AF_INET, priority, RuleAction::Goto(nop));
        through.iif = Some(name.to_string());
        rules.push(through);
        priority += 1;
        let mut forwarded = rule(AF_INET, priority, to_table);
        forwarded.invert = true;
        forwarded.iif = Some("lo".to_string());
        rules.push(forwarded);
        let mut unbound = rule(AF_INET, priority, to_table);
        unbound.iif = Some("lo".to_string());
        unbound.source = Some((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32));
        rules.push(unbound);
        for net in settings.prefixes(false) {
            let mut own = rule(AF_INET, priority, to_table);
            own.iif = Some("lo".to_string());
            own.source = Some(masked(net));
            rules.push(own);
        }
    }
    if p6 {
        for net in settings.prefixes(true) {
            let mut own = rule(AF_INET6, priority6, to_table);
            own.iif = Some("lo".to_string());
            own.source = Some(masked(net));
            rules.push(own);
        }
        priority6 += 1;
        let mut through = rule(AF_INET6, priority6, RuleAction::Goto(nop));
        through.iif = Some(name.to_string());
        rules.push(through);
        for half in [Ipv6Addr::UNSPECIFIED, Ipv6Addr::from(1u128 << 127)] {
            let mut bound = rule(AF_INET6, priority6, RuleAction::Goto(nop));
            bound.iif = Some("lo".to_string());
            bound.source = Some((IpAddr::V6(half), 1));
            rules.push(bound);
        }
        priority6 += 1;
        rules.push(rule(AF_INET6, priority6, to_table));
    }
    for &family in &families {
        rules.push(rule(family, nop, RuleAction::Nop));
    }
    rules
}

/// sing-tun's `nextIndex6`.
pub fn free_v6_priority() -> u32 {
    let lowest = policy::rule_priorities(AF_INET6)
        .unwrap_or_default()
        .into_iter()
        .filter(|priority| *priority > REDIRECT_RULE_PRIORITY)
        .min();
    lowest.map_or(REDIRECT_RULE_PRIORITY + 1, |lowest| {
        lowest.saturating_sub(1).max(REDIRECT_RULE_PRIORITY + 1)
    })
}

/// The routing of a running device.
#[derive(Debug)]
pub struct Applied {
    index: u32,
    table: u32,
    routes: Vec<Net>,
    rules: Vec<FibRule>,
    /// The priorities `auto_route` owns, cleared whole as sing-tun does.
    owned: Vec<u32>,
}

impl Applied {
    pub fn table(&self) -> u32 {
        self.table
    }
}

/// Deletes what an earlier run left at the priorities `settings` owns.
fn clear(settings: &Settings, owned: &[u32]) {
    if !settings.auto_route {
        return;
    }
    for family in [AF_INET, AF_INET6] {
        for &priority in owned {
            let _ = policy::delete_rules_at(family, priority);
        }
    }
}

fn owned(settings: &Settings) -> Vec<u32> {
    owned_by(
        settings.rule_index,
        settings
            .auto_redirect
            .then_some(settings.fallback_rule_index),
    )
}

/// The priorities `auto_route` from `rule_index` owns, with `auto_redirect`'s fallback.
pub fn owned_by(rule_index: u32, fallback: Option<u32>) -> Vec<u32> {
    (rule_index..=rule_index + 10).chain(fallback).collect()
}

/// Deletes every rule at `priorities`, as a start does before writing its own.
pub fn clear_priorities(priorities: &[u32]) -> io::Result<()> {
    for family in [AF_INET, AF_INET6] {
        for &priority in priorities {
            policy::delete_rules_at(family, priority)?;
        }
    }
    Ok(())
}

/// A table no route is in, above the kernel's (sing-tun picks one at random).
#[expect(clippy::disallowed_methods, reason = "a seed, not a time")]
fn free_table() -> io::Result<u32> {
    let routes = ours_net_info::netlink::routes()?;
    let used: Vec<u32> = routes.iter().map(|route| u32::from(route.table)).collect();
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    let mut table = 256 + (seed & 0x3fff_ffff);
    while used.contains(&table) {
        table += 1;
    }
    Ok(table)
}

pub fn apply(settings: &Settings, name: &str, index: u32) -> io::Result<Applied> {
    let table = if settings.table == 0 {
        free_table()?
    } else {
        settings.table
    };
    let routes = routes(settings);
    let rules = rules(settings, name, table, free_v6_priority);
    let owned = owned(settings);
    let applied = Applied {
        index,
        table,
        routes,
        rules,
        owned,
    };
    let result = (|| {
        for (destination, prefix) in &applied.routes {
            ours_net_info::link::add_route(index, *destination, *prefix, table, 0)?;
        }
        clear(settings, &applied.owned);
        for rule in &applied.rules {
            policy::add_fib_rule(rule).map_err(|error| {
                io::Error::new(error.kind(), format!("add rule {rule:?}: {error}"))
            })?;
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(applied),
        Err(error) => {
            remove(&applied);
            Err(error)
        }
    }
}

pub fn remove(applied: &Applied) {
    for rule in &applied.rules {
        let _ = policy::delete_fib_rule(rule);
    }
    for family in [AF_INET, AF_INET6] {
        for &priority in &applied.owned {
            if applied.rules.iter().any(|rule| rule.priority == priority) {
                let _ = policy::delete_rules_at(family, priority);
            }
        }
    }
    for (destination, prefix) in &applied.routes {
        let _ = ours_net_info::link::delete_route(
            applied.index,
            *destination,
            *prefix,
            applied.table,
            0,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::TunInboundOptions;
    use ours_codec::types::{IpPrefix, Listable, Prefix};

    fn settings(addresses: &[&str], change: impl FnOnce(&mut TunInboundOptions)) -> Settings {
        let mut options = TunInboundOptions {
            address: Listable(
                addresses
                    .iter()
                    .map(|text| Prefix(IpPrefix::parse(text).unwrap()))
                    .collect(),
            ),
            auto_route: true,
            ..TunInboundOptions::default()
        };
        change(&mut options);
        Settings::new(&options).unwrap()
    }

    /// The rules as `ip rule` prints them, with the family first.
    fn printed(rules: &[FibRule]) -> Vec<String> {
        rules
            .iter()
            .map(|rule| {
                let mut out = format!(
                    "{} {}:",
                    if rule.family == AF_INET { 4 } else { 6 },
                    rule.priority
                );
                if rule.invert {
                    out += " not";
                }
                match rule.source {
                    Some((address, prefix))
                        if prefix == if address.is_ipv4() { 32 } else { 128 } =>
                    {
                        out += &format!(" from {address}")
                    }
                    Some((address, prefix)) => out += &format!(" from {address}/{prefix}"),
                    None => out += " from all",
                }
                if let Some((address, prefix)) = rule.destination {
                    out += &format!(" to {address}/{prefix}");
                }
                if let Some((mark, _)) = rule.mark {
                    out += &format!(" fwmark {mark:#x}");
                }
                if let Some(iif) = &rule.iif {
                    out += &format!(" iif {iif}");
                }
                if let Some((from, to)) = rule.uid_range {
                    out += &format!(" uidrange {from}-{to}");
                }
                if let Some((from, _)) = rule.dport_range {
                    out += &format!(" dport {from}");
                }
                out += &match rule.action {
                    RuleAction::Table(254) => " lookup main".to_string(),
                    RuleAction::Table(table) => format!(" lookup {table}"),
                    RuleAction::Goto(target) => format!(" goto {target}"),
                    RuleAction::Nop => " nop".to_string(),
                    RuleAction::Unreachable => " unreachable".to_string(),
                };
                if let Some(suppress) = rule.suppress_prefixlen {
                    out += &format!(" suppress_prefixlength {suppress}");
                }
                out
            })
            .collect()
    }

    fn sorted(mut lines: Vec<String>) -> Vec<String> {
        lines.sort_by_key(|line| {
            (
                line[..1].to_string(),
                line[2..].split(':').next().unwrap().parse::<u32>().unwrap(),
            )
        });
        lines
    }

    /// `ip rule` under sing-box 1.14.4 with `address: [172.19.0.1/30, fdfe:dcba:9876::1/126]`
    /// and `auto_route`.
    #[test]
    fn auto_route_writes_sing_tuns_rules() {
        let settings = settings(&["172.19.0.1/30", "fdfe:dcba:9876::1/126"], |_| {});
        let want = [
            "4 9000: from all to 172.19.0.0/30 lookup 2022",
            "4 9001: from all lookup 2022 suppress_prefixlength 0",
            "4 9002: not from all dport 53 lookup main suppress_prefixlength 0",
            "4 9002: from all iif tun0 goto 9010",
            "4 9003: not from all iif lo lookup 2022",
            "4 9003: from 0.0.0.0 iif lo lookup 2022",
            "4 9003: from 172.19.0.0/30 iif lo lookup 2022",
            "4 9010: from all nop",
            "6 9000: from all lookup 2022 suppress_prefixlength 0",
            "6 9001: not from all dport 53 lookup main suppress_prefixlength 0",
            "6 9001: from fdfe:dcba:9876::/126 iif lo lookup 2022",
            "6 9002: from all iif tun0 goto 9010",
            "6 9002: from ::/1 iif lo goto 9010",
            "6 9002: from 8000::/1 iif lo goto 9010",
            "6 9003: from all lookup 2022",
            "6 9010: from all nop",
        ];
        assert_eq!(sorted(printed(&rules(&settings, "tun0", 2022, || 0))), want);
        assert_eq!(
            routes(&settings),
            vec![("0.0.0.0".parse().unwrap(), 0), ("::".parse().unwrap(), 0)]
        );
    }

    #[test]
    fn interfaces_and_strict_route_come_first() {
        let settings = settings(&["172.19.0.1/30"], |options| {
            options.strict_route = true;
            options.include_interface = Listable(vec!["eth0".into(), "lan1".into()]);
            options.route_address = Listable(
                ["10.0.0.0/8", "2001:db8::/32"]
                    .iter()
                    .map(|text| Prefix(IpPrefix::parse(text).unwrap()))
                    .collect(),
            );
            options.route_exclude_address = Listable(
                ["10.1.0.0/16", "8.8.8.8/32"]
                    .iter()
                    .map(|text| Prefix(IpPrefix::parse(text).unwrap()))
                    .collect(),
            );
        });
        let want = [
            "4 9000: from all iif eth0 goto 9002",
            "4 9000: from all iif lan1 goto 9002",
            "4 9001: from all goto 9010",
            "4 9002: from all nop",
            "4 9003: from all to 172.19.0.0/30 lookup 2022",
            "4 9004: from all lookup 2022 suppress_prefixlength 0",
            "4 9005: not from all dport 53 lookup main suppress_prefixlength 0",
            "4 9005: from all iif tun0 goto 9010",
            "4 9006: not from all iif lo lookup 2022",
            "4 9006: from 0.0.0.0 iif lo lookup 2022",
            "4 9006: from 172.19.0.0/30 iif lo lookup 2022",
            "4 9010: from all nop",
            "6 9000: from all unreachable",
        ];
        assert_eq!(sorted(printed(&rules(&settings, "tun0", 2022, || 0))), want);
        let routes: Vec<String> = routes(&settings)
            .iter()
            .map(|(address, prefix)| format!("{address}/{prefix}"))
            .collect();
        assert_eq!(
            routes,
            [
                "10.0.0.0/16",
                "10.2.0.0/15",
                "10.4.0.0/14",
                "10.8.0.0/13",
                "10.16.0.0/12",
                "10.32.0.0/11",
                "10.64.0.0/10",
                "10.128.0.0/9"
            ]
        );
    }

    #[test]
    fn auto_redirect_marks_choose_the_table() {
        let settings = settings(&["172.19.0.1/30", "fdfe:dcba:9876::1/126"], |options| {
            options.auto_redirect = true
        });
        let want = [
            "4 9000: from all fwmark 0x2024 goto 9002",
            "4 9001: from all fwmark 0x2023 lookup 2022",
            "4 9002: from all nop",
            "4 32768: not from all fwmark 0x2024 lookup 2022",
            "6 9000: from all fwmark 0x2024 goto 9002",
            "6 9001: from all fwmark 0x2023 lookup 2022",
            "6 9002: from all nop",
            "6 32768: not from all fwmark 0x2024 lookup 2022",
        ];
        assert_eq!(sorted(printed(&rules(&settings, "tun0", 2022, || 0))), want);
    }

    #[test]
    fn excluded_uids_skip_to_the_end() {
        let chosen = settings(&["fdfe:dcba:9876::1/126"], |options| {
            options.exclude_uid = Listable(vec![1005]);
            options.exclude_interface = Listable(vec!["eth1".into()]);
        });
        let lines = sorted(printed(&rules(&chosen, "tun0", 2022, || 0)));
        assert_eq!(
            lines[..3],
            [
                "6 9000: from all uidrange 1005-1005 goto 9010",
                "6 9001: from all iif eth1 goto 9010",
                "6 9002: from all lookup 2022 suppress_prefixlength 0"
            ]
        );
        let without = settings(&["fdfe:dcba:9876::1/126"], |options| {
            options.auto_route = false
        });
        assert_eq!(
            printed(&rules(&without, "tun0", 3000, || 32765)),
            ["6 32765: from all lookup 3000"]
        );
        assert_eq!(routes(&without), vec![("::".parse().unwrap(), 0)]);
    }

    #[test]
    fn a_range_minus_others_is_the_fewest_prefixes() {
        let net = |text: &str| -> Net {
            let (address, prefix) = text.split_once('/').unwrap();
            (address.parse().unwrap(), prefix.parse().unwrap())
        };
        assert_eq!(
            subtract(&[net("0.0.0.0/0")], &[net("128.0.0.0/1")], false),
            vec![net("0.0.0.0/1")]
        );
        assert_eq!(
            subtract(&[net("10.0.0.0/30")], &[net("10.0.0.1/32")], false),
            vec![net("10.0.0.0/32"), net("10.0.0.2/31")]
        );
        assert_eq!(subtract(&[net("::/0")], &[], true), vec![net("::/0")]);
        assert_eq!(range(net("172.19.0.1/30")), (0xac13_0000, 0xac13_0003));
    }
}
