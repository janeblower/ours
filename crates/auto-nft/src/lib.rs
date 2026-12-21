//! `auto_nft` of the tproxy inbound: the table that sends what the process must see to tproxy,
//! the policy routing that delivers it to the local socket, and the conntrack entries a change
//! of the capture set makes stale.
//!
//! Everything is written over netlink: nf_tables batches (`ours_net_info::nft`), rtnetlink rules
//! and routes (`ours_net_info::policy`) and ctnetlink (`ours_net_info::conntrack`). No `nft`, `ip` or `conntrack` binary
//! is run.

pub mod table;

use std::net::IpAddr;
use std::sync::Mutex;

use ours_net_info::policy::{self, AF_INET, AF_INET6, LocalRoute, Rule};
use ours_net_info::{conntrack, nft};

pub use table::{Element, Plan, TABLE};

/// `ip rule` priorities: the source check, then the capture lookup; both before mwan3's, so its
/// policy routing does not take captured traffic first.
const SOURCE_CHECK_PRIORITY: u32 = 104;
const CAPTURE_PRIORITY: u32 = 105;
const RT_TABLE_MAIN: u32 = 254;

/// What was written last.
struct Applied {
    plan: Plan,
    elements: Vec<Element>,
}

/// What [`AutoNft::apply`] changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Change {
    /// The table was created or replaced whole.
    pub rebuilt: bool,
    /// Only the capture sets changed.
    pub updated: bool,
    /// Conntrack entries deleted.
    pub forgotten: usize,
    /// Why entries could not be forgotten: the capture is written all the same.
    pub not_forgotten: Option<String>,
}

/// The table and routing of a running instance.
#[derive(Default)]
pub struct AutoNft {
    applied: Mutex<Option<Applied>>,
}

fn rules(plan: &Plan, family: u8) -> [Rule; 2] {
    [
        // With src_valid_mark the kernel checks a forwarded packet's source by a lookup from lo
        // with its mark, which the capture rule would answer with a local route.
        Rule {
            family,
            priority: SOURCE_CHECK_PRIORITY,
            mark: plan.mark,
            mask: plan.router_mark(),
            table: RT_TABLE_MAIN,
            iif: Some("lo".into()),
        },
        Rule {
            family,
            priority: CAPTURE_PRIORITY,
            mark: plan.mark,
            mask: plan.mark,
            table: plan.route_table,
            iif: None,
        },
    ]
}

/// The families policy routing is written for: IPv6 too while lo has it. lo without IPv6 when
/// an interface has it is an error: the kernel refuses a route through lo then.
fn families(plan: &Plan) -> Result<Vec<u8>, String> {
    let lo = ours_net_info::netlink::addresses_of("lo")
        .map_err(|error| format!("read the addresses of lo: {error}"))?;
    if lo.iter().any(|address| address.is_ipv6()) {
        return Ok(vec![AF_INET, AF_INET6]);
    }
    for interface in &plan.interfaces {
        let addresses = ours_net_info::netlink::addresses_of(interface)
            .map_err(|error| format!("read the addresses of {interface}: {error}"))?;
        if addresses.iter().any(|address| address.is_ipv6()) {
            return Err(format!(
                "IPv6 is disabled on lo but enabled on {interface}: enable it on lo or disable it on {interface}"
            ));
        }
    }
    Ok(vec![AF_INET])
}

fn loopback_index() -> Result<u32, String> {
    let links =
        ours_net_info::netlink::links().map_err(|error| format!("read the interfaces: {error}"))?;
    links
        .iter()
        .find(|link| link.name == "lo")
        .map(|link| link.index)
        .ok_or_else(|| "no lo interface".to_string())
}

fn route(plan: &Plan, family: u8, device: u32) -> LocalRoute {
    LocalRoute {
        family,
        table: plan.route_table,
        device,
    }
}

/// Deletes the plan's rules and route, of both families; what is not there is skipped.
fn remove_routing(plan: &Plan) -> Result<(), String> {
    let device = loopback_index()?;
    for family in [AF_INET, AF_INET6] {
        for rule in rules(plan, family) {
            policy::delete_rule(&rule)
                .map_err(|error| format!("delete ip rule {rule:?}: {error}"))?;
        }
        if let Err(error) = policy::delete_local_route(&route(plan, family, device))
            && family == AF_INET
        {
            return Err(format!(
                "delete the route of table {}: {error}",
                plan.route_table
            ));
        }
    }
    Ok(())
}

fn install_routing(plan: &Plan) -> Result<(), String> {
    let families = families(plan)?;
    remove_routing(plan)?;
    let device = loopback_index()?;
    for family in families {
        policy::add_local_route(&route(plan, family, device))
            .map_err(|error| format!("add the route of table {}: {error}", plan.route_table))?;
        for rule in rules(plan, family) {
            policy::add_rule(&rule).map_err(|error| format!("add ip rule {rule:?}: {error}"))?;
        }
    }
    Ok(())
}

fn send(batch: &nft::Batch) -> Result<(), String> {
    batch.send().map_err(|error| match error.raw_os_error() {
        Some(1) => format!("write the nftables table: {error} (auto_nft needs CAP_NET_ADMIN)"),
        _ => format!("write the nftables table: {error}"),
    })
}

/// Whether a flow outside the process that `elements` captures and `previous` did not is
/// forgotten, so that its next packet is classified again: never one the table lets by, to the
/// host itself (`local`; an admin's SSH session, say), from an excluded source or, without
/// `router`, from the host.
fn forgettable(
    plan: &Plan,
    local: &[IpAddr],
    previous: &[Element],
    elements: &[Element],
    flow: (IpAddr, IpAddr, u8, u16, u32),
) -> bool {
    let (source, destination, protocol, port, mark) = flow;
    let captured = |elements: &[Element]| {
        elements
            .iter()
            .any(|element| element.contains(source, destination, protocol, port))
    };
    mark & plan.mark == 0
        && !plan
            .exclude
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&source))
        && !local.contains(&destination)
        && !(!plan.router && local.contains(&source))
        && captured(elements)
        && !captured(previous)
}

/// Deletes the entries of the flows [`forgettable`] picks.
fn forget(plan: &Plan, previous: &[Element], elements: &[Element]) -> Result<usize, String> {
    let local = ours_net_info::netlink::all_addresses()
        .map_err(|error| format!("read the local addresses: {error}"))?;
    let flows = conntrack::flows().map_err(|error| match error.raw_os_error() {
        // nfnetlink answers EINVAL for a subsystem nobody registered.
        Some(22) => format!(
            "list conntrack entries: {error} (load nf_conntrack_netlink; on OpenWrt, install kmod-nf-conntrack-netlink)"
        ),
        _ => format!("list conntrack entries: {error}"),
    })?;
    let stale: Vec<conntrack::Flow> = flows
        .into_iter()
        .filter(|flow| {
            forgettable(
                plan,
                &local,
                previous,
                elements,
                (
                    flow.source,
                    flow.destination,
                    flow.protocol,
                    flow.port,
                    flow.mark,
                ),
            )
        })
        .collect();
    conntrack::delete(&stale).map_err(|error| format!("delete conntrack entries: {error}"))
}

impl AutoNft {
    pub fn new() -> AutoNft {
        AutoNft::default()
    }

    /// Captures what `elements` hold as `plan` says. A first call, or one with another plan,
    /// replaces the table whole and writes the routing; otherwise only the capture sets change.
    /// With `forget`, flows that went past the process and are now captured are forgotten, the
    /// first call's too: flows opened before the table would otherwise pass it while they live.
    /// That is done as far as it can be; what failed of it is in the change, not an error.
    pub fn apply(
        &self,
        plan: &Plan,
        elements: Vec<Element>,
        forget_flows: bool,
    ) -> Result<Change, String> {
        let mut applied = lock(&self.applied);
        let mut change = Change::default();
        match applied.as_ref() {
            Some(previous) if previous.plan == *plan => {
                if previous.elements != elements {
                    send(&table::replace_elements(&elements))?;
                    change.updated = true;
                }
            }
            previous => {
                if let Some(previous) = previous {
                    remove_routing(&previous.plan)?;
                }
                if let Err(error) = send(&table::create(plan, &elements)) {
                    // The routing of what was applied is gone: the next call writes it all.
                    *applied = None;
                    return Err(error);
                }
                if let Err(error) = install_routing(plan) {
                    let mut batch = nft::Batch::new();
                    table::delete(&mut batch);
                    let _ = batch.send();
                    let _ = remove_routing(plan);
                    *applied = None;
                    return Err(error);
                }
                change.rebuilt = true;
            }
        }
        let previous = applied
            .replace(Applied {
                plan: plan.clone(),
                elements,
            })
            .map(|previous| previous.elements)
            .unwrap_or_default();
        if forget_flows {
            let elements = &applied.as_ref().expect("just applied").elements;
            match forget(plan, &previous, elements) {
                Ok(forgotten) => change.forgotten = forgotten,
                Err(error) => change.not_forgotten = Some(error),
            }
        }
        Ok(change)
    }

    /// Deletes the table and the routing, if they were written.
    pub fn remove(&self) -> Result<(), String> {
        let Some(previous) = lock(&self.applied).take() else {
            return Ok(());
        };
        clean(&previous.plan)
    }

    pub fn is_applied(&self) -> bool {
        lock(&self.applied).is_some()
    }
}

/// Deletes the table, whoever wrote it, and the routing `plan` writes: what is left after a
/// process that wrote them died.
pub fn clean(plan: &Plan) -> Result<(), String> {
    let mut batch = nft::Batch::new();
    table::delete(&mut batch);
    send(&batch)?;
    remove_routing(plan)
}

/// What a start does before its own capture: deletes the table and the routing `plan` writes
/// when the table is there, which only a process that wrote it and died leaves. Without the
/// table the routing is left alone: the plan's route table may be one the host uses itself.
/// Whether the table was there.
pub fn clean_left(plan: &Plan) -> Result<bool, String> {
    let present = nft::delete_table_if_present(nft::NFPROTO_INET, TABLE)
        .map_err(|error| format!("delete the nftables table: {error}"))?;
    if present {
        remove_routing(plan)?;
        remove_left_routing()?;
    }
    Ok(present)
}

/// The routing a process that died wrote by a plan the configuration may no longer have (another
/// `mark` or `route_table`): the rules at the capture priority whose table holds a default route
/// through lo, with that route, and the source check rules at theirs.
fn remove_left_routing() -> Result<(), String> {
    use ours_net_info::policy::{FibRule, RuleAction};
    let lo = loopback_index()?;
    let routes =
        ours_net_info::netlink::routes().map_err(|error| format!("read the routes: {error}"))?;
    let through_lo: Vec<u32> = routes
        .iter()
        .filter(|route| route.destination_length == 0 && route.interface_index == Some(lo))
        .map(|route| route.table)
        .collect();
    for family in [AF_INET, AF_INET6] {
        // A kernel without IPv6 has no rules of it to list.
        let Ok(rules) = policy::rule_tables(family) else {
            continue;
        };
        for (priority, table) in rules {
            let ours = match priority {
                CAPTURE_PRIORITY => through_lo.contains(&table),
                SOURCE_CHECK_PRIORITY => table == RT_TABLE_MAIN,
                _ => false,
            };
            if !ours {
                continue;
            }
            policy::delete_fib_rule(&FibRule::new(family, priority, RuleAction::Table(table)))
                .map_err(|error| format!("delete the ip rule at {priority}: {error}"))?;
            if priority == CAPTURE_PRIORITY {
                let _ = policy::delete_local_route(&LocalRoute {
                    family,
                    table,
                    device: lo,
                });
            }
        }
    }
    Ok(())
}

/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(router: bool) -> Plan {
        Plan {
            interfaces: vec!["br-lan".into()],
            port: 7895,
            router,
            dns_port: None,
            router_dns_port: None,
            exclude: vec![(
                "192.168.1.50".parse().unwrap(),
                "192.168.1.59".parse().unwrap(),
            )],
            mark: 1,
            mask: 3,
            route_table: 100,
        }
    }

    #[test]
    fn only_flows_the_table_would_capture_are_forgotten() {
        let all: IpAddr = "0.0.0.0".parse().unwrap();
        let elements = [Element {
            source: (all, "255.255.255.255".parse().unwrap()),
            destination: (all, "255.255.255.255".parse().unwrap()),
            protocol: 6,
            ports: (0, 65535),
        }];
        let flow = |source: &str, mark| {
            (
                source.parse().unwrap(),
                "203.0.113.1".parse().unwrap(),
                6,
                443,
                mark,
            )
        };
        let local: [IpAddr; 1] = ["192.168.1.1".parse().unwrap()];
        let lan = plan(false);
        assert!(forgettable(
            &lan,
            &local,
            &[],
            &elements,
            flow("192.168.1.20", 0)
        ));
        assert!(
            !forgettable(&lan, &local, &[], &elements, flow("192.168.1.20", 1)),
            "already captured"
        );
        assert!(
            !forgettable(&lan, &local, &[], &elements, flow("192.168.1.55", 0)),
            "excluded"
        );
        assert!(
            !forgettable(&lan, &local, &[], &elements, flow("192.168.1.1", 0)),
            "the host's own"
        );
        assert!(
            forgettable(&plan(true), &local, &[], &elements, flow("192.168.1.1", 0)),
            "router"
        );
        assert!(
            !forgettable(&lan, &local, &elements, &elements, flow("192.168.1.20", 0)),
            "captured before"
        );
        let to_host = ("192.168.1.20".parse().unwrap(), local[0], 6, 22, 0);
        assert!(
            !forgettable(&plan(true), &local, &[], &elements, to_host),
            "to the host"
        );
    }
}
