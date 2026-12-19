//! `auto_nft` of the tproxy inbound: the table that sends what the process must see to tproxy,
//! the policy routing that delivers it to the local socket, and the conntrack entries a change
//! of the capture set makes stale.
//!
//! Everything is written over netlink: nf_tables batches (`ours_net_info::nft`), rtnetlink rules
//! and routes (`ours_net_info::policy`) and ctnetlink (`ours_net_info::conntrack`). No `nft`, `ip` or `conntrack` binary
//! is run.

pub mod table;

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

/// Deletes the entries of flows outside the process that `elements` captures and `previous`
/// did not, so their next packet is classified again.
fn forget(plan: &Plan, previous: &[Element], elements: &[Element]) -> Result<usize, String> {
    let captured = |elements: &[Element], flow: &conntrack::Flow| {
        elements.iter().any(|element| {
            element.contains(flow.source, flow.destination, flow.protocol, flow.port)
        })
    };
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
            flow.mark & plan.mark == 0 && captured(elements, flow) && !captured(previous, flow)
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
    /// With `forget`, flows that went past the process and are now captured are forgotten.
    pub fn apply(
        &self,
        plan: &Plan,
        elements: Vec<Element>,
        forget_flows: bool,
    ) -> Result<Change, String> {
        let mut applied = self
            .applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
                send(&table::create(plan, &elements))?;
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
        if forget_flows && let Some(previous) = applied.as_ref() {
            change.forgotten = forget(plan, &previous.elements, &elements)?;
        }
        *applied = Some(Applied {
            plan: plan.clone(),
            elements,
        });
        Ok(change)
    }

    /// Deletes the table and the routing, if they were written.
    pub fn remove(&self) -> Result<(), String> {
        let Some(previous) = self
            .applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        else {
            return Ok(());
        };
        clean(&previous.plan)
    }

    pub fn is_applied(&self) -> bool {
        self.applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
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
    }
    Ok(present)
}
