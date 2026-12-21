//! Kernel mode: the interface is the `wireguard` or `amneziawg` module's, configured over
//! generic netlink. Connections through the tunnel are sockets bound to it, as in userspace
//! mode. What peers open towards addresses that are not the host's cannot be rewritten in a
//! packet path the process does not have, so nftables `tproxy` takes it to the endpoint's
//! listeners instead: a table `inet ours-wg-<interface>` marks those packets, and an `ip rule`
//! of the interface sends marked ones to a table whose `local default` route delivers them.
//! What peers open towards the host's own addresses reaches the host as it is: a reply to it
//! would have to leave from a port the host's own service holds.
//!
//! A reload builds the endpoint anew while the previous one still runs: the interfaces live in
//! a table of the process, so the new endpoint takes the running interface over and changes only
//! what differs, and the previous one leaves it be when it closes.

use ours_api::lock;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};

use ours_net_info::genl::Family;
use ours_net_info::nft::{
    self, Batch, Cmp, Expr, Hook, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, REG_1,
};
use ours_net_info::policy::{self, AF_INET, AF_INET6, LocalRoute, Rule};
use ours_net_info::wireguard::{
    self as wg, Awg, Kind, Peer, WGPEER_F_REMOVE_ME, WGPEER_F_REPLACE_ALLOWEDIPS,
};
use tracing::warn;

/// The packet mark of what is taken to the listeners, and the table and rule priority that
/// deliver it: a bit above `auto_nft`'s default mask, a table nothing else numbers so, and a
/// priority just before `auto_nft`'s rules.
pub const MARK: u32 = 0x0400_0000;
pub const ROUTE_TABLE: u32 = 0x7767;
pub const RULE_PRIORITY: u32 = 103;
/// `NF_IP_PRI_MANGLE`, as `auto_nft` hooks.
const PRIORITY_MANGLE: i32 = -150;
const ROUTE_METRIC: u32 = 0x7fff_0000;
const MAIN_TABLE: u32 = 254;
const RTN_LOCAL: u32 = 2;
const TCP: u8 = 6;
const UDP: u8 = 17;

/// The module that drives the interface: amneziawg for AWG parameters, else wireguard, or
/// amneziawg when wireguard is missing. A module that is not loaded is loaded by asking for its
/// family, or failing that by creating an interface of its kind.
pub fn module(needs_awg: bool) -> Result<(Kind, Family), String> {
    let kinds: &[Kind] = if needs_awg {
        &[Kind::AmneziaWg]
    } else {
        &[Kind::WireGuard, Kind::AmneziaWg]
    };
    for &kind in kinds {
        if let Some(family) = family(kind) {
            return Ok((kind, family));
        }
    }
    Err(if needs_awg {
        "the amneziawg kernel module is missing, and awg needs it".to_string()
    } else {
        "neither the wireguard nor the amneziawg kernel module is there".to_string()
    })
}

fn family(kind: Kind) -> Option<Family> {
    if let Ok(Some(family)) = kind.family() {
        return Some(family);
    }
    let probe = "ours-wg-probe";
    if let Ok(index) = ours_net_info::link::add(probe, kind.name()) {
        let _ = ours_net_info::link::delete(index);
    }
    kind.family().ok().flatten()
}

/// Everything an endpoint asks of its interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub name: String,
    pub kind: Kind,
    pub family: Family,
    pub private_key: [u8; 32],
    pub listen_port: u16,
    pub fwmark: u32,
    pub peers: Vec<Peer>,
    pub awg: Option<Awg>,
    pub mtu: u32,
    pub addresses: Vec<(IpAddr, u8)>,
    /// The peers' allowed IPs the addresses' own routes do not cover.
    pub routes: Vec<(IpAddr, u8)>,
}

struct Link {
    generation: u64,
    index: u32,
    users: usize,
    plan: Plan,
}

#[derive(Default)]
struct Links {
    by_name: HashMap<String, Link>,
    generation: u64,
}

/// The interfaces the endpoints hold, by name. One for the process, not one per instance: an
/// interface is the host's, so endpoints of two instances that name the same one share it, and
/// the last one released deletes it, rather than the second replacing it as left from before.
static LINKS: Mutex<Option<Links>> = Mutex::new(None);

fn links() -> MutexGuard<'static, Option<Links>> {
    lock(&LINKS)
}

/// An endpoint's hold on its interface; the last one released deletes it.
#[derive(Debug)]
pub struct Handle {
    pub name: String,
    pub index: u32,
    generation: u64,
}

fn rule(family: u8, name: &str) -> Rule {
    Rule {
        family,
        priority: RULE_PRIORITY,
        mark: MARK,
        mask: MARK,
        table: ROUTE_TABLE,
        iif: Some(name.to_string()),
    }
}

fn loopback() -> io::Result<u32> {
    ours_net_info::link::index("lo")
}

/// The device as a whole: every peer, with whatever it does not name cleared.
fn full_device(plan: &Plan, replace_peers: bool) -> wg::Device {
    let peers = plan
        .peers
        .iter()
        .map(|peer| Peer {
            flags: WGPEER_F_REPLACE_ALLOWEDIPS,
            preshared_key: Some(peer.preshared_key.unwrap_or([0; 32])),
            persistent_keepalive: Some(peer.persistent_keepalive.unwrap_or((0, 0))),
            ..peer.clone()
        })
        .collect();
    wg::Device {
        private_key: Some(plan.private_key),
        listen_port: Some(plan.listen_port),
        fwmark: Some(plan.fwmark),
        replace_peers,
        peers,
        awg: plan.awg.clone(),
    }
}

/// What turns `old` into `new` without touching the peers both have: the others are removed.
pub fn update(old: &Plan, new: &Plan) -> wg::Device {
    let mut device = full_device(new, false);
    for gone in old.peers.iter().filter(|peer| {
        !new.peers
            .iter()
            .any(|kept| kept.public_key == peer.public_key)
    }) {
        device.peers.push(Peer {
            public_key: gone.public_key,
            flags: WGPEER_F_REMOVE_ME,
            ..Peer::default()
        });
    }
    device
}

fn create(plan: &Plan) -> io::Result<u32> {
    match ours_net_info::link::kind(&plan.name)? {
        Some((index, Some(kind))) if Kind::of(&kind).is_some() => {
            // Only ours writes the table: without it the interface is someone else's (wg-quick,
            // netifd), which is not taken over.
            if !nft::delete_table_if_present(NFPROTO_INET, &table_name(&plan.name))? {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "interface {} exists and is not one ours made (no table inet {}): remove it or name another",
                        plan.name,
                        table_name(&plan.name)
                    ),
                ));
            }
            warn!("interface {} is left from before: replacing it", plan.name);
            ours_net_info::link::delete(index)?;
        }
        Some((_, kind)) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "interface {} exists and is a {} interface",
                    plan.name,
                    kind.as_deref().unwrap_or("non-WireGuard")
                ),
            ));
        }
        None => {}
    }
    let index = ours_net_info::link::add(&plan.name, plan.kind.name())?;
    let configured = (|| {
        wg::set(plan.family, plan.kind, index, &full_device(plan, true))?;
        for (address, prefix) in &plan.addresses {
            ours_net_info::link::add_address(index, *address, *prefix)?;
        }
        ours_net_info::link::set_up(index, Some(plan.mtu))?;
        for (address, prefix) in &plan.routes {
            ours_net_info::link::add_route(index, *address, *prefix, MAIN_TABLE, ROUTE_METRIC)?;
        }
        // Replies from the peers' allowed IPs come in here: without a route back through the
        // interface, strict reverse-path filtering drops them.
        let _ = std::fs::write(
            format!("/proc/sys/net/ipv4/conf/{}/rp_filter", plan.name),
            "0",
        );
        // Replies to a connection to one of this host's own addresses come from that address,
        // which the kernel drops as martian unless the interface accepts local sources.
        let _ = std::fs::write(
            format!("/proc/sys/net/ipv4/conf/{}/accept_local", plan.name),
            "1",
        );
        policy::add_rule(&rule(AF_INET, &plan.name))?;
        let lo = loopback()?;
        policy::add_local_route(&LocalRoute {
            family: AF_INET,
            table: ROUTE_TABLE,
            device: lo,
        })?;
        // Without IPv6 on lo the kernel refuses the route: IPv6 then is not taken to the listeners.
        if policy::add_local_route(&LocalRoute {
            family: AF_INET6,
            table: ROUTE_TABLE,
            device: lo,
        })
        .is_ok()
        {
            policy::add_rule(&rule(AF_INET6, &plan.name))?;
        }
        Ok(())
    })();
    if let Err(error) = configured {
        let _ = remove(&plan.name, index);
        return Err(error);
    }
    Ok(index)
}

fn reconfigure(index: u32, old: &Plan, new: &Plan) -> io::Result<()> {
    wg::set(new.family, new.kind, index, &update(old, new))?;
    for (address, prefix) in old
        .addresses
        .iter()
        .filter(|address| !new.addresses.contains(address))
    {
        ours_net_info::link::delete_address(index, *address, *prefix)?;
    }
    for (address, prefix) in &new.addresses {
        ours_net_info::link::add_address(index, *address, *prefix)?;
    }
    ours_net_info::link::set_up(index, Some(new.mtu))?;
    for (address, prefix) in old
        .routes
        .iter()
        .filter(|route| !new.routes.contains(route))
    {
        ours_net_info::link::delete_route(index, *address, *prefix, MAIN_TABLE, ROUTE_METRIC)?;
    }
    for (address, prefix) in &new.routes {
        ours_net_info::link::add_route(index, *address, *prefix, MAIN_TABLE, ROUTE_METRIC)?;
    }
    Ok(())
}

/// Deletes the interface, its table and its rules.
fn remove(name: &str, index: u32) -> io::Result<()> {
    let mut batch = Batch::new();
    batch.add_table(NFPROTO_INET, &table_name(name));
    batch.delete_table(NFPROTO_INET, &table_name(name));
    let table = batch.send();
    for family in [AF_INET, AF_INET6] {
        let _ = policy::delete_rule(&rule(family, name));
    }
    let link = ours_net_info::link::delete(index);
    table.and(link)
}

/// What a process that died left of its interfaces: a WireGuard or AmneziaWG interface is ours
/// when its table `inet ours-wg-<name>` is there, which nothing else writes. Each goes with its
/// tables and rules, and the local routes once there is none; the names of those removed.
pub fn clean() -> io::Result<Vec<String>> {
    let mut removed = Vec::new();
    for link in ours_net_info::netlink::links()? {
        let Some((index, Some(kind))) = ours_net_info::link::kind(&link.name)? else {
            continue;
        };
        if Kind::of(&kind).is_none()
            || !nft::delete_table_if_present(NFPROTO_INET, &table_name(&link.name))?
        {
            continue;
        }
        nft::delete_table_if_present(NFPROTO_INET, &crate::listen::table_name(&link.name))?;
        remove(&link.name, index)?;
        removed.push(link.name);
    }
    if !removed.is_empty() {
        remove_local_routes();
    }
    Ok(removed)
}

/// Deletes the `local default` routes once no interface of the process needs them.
fn remove_local_routes() {
    let Ok(lo) = loopback() else { return };
    for family in [AF_INET, AF_INET6] {
        let _ = policy::delete_local_route(&LocalRoute {
            family,
            table: ROUTE_TABLE,
            device: lo,
        });
    }
}

/// Holds the interface `plan` names: creates it, or brings the running one to the plan. One of
/// another kind is created anew.
pub fn acquire(plan: &Plan) -> io::Result<Handle> {
    let mut guard = links();
    let links = guard.get_or_insert_with(Links::default);
    if let Some(link) = links.by_name.get_mut(&plan.name)
        && link.plan.kind == plan.kind
    {
        reconfigure(link.index, &link.plan, plan)?;
        link.plan = plan.clone();
        link.users += 1;
        return Ok(Handle {
            name: plan.name.clone(),
            index: link.index,
            generation: link.generation,
        });
    }
    if let Some(link) = links.by_name.remove(&plan.name) {
        remove(&plan.name, link.index)?;
    }
    let index = create(plan)?;
    links.generation += 1;
    let generation = links.generation;
    links.by_name.insert(
        plan.name.clone(),
        Link {
            generation,
            index,
            users: 1,
            plan: plan.clone(),
        },
    );
    Ok(Handle {
        name: plan.name.clone(),
        index,
        generation,
    })
}

/// Lets go of the interface: the last holder deletes it.
pub fn release(handle: &Handle) {
    let mut guard = links();
    let Some(links) = guard.as_mut() else { return };
    let Some(link) = links
        .by_name
        .get_mut(&handle.name)
        .filter(|link| link.generation == handle.generation)
    else {
        return;
    };
    link.users -= 1;
    if link.users > 0 {
        return;
    }
    links.by_name.remove(&handle.name);
    if let Err(error) = remove(&handle.name, handle.index) {
        warn!("delete interface {}: {error}", handle.name);
    }
    if links.by_name.is_empty() {
        remove_local_routes();
    }
}

/// How old a handshake is when the module has given up on renewing it: `REKEY_AFTER_TIME` and
/// `REKEY_TIMEOUT`, as wireguard-tools' `reresolve-dns.sh` takes.
const STALE: i64 = 135;

/// Looks the peers given by domain up again while their handshake is stale: the module starts
/// handshakes itself and tells only when the last one was.
pub async fn refresh(
    tag: std::sync::Arc<str>,
    plan: Plan,
    index: u32,
    names: Vec<Option<std::sync::Arc<crate::resolve::Name>>>,
) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
    loop {
        tick.tick().await;
        let state = match wg::get(plan.family, index) {
            Ok(state) => state,
            Err(error) => {
                warn!(
                    "endpoint/wireguard[{tag}]: read interface {}: {error}",
                    plan.name
                );
                continue;
            }
        };
        #[allow(
            clippy::disallowed_methods,
            reason = "the module stamps handshakes by the host's clock, not the NTP-corrected one"
        )]
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs() as i64);
        for (peer, name) in plan.peers.iter().zip(&names) {
            let Some(name) = name else { continue };
            let fresh = state.peers.iter().any(|state| {
                state.public_key == peer.public_key && now - state.last_handshake.0 < STALE
            });
            if fresh {
                continue;
            }
            let (family, kind, public_key, interface) =
                (plan.family, plan.kind, peer.public_key, plan.name.clone());
            let log = std::sync::Arc::clone(&tag);
            name.refresh(&tag, move |endpoint| {
                let device = wg::Device {
                    peers: vec![Peer {
                        public_key,
                        endpoint: Some(endpoint),
                        ..Peer::default()
                    }],
                    ..wg::Device::default()
                };
                if let Err(error) = wg::set(family, kind, index, &device) {
                    warn!("endpoint/wireguard[{log}]: set endpoint on {interface}: {error}");
                }
            });
        }
    }
}

pub fn table_name(interface: &str) -> String {
    format!("ours-wg-{interface}")
}

fn load(key: u32) -> Expr {
    Expr::Meta { key, dreg: REG_1 }
}

fn cmp(op: Cmp, data: Vec<u8>) -> Expr {
    Expr::Cmp {
        sreg: REG_1,
        op,
        data,
    }
}

/// The listeners' ports of one family: TCP, UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ports {
    pub v4: Option<(u16, u16)>,
    pub v6: Option<(u16, u16)>,
}

/// The table that takes what comes in through `interface`, to addresses that are not the
/// host's, to the listeners on `ports`:
///
/// ```text
/// iifname != <interface> return
/// fib daddr type local return
/// meta nfproto <family> meta l4proto <tcp|udp> meta mark set mark | MARK tproxy to :<port>
/// ```
pub fn capture(interface: &str, ports: Ports) -> Batch {
    let table = table_name(interface);
    let mut batch = Batch::new();
    batch.add_table(NFPROTO_INET, &table);
    batch.delete_table(NFPROTO_INET, &table);
    batch.add_table(NFPROTO_INET, &table);
    let hook = Hook {
        kind: "filter",
        hook: nft::NF_INET_PRE_ROUTING,
        priority: PRIORITY_MANGLE,
    };
    batch.add_chain(NFPROTO_INET, &table, "prerouting", Some(&hook));
    let mut name = interface.as_bytes().to_vec();
    name.resize(16, 0);
    batch.add_rule(
        NFPROTO_INET,
        &table,
        "prerouting",
        &[
            load(nft::meta::IIFNAME),
            cmp(Cmp::Neq, name),
            Expr::Verdict(nft::Verdict::Return),
        ],
    );
    batch.add_rule(
        NFPROTO_INET,
        &table,
        "prerouting",
        &[
            Expr::FibDaddrType { dreg: REG_1 },
            cmp(Cmp::Eq, RTN_LOCAL.to_ne_bytes().to_vec()),
            Expr::Verdict(nft::Verdict::Return),
        ],
    );
    for (family, ports) in [(NFPROTO_IPV4, ports.v4), (NFPROTO_IPV6, ports.v6)] {
        let Some((tcp, udp)) = ports else { continue };
        for (protocol, port) in [(TCP, tcp), (UDP, udp)] {
            batch.add_rule(
                NFPROTO_INET,
                &table,
                "prerouting",
                &[
                    load(nft::meta::NFPROTO),
                    cmp(Cmp::Eq, vec![family]),
                    load(nft::meta::L4PROTO),
                    cmp(Cmp::Eq, vec![protocol]),
                    load(nft::meta::MARK),
                    Expr::Bitwise {
                        sreg: REG_1,
                        dreg: REG_1,
                        mask: (!MARK).to_ne_bytes().to_vec(),
                        xor: MARK.to_ne_bytes().to_vec(),
                    },
                    Expr::MetaSet {
                        key: nft::meta::MARK,
                        sreg: REG_1,
                    },
                    Expr::Immediate {
                        dreg: REG_1,
                        data: port.to_be_bytes().to_vec(),
                    },
                    Expr::Tproxy { port: REG_1 },
                ],
            );
        }
    }
    batch
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(peers: Vec<Peer>) -> Plan {
        Plan {
            name: "wg0".into(),
            kind: Kind::WireGuard,
            family: Family { id: 30, version: 1 },
            private_key: [1; 32],
            listen_port: 51820,
            fwmark: 0,
            peers,
            awg: None,
            mtu: 1420,
            addresses: vec![],
            routes: vec![],
        }
    }

    fn peer(key: u8) -> Peer {
        Peer {
            public_key: [key; 32],
            allowed_ips: vec![("10.0.0.0".parse().unwrap(), 24)],
            ..Peer::default()
        }
    }

    #[test]
    fn an_update_keeps_the_peers_both_plans_have() {
        let device = update(&plan(vec![peer(1), peer(2)]), &plan(vec![peer(2), peer(3)]));
        assert!(!device.replace_peers);
        let named: Vec<(u8, u32)> = device
            .peers
            .iter()
            .map(|peer| (peer.public_key[0], peer.flags))
            .collect();
        assert_eq!(
            named,
            [
                (2, WGPEER_F_REPLACE_ALLOWEDIPS),
                (3, WGPEER_F_REPLACE_ALLOWEDIPS),
                (1, WGPEER_F_REMOVE_ME)
            ]
        );
        // What a peer no longer sets is cleared, not left as it was.
        assert_eq!(device.peers[0].preshared_key, Some([0; 32]));
        assert_eq!(device.peers[0].persistent_keepalive, Some((0, 0)));
    }

    #[test]
    fn the_capture_table_skips_other_interfaces_and_local_addresses() {
        let ports = Ports {
            v4: Some((1000, 1001)),
            v6: None,
        };
        let batch = capture("wg0", ports);
        // Add, delete, add the table; the chain; rules for the interface, local addresses, TCP, UDP.
        assert_eq!(batch.len(), 3 + 1 + 4);
    }
}
