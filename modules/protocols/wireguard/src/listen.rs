//! `listen`: which of the host's addresses take the peers' datagrams.
//!
//! The socket is the kernel module's or ours and listens on every address either way, so the
//! choice is an nftables table that drops what reaches the port elsewhere. A WAN address that
//! changes (PPPoE reconnecting) is new rules, not a new socket: sessions survive it.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use ours_net_info::nft::expr::{cmp, payload};
use ours_net_info::nft::{
    self, Base, Batch, Cmp, Expr, Hook, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, REG_1, Verdict,
};
use ours_net_info::wan::{self, Monitor, Wan};
use tokio::io::unix::AsyncFd;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listen {
    Auto,
    All,
    Interface(String),
    Address(IpAddr),
}

pub fn parse(text: &str) -> Result<Listen, String> {
    Ok(match text.trim() {
        "" | "auto" => Listen::Auto,
        "all" => Listen::All,
        text => match text.parse::<IpAddr>() {
            Ok(address) => Listen::Address(address),
            Err(_) if text.len() <= 15 && !text.contains(['/', ' ', ':']) => {
                Listen::Interface(text.to_string())
            }
            Err(_) => {
                return Err(format!(
                    "listen: `{text}`: `auto`, `all`, an interface name or an address"
                ));
            }
        },
    })
}

/// What the table lets reach the port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Allowed {
    All,
    Interface(String),
    Addresses(Vec<IpAddr>),
}

/// What `listen` lets in on a host whose WANs are `wans`. Without a default route in either
/// family `auto` lets everything in: there is nothing to tell the WAN by, and a filter that
/// drops all would make the endpoint unreachable until the route comes.
pub fn resolve(listen: &Listen, wans: &[Wan]) -> Allowed {
    match listen {
        Listen::All => Allowed::All,
        Listen::Interface(name) => Allowed::Interface(name.clone()),
        Listen::Address(address) => Allowed::Addresses(vec![*address]),
        Listen::Auto if wans.is_empty() => Allowed::All,
        Listen::Auto => {
            let mut addresses: Vec<IpAddr> = wans
                .iter()
                .flat_map(|wan| wan.addresses.iter().copied())
                .collect();
            addresses.sort();
            addresses.dedup();
            Allowed::Addresses(addresses)
        }
    }
}

pub fn table_name(interface: &str) -> String {
    format!("ours-wg-listen-{interface}")
}

/// The table for `allowed` on UDP port `port`; `All` only removes it:
///
/// ```text
/// meta l4proto != udp return
/// udp dport != <port> return
/// iifname <interface> return | ip daddr <address> return | ip6 daddr <address> return ...
/// drop
/// ```
pub fn table(interface: &str, port: u16, allowed: &Allowed) -> Batch {
    let table = table_name(interface);
    let mut batch = Batch::new();
    batch.add_table(NFPROTO_INET, &table);
    batch.delete_table(NFPROTO_INET, &table);
    if *allowed == Allowed::All {
        return batch;
    }
    batch.add_table(NFPROTO_INET, &table);
    let hook = Hook {
        kind: "filter",
        hook: nft::NF_INET_LOCAL_IN,
        priority: 0,
    };
    batch.add_chain(NFPROTO_INET, &table, "input", Some(&hook));
    let rule = |batch: &mut Batch, expressions: &[Expr]| {
        batch.add_rule(NFPROTO_INET, &table, "input", expressions)
    };
    rule(
        &mut batch,
        &[
            Expr::Meta {
                key: nft::meta::L4PROTO,
                dreg: REG_1,
            },
            cmp(Cmp::Neq, vec![17]),
            Expr::Verdict(Verdict::Return),
        ],
    );
    rule(
        &mut batch,
        &[
            payload(Base::Transport, 2, 2),
            cmp(Cmp::Neq, port.to_be_bytes().to_vec()),
            Expr::Verdict(Verdict::Return),
        ],
    );
    match allowed {
        Allowed::All => {}
        Allowed::Interface(name) => {
            let mut name = name.as_bytes().to_vec();
            name.resize(16, 0);
            rule(
                &mut batch,
                &[
                    Expr::Meta {
                        key: nft::meta::IIFNAME,
                        dreg: REG_1,
                    },
                    cmp(Cmp::Eq, name),
                    Expr::Verdict(Verdict::Return),
                ],
            );
        }
        Allowed::Addresses(addresses) => {
            for address in addresses {
                let (family, offset, bytes) = match address {
                    IpAddr::V4(v4) => (NFPROTO_IPV4, 16, v4.octets().to_vec()),
                    IpAddr::V6(v6) => (NFPROTO_IPV6, 24, v6.octets().to_vec()),
                };
                let len = bytes.len() as u32;
                rule(
                    &mut batch,
                    &[
                        Expr::Meta {
                            key: nft::meta::NFPROTO,
                            dreg: REG_1,
                        },
                        cmp(Cmp::Eq, vec![family]),
                        payload(Base::Network, offset, len),
                        cmp(Cmp::Eq, bytes),
                        Expr::Verdict(Verdict::Return),
                    ],
                );
            }
        }
    }
    rule(&mut batch, &[Expr::Verdict(Verdict::Drop)]);
    batch
}

/// Which endpoint holds each table: a reload starts the new endpoint before it closes the
/// old one, which must then leave the table be. One for the process, not one per instance: the
/// table is the host's, named after the interface, and an endpoint of another instance in the
/// process that takes it over must keep the first one's close from deleting it.
static OWNERS: Mutex<Option<(u64, HashMap<String, u64>)>> = Mutex::new(None);

fn owners<T>(with: impl FnOnce(&mut u64, &mut HashMap<String, u64>) -> T) -> T {
    let mut guard = OWNERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (generation, owners) = guard.get_or_insert_with(Default::default);
    with(generation, owners)
}

/// An endpoint's filter: its table, and for `auto` the task that follows the WAN.
pub struct Filter {
    interface: String,
    generation: u64,
    task: Option<JoinHandle<()>>,
    /// Whether the endpoint asks for a table; `all` only clears one left behind, if it can.
    strict: bool,
}

fn wans() -> Vec<Wan> {
    wan::read().unwrap_or_else(|error| {
        warn!("listen auto: read the WAN: {error}");
        Vec::new()
    })
}

/// The host's addresses `allowed` drops peers' datagrams to: none for loopback, link-local and
/// the endpoint's own tunnel addresses, which no peer reaches from outside.
pub fn shut_out(allowed: &Allowed, host: &[IpAddr], own: &[IpAddr]) -> Vec<IpAddr> {
    let Allowed::Addresses(taken) = allowed else {
        return Vec::new();
    };
    let mut out: Vec<IpAddr> = host
        .iter()
        .copied()
        .filter(|address| !taken.contains(address) && !own.contains(address))
        .filter(|address| match address {
            IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local(),
            IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unicast_link_local(),
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// A peer behind another link than the WAN's is dropped without a trace: say so, with the
/// addresses it would have to come to.
fn warn_shut_out(log: &str, interface: &str, allowed: &Allowed) {
    let host = ours_net_info::netlink::all_addresses().unwrap_or_default();
    let own = ours_net_info::netlink::addresses_of(interface).unwrap_or_default();
    let dropped = shut_out(allowed, &host, &own);
    if !dropped.is_empty() {
        let list: Vec<String> = dropped.iter().map(ToString::to_string).collect();
        warn!(
            "{log}: listen auto drops peers' datagrams to {}; set `listen: all` or name their interface if peers come there",
            list.join(", ")
        );
    }
}

fn describe(allowed: &Allowed) -> String {
    match allowed {
        Allowed::All => "all addresses".to_string(),
        Allowed::Interface(name) => format!("interface {name}"),
        Allowed::Addresses(addresses) if addresses.is_empty() => {
            "no address (the WAN has none)".to_string()
        }
        Allowed::Addresses(addresses) => addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// Writes the table if `generation` still holds it. Clearing it may fail where nftables is
/// missing, which `all` does not need.
fn write(interface: &str, generation: u64, port: u16, allowed: &Allowed) -> io::Result<()> {
    if owners(|_, owners| owners.get(interface) != Some(&generation)) {
        return Ok(());
    }
    match table(interface, port, allowed).send() {
        Err(error) if *allowed == Allowed::All => {
            debug!("clear table {}: {error}", table_name(interface));
            Ok(())
        }
        result => result,
    }
}

impl Filter {
    pub fn start(log: &str, interface: &str, port: u16, listen: &Listen) -> io::Result<Filter> {
        let generation = owners(|next, owners| {
            *next += 1;
            owners.insert(interface.to_string(), *next);
            *next
        });
        let mut filter = Filter {
            interface: interface.to_string(),
            generation,
            task: None,
            strict: *listen != Listen::All,
        };
        let allowed = resolve(
            listen,
            &if *listen == Listen::Auto {
                wans()
            } else {
                Vec::new()
            },
        );
        if *listen == Listen::Auto && allowed == Allowed::All {
            warn!(
                "{log}: listen auto: no default route, listening on all addresses until one comes"
            );
        }
        write(interface, generation, port, &allowed)?;
        info!("{log}: UDP port {port} takes {}", describe(&allowed));
        if *listen == Listen::Auto {
            warn_shut_out(log, interface, &allowed);
        }
        if *listen == Listen::Auto {
            // As for the TUN queue: `register` is unsafe, and the socket is owned.
            #[allow(deprecated, reason = "the replacement requires unsafe code")]
            let monitor = AsyncFd::new(Monitor::open()?)?;
            let (log, interface) = (log.to_string(), interface.to_string());
            filter.task = Some(ours_api::task::spawn(follow(
                monitor, log, interface, generation, port, allowed,
            )));
        }
        Ok(filter)
    }
}

/// Rewrites the table each time the WAN's addresses change.
async fn follow(
    monitor: AsyncFd<Monitor>,
    log: String,
    interface: String,
    generation: u64,
    port: u16,
    mut allowed: Allowed,
) {
    loop {
        let Ok(mut ready) = monitor.readable().await else {
            return;
        };
        let changed = ready.get_inner().drain();
        ready.clear_ready();
        match changed {
            Ok(false) => continue,
            Ok(true) => {}
            Err(error) => {
                warn!("{log}: listen auto: watch the WAN: {error}");
                return;
            }
        }
        // A reconnect is a burst of messages: read the tables once it settles.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = monitor.get_ref().drain();
        let next = resolve(&Listen::Auto, &wans());
        if next == allowed {
            continue;
        }
        match write(&interface, generation, port, &next) {
            Ok(()) => {
                info!(
                    "{log}: listen auto: the WAN changed, UDP port {port} takes {}",
                    describe(&next)
                );
                warn_shut_out(&log, &interface, &next);
                allowed = next;
            }
            Err(error) => warn!("{log}: listen auto: {error}"),
        }
    }
}

impl Drop for Filter {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let owned = owners(|_, owners| {
            let owned = owners.get(&self.interface) == Some(&self.generation);
            if owned {
                owners.remove(&self.interface);
            }
            owned
        });
        if owned
            && let Err(error) = table(&self.interface, 0, &Allowed::All).send()
            && self.strict
        {
            warn!("delete table {}: {error}", table_name(&self.interface));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wan(v6: bool, name: &str, addresses: &[&str]) -> Wan {
        Wan {
            v6,
            index: 2,
            name: name.into(),
            addresses: addresses
                .iter()
                .map(|address| address.parse().unwrap())
                .collect(),
        }
    }

    #[test]
    fn listen_is_auto_all_an_address_or_an_interface() {
        assert_eq!(parse(""), Ok(Listen::Auto));
        assert_eq!(parse("all"), Ok(Listen::All));
        assert_eq!(
            parse("pppoe-wan"),
            Ok(Listen::Interface("pppoe-wan".into()))
        );
        assert_eq!(
            parse("2001:db8::1"),
            Ok(Listen::Address("2001:db8::1".parse().unwrap()))
        );
        assert!(parse("10.0.0.0/8").is_err());
        assert!(parse("a-very-long-interface-name").is_err());
    }

    #[test]
    fn auto_follows_every_wan_of_both_families() {
        let before = [
            wan(false, "pppoe-wan", &["198.51.100.1"]),
            wan(true, "eth0", &["2001:db8::1"]),
        ];
        let after = [
            wan(false, "pppoe-wan", &["198.51.100.77"]),
            wan(false, "wwan0", &["203.0.113.5"]),
            wan(true, "eth0", &["2001:db8::1"]),
        ];
        let addresses = |list: &[&str]| {
            Allowed::Addresses(
                list.iter()
                    .map(|address| address.parse().unwrap())
                    .collect(),
            )
        };
        assert_eq!(
            resolve(&Listen::Auto, &before),
            addresses(&["198.51.100.1", "2001:db8::1"])
        );
        assert_eq!(
            resolve(&Listen::Auto, &after),
            addresses(&["198.51.100.77", "203.0.113.5", "2001:db8::1"])
        );
        assert_ne!(
            resolve(&Listen::Auto, &before),
            resolve(&Listen::Auto, &after),
            "the change rewrites the table"
        );
        // PPPoE down: its route is gone, the other family still filters.
        assert_eq!(
            resolve(&Listen::Auto, &[wan(true, "eth0", &["2001:db8::1"])]),
            addresses(&["2001:db8::1"])
        );
        assert_eq!(resolve(&Listen::Auto, &[]), Allowed::All);
        assert_eq!(
            resolve(&Listen::Interface("eth1".into()), &before),
            Allowed::Interface("eth1".into())
        );
    }

    /// The addresses a peer could come to but `auto` turns away: the LAN's, not loopback,
    /// link-local or the tunnel's own.
    #[test]
    fn auto_names_the_addresses_it_shuts_out() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let allowed = Allowed::Addresses(vec![ip("203.0.113.5")]);
        let host = [
            ip("203.0.113.5"),
            ip("192.168.1.10"),
            ip("127.0.0.1"),
            ip("169.254.1.1"),
            ip("fe80::1"),
            ip("fd00::10"),
            ip("10.203.0.2"),
        ];
        assert_eq!(
            shut_out(&allowed, &host, &[ip("10.203.0.2")]),
            vec![ip("192.168.1.10"), ip("fd00::10")]
        );
        assert!(shut_out(&Allowed::All, &host, &[]).is_empty());
    }

    #[test]
    fn the_table_returns_what_may_pass_and_drops_the_rest() {
        // Add and delete the old table; nothing else for `all`.
        assert_eq!(table("wg0", 51820, &Allowed::All).len(), 2);
        // Add the table, the chain, skip other protocols and ports, one rule per address, drop.
        let allowed = Allowed::Addresses(vec![
            "198.51.100.1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ]);
        assert_eq!(table("wg0", 51820, &allowed).len(), 2 + 2 + 2 + 2 + 1);
        assert_eq!(
            table("wg0", 51820, &Allowed::Interface("eth1".into())).len(),
            2 + 2 + 2 + 1 + 1
        );
    }
}
