//! The Linux host state shared by the kernel and its modules.

use std::sync::Arc;

use ours_api::host::{Host, HostOptions, Neighbour};
use ours_api::network::{NetworkOptions, Selection};
use ours_api::options::{InterfaceType, NetworkStrategy};
use ours_api::session::Process;
use ours_net_info::{InterfaceKind, Network, Protocol};

/// The host's network state, as the dialers and the rules read it.
pub struct SystemHost {
    network: Option<Arc<Network>>,
    options: HostOptions,
}

impl SystemHost {
    /// The host as the running system shows it. `None` when its tables cannot be read at all,
    /// which a configuration that needs none of them may still run with.
    pub fn detect(options: HostOptions) -> SystemHost {
        let network = match Network::new() {
            Ok(network) => Some(network),
            Err(error) => {
                tracing::warn!("read the host's interfaces: {error}");
                None
            }
        };
        SystemHost { network, options }
    }

    /// A host whose state is given, for tests.
    pub fn with_network(network: Option<Arc<Network>>, options: HostOptions) -> SystemHost {
        SystemHost { network, options }
    }
}

impl Host for SystemHost {
    fn options(&self) -> &HostOptions {
        &self.options
    }

    fn is_own_address(&self, address: std::net::IpAddr) -> bool {
        self.network.as_ref().is_some_and(|network| {
            network
                .snapshot()
                .is_ok_and(|snapshot| snapshot.addresses.contains(&address))
        })
    }

    /// The interface a dial leaves by: `default_interface`, else the current default route's
    /// interface when `auto_detect_interface` asks for it. Read per dial, so an interface that
    /// changed under the process is the one the next connection leaves by.
    fn bind_interface(&self) -> Option<String> {
        if let Some(name) = &self.options.default_interface {
            return Some(name.clone());
        }
        if !self.options.auto_detect_interface {
            return None;
        }
        self.network
            .as_ref()?
            .default_interface()
            .ok()
            .flatten()
            .map(|link| link.name)
    }

    /// The interfaces a dial of these options leaves by, or `Selection::Default` for the routing
    /// table. `Err` when the options ask for a choice the host cannot make.
    fn select(&self, options: &NetworkOptions) -> Result<Selection, String> {
        let merged = self.options.network.merged(options);
        select(&merged, &NetworkOptions::default(), self.network.as_deref())
    }

    /// The type of the default interface, for the `network_type` condition.
    fn default_interface_type(&self) -> Result<Option<InterfaceType>, String> {
        let network = self
            .network
            .as_ref()
            .ok_or("the host's interfaces are not available")?;
        Ok(network.default_interface_kind()?.map(interface_type))
    }

    /// What kind of interface `name` is, if the host has it.
    fn interface_kind(&self, name: &str) -> Result<Option<InterfaceType>, String> {
        let network = self
            .network
            .as_ref()
            .ok_or("the host's interfaces are not available")?;
        Ok(network.interface_kind(name)?.map(interface_type))
    }

    /// The process behind a flow, if the host can tell.
    fn process(
        &self,
        network: ours_api::session::Network,
        source: std::net::SocketAddr,
        destination: Option<std::net::SocketAddr>,
    ) -> Result<Option<Process>, String> {
        let protocol = match network {
            ours_api::session::Network::Tcp => Protocol::Tcp,
            ours_api::session::Network::Udp => Protocol::Udp,
        };
        let network = self
            .network
            .as_ref()
            .ok_or("the socket table is not available")?;
        let process = network
            .process(protocol, source, destination)
            .map_err(|error| error.to_string())?;
        Ok(process.map(|process| Process {
            uid: process.uid,
            user: process.user,
            paths: process.paths,
        }))
    }

    /// The MAC and hostname a source address is known by.
    fn neighbour(&self, address: std::net::IpAddr) -> Result<Option<Neighbour>, String> {
        let network = self
            .network
            .as_ref()
            .ok_or("the neighbour table is not available")?;
        let found = network
            .neighbour(address, &self.options.lease_files)
            .map_err(|error| error.to_string())?;
        Ok(found.map(|neighbour| Neighbour {
            address: neighbour.address,
            mac: neighbour.mac,
            hostname: neighbour.hostname,
        }))
    }

    /// The addresses a neighbour's hostname answers at; none when the host's tables are not
    /// available.
    fn neighbour_addresses(&self, hostname: &str) -> Vec<std::net::IpAddr> {
        self.network
            .as_ref()
            .map(|network| network.addresses_of(hostname, &self.options.lease_files))
            .unwrap_or_default()
    }

    /// The addresses configured on the interface `name`.
    fn interface_addresses(&self, name: &str) -> Result<Vec<std::net::IpAddr>, String> {
        let network = self
            .network
            .as_ref()
            .ok_or("the interface table is not available")?;
        network.interface_addresses(name)
    }

    /// Every interface of the given kinds that is up, for `network_interface_address`.
    fn interfaces_of(
        &self,
        kinds: &[InterfaceType],
    ) -> Result<Vec<(String, InterfaceType, Vec<std::net::IpAddr>)>, String> {
        let network = self
            .network
            .as_ref()
            .ok_or("the interface table is not available")?;
        let snapshot = network.snapshot()?;
        let mut found = Vec::new();
        for link in snapshot.up() {
            let Some(kind) = network.interface_kind(&link.name)?.map(interface_type) else {
                continue;
            };
            if kinds.contains(&kind) {
                found.push((
                    link.name.clone(),
                    kind,
                    network.interface_addresses(&link.name)?,
                ));
            }
        }
        Ok(found)
    }

    /// The default interface's addresses, for `default_interface_address`.
    fn default_interface_addresses(&self) -> Result<Vec<std::net::IpAddr>, String> {
        let network = self
            .network
            .as_ref()
            .ok_or("the interface table is not available")?;
        let snapshot = network.snapshot()?;
        match snapshot.default_interface() {
            Some(link) => network.interface_addresses(&link.name),
            None => Ok(Vec::new()),
        }
    }

    /// Checks that the host offers what `needs` asks for, with a probe of each mechanism. The
    /// instance calls this once its rules are built: a rule that can never match is a
    /// configuration error, not a rule that silently passes.
    fn probe(&self, needs: ours_api::route::Needs) -> Result<(), String> {
        let network = match &self.network {
            Some(network) => network,
            // Nothing was read at start; each mechanism reports its own error when used, and a
            // rule that needs one is refused here.
            None if needs == ours_api::route::Needs::default() => return Ok(()),
            None => return Err("the host's network state is not available".to_string()),
        };
        if needs.process {
            ours_net_info::inet_diag::Connection::open().map_err(|error| {
                format!("find_process: the socket table is not available: {error}")
            })?;
        }
        if needs.neighbour {
            ours_net_info::netlink::neighbours().map_err(|error| {
                format!("find_neighbor: the neighbour table is not available: {error}")
            })?;
        }
        if needs.network_type {
            network
                .default_interface_kind()
                .map_err(|error| format!("network_type: {error}"))?;
        }
        Ok(())
    }

    /// Whether a strategy is configured that this host would have to choose interfaces for.
    fn selects_interfaces(&self, over: &NetworkOptions) -> bool {
        !self.options.network.merged(over).is_empty()
    }
}

impl std::fmt::Debug for SystemHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Host")
            .field("options", &self.options)
            .field("available", &self.network.is_some())
            .finish()
    }
}

/// The interfaces `options` dial from, where `over` are the options a connection's routing set.
///
/// `network_type` and `fallback_network_type` name kinds of interface, and a strategy says
/// which of the host's interfaces to take them from: `default` keeps the default route's
/// interface when it is of a named kind, `hybrid` takes every interface that is, `fallback`
/// takes the named ones first and the rest after the delay. A strategy of `default` with no
/// kinds named is the dialer's usual behaviour, `Selection::Default`.
///
/// `network` is the host's interfaces; `None` when they could not be read, which is an error
/// rather than an empty network: a strategy must not fall back to the default route quietly.
pub fn select(
    options: &NetworkOptions,
    over: &NetworkOptions,
    network: Option<&Network>,
) -> Result<Selection, String> {
    let merged = options.merged(over);
    let strategy = merged.strategy.unwrap_or(NetworkStrategy::Default);
    if strategy == NetworkStrategy::Default
        && merged.network_type.is_empty()
        && merged.fallback_network_type.is_empty()
    {
        return Ok(Selection::Default);
    }
    let network = network
        .ok_or_else(|| "network_strategy: the host's interfaces are not available".to_string())?;
    let snapshot = network
        .snapshot()
        .map_err(|error| format!("network_strategy: {error}"))?;
    let kind = |name: &str| network.interface_kind(name);
    let wanted = |kind: InterfaceKind, list: &[InterfaceType]| list.contains(&interface_type(kind));
    let kinds = |list: &[InterfaceType]| -> Vec<String> {
        snapshot
            .up()
            .into_iter()
            .filter(|link| {
                kind(&link.name)
                    .ok()
                    .flatten()
                    .is_some_and(|kind| wanted(kind, list))
            })
            .map(|link| link.name.clone())
            .collect()
    };
    let all = || -> Vec<String> {
        snapshot
            .up()
            .into_iter()
            .map(|link| link.name.clone())
            .collect()
    };
    let default_interface = snapshot.default_interface().map(|link| link.name.clone());
    let (primary, fallback) = match strategy {
        NetworkStrategy::Default => match &default_interface {
            // The default route's interface, when it is one of the kinds asked for.
            Some(name) if kinds(&merged.network_type).contains(name) => {
                (vec![name.clone()], Vec::new())
            }
            Some(_) => (Vec::new(), Vec::new()),
            None => (Vec::new(), Vec::new()),
        },
        NetworkStrategy::Hybrid => {
            if merged.network_type.is_empty() {
                (all(), Vec::new())
            } else {
                (kinds(&merged.network_type), Vec::new())
            }
        }
        NetworkStrategy::Fallback => {
            let primary = if merged.network_type.is_empty() {
                default_interface.iter().cloned().collect()
            } else {
                kinds(&merged.network_type)
            };
            let fallback = if merged.fallback_network_type.is_empty() {
                all()
                    .into_iter()
                    .filter(|name| !primary.contains(name))
                    .collect()
            } else {
                kinds(&merged.fallback_network_type)
                    .into_iter()
                    .filter(|name| !primary.contains(name))
                    .collect()
            };
            (primary, fallback)
        }
    };
    if primary.is_empty() && fallback.is_empty() {
        return Err(format!(
            "network_strategy: no available network interface for `{}`",
            strategy_name(strategy)
        ));
    }
    Ok(Selection::Interfaces { primary, fallback })
}

fn strategy_name(strategy: NetworkStrategy) -> &'static str {
    match strategy {
        NetworkStrategy::Default => "default",
        NetworkStrategy::Fallback => "fallback",
        NetworkStrategy::Hybrid => "hybrid",
    }
}

/// The configuration's spelling of an interface kind.
pub fn interface_type(kind: InterfaceKind) -> InterfaceType {
    match kind {
        InterfaceKind::Wifi => InterfaceType::WIFI,
        InterfaceKind::Cellular => InterfaceType::Cellular,
        InterfaceKind::Ethernet => InterfaceType::Ethernet,
        InterfaceKind::Other => InterfaceType::Other,
    }
}
