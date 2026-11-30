//! The host behind routing: the interfaces a dial may leave by, and the process and neighbour a
//! connection comes from.
//!
//! [`Host`] is built once per configuration from its route options and installed on the dialers
//! and the rules the instance builds. A condition or a strategy that needs a mechanism the host
//! does not offer is refused when the component is built, rather than matching
//! nothing at run time.

use std::sync::Arc;

use crate::options::InterfaceType;
use crate::session::{Network, Process};

use crate::network::NetworkOptions;

/// What routing needs from the host, as its configuration asks for it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HostOptions {
    /// `route.find_process`: look the process up even without a rule that needs it.
    pub find_process: bool,
    /// `route.find_neighbor`: the same for neighbours.
    pub find_neighbor: bool,
    /// `route.dhcp_lease_files`, else the ones of `ours_net_info::DEFAULT_LEASE_FILES`.
    pub lease_files: Vec<String>,
    /// `route.auto_detect_interface`: send dials out of the current default interface.
    pub auto_detect_interface: bool,
    /// `route.default_interface`: the interface every dial leaves by.
    pub default_interface: Option<String>,
    /// `route.default_network_strategy` and the lists after it.
    pub network: NetworkOptions,
    /// `route.default_tcp_congestion`.
    pub tcp_congestion: Option<String>,
}

/// A local address as the host's neighbour tables know it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbour {
    pub address: std::net::IpAddr,
    pub mac: Option<[u8; 6]>,
    pub hostname: Option<String>,
}

/// Host settings a dialer sees. Reload updates a retained dialer only after commit.
#[derive(Default)]
pub struct HostCell(arc_swap::ArcSwapOption<Arc<dyn Host>>);

impl HostCell {
    pub fn get(&self) -> Option<Arc<dyn Host>> {
        self.0.load().as_deref().cloned()
    }

    pub fn set(&self, host: Option<Arc<dyn Host>>) {
        self.0.store(host.map(Arc::new));
    }
}

/// Host information and routing decisions used by modules.
pub trait Host: Send + Sync + std::fmt::Debug {
    fn options(&self) -> &HostOptions;

    /// Whether `address` is one of the host's own; `false` when its interfaces cannot be read.
    fn is_own_address(&self, address: std::net::IpAddr) -> bool;

    /// The interface a dial leaves by: `default_interface`, else the current default route's
    /// interface when `auto_detect_interface` asks for it. Read per dial, so an interface that
    /// changed under the process is the one the next connection leaves by.
    fn bind_interface(&self) -> Option<String>;

    /// The interfaces a dial of these options leaves by, or `Selection::Default` for the routing
    /// table. `Err` when the options ask for a choice the host cannot make.
    fn select(&self, options: &NetworkOptions) -> Result<crate::network::Selection, String>;

    /// The type of the default interface, for the `network_type` condition.
    fn default_interface_type(&self) -> Result<Option<InterfaceType>, String>;

    /// What kind of interface `name` is, if the host has it.
    fn interface_kind(&self, name: &str) -> Result<Option<InterfaceType>, String>;

    /// The process behind a flow, if the host can tell.
    fn process(
        &self,
        network: Network,
        source: std::net::SocketAddr,
        destination: Option<std::net::SocketAddr>,
    ) -> Result<Option<Process>, String>;

    /// The MAC and hostname a source address is known by.
    fn neighbour(&self, address: std::net::IpAddr) -> Result<Option<Neighbour>, String>;

    /// The addresses a neighbour's hostname answers at; none when the host's tables are not
    /// available.
    fn neighbour_addresses(&self, hostname: &str) -> Vec<std::net::IpAddr>;

    /// The addresses configured on the interface `name`.
    fn interface_addresses(&self, name: &str) -> Result<Vec<std::net::IpAddr>, String>;

    /// Every interface of the given kinds that is up, for `network_interface_address`.
    fn interfaces_of(
        &self,
        kinds: &[InterfaceType],
    ) -> Result<Vec<(String, InterfaceType, Vec<std::net::IpAddr>)>, String>;

    /// The default interface's addresses, for `default_interface_address`.
    fn default_interface_addresses(&self) -> Result<Vec<std::net::IpAddr>, String>;

    /// Checks that the host offers what `needs` asks for, with a probe of each mechanism. The
    /// instance calls this once its rules are built: a rule that can never match is a
    /// configuration error, not a rule that silently passes.
    fn probe(&self, needs: crate::route::Needs) -> Result<(), String>;

    /// Whether a strategy is configured that this host would have to choose interfaces for.
    fn selects_interfaces(&self, over: &NetworkOptions) -> bool;
}
