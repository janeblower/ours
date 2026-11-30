//! How a dial chooses between the host's network interfaces, as the options and a route
//! rule set it.

use std::time::Duration;

use crate::options::{InterfaceType, NetworkStrategy};

/// `network_strategy` and the lists around it: how a dial chooses between network interfaces.
///
/// The interfaces themselves are the [`Host`](crate::host::Host)'s, which the instance fills with the host's
/// tables. A selection is `default` (whatever the routing table gives), a strategy over the
/// interfaces the host has, or nothing when the host cannot be read — which the dialer reports
/// as the error it is instead of dialing by the wrong interface.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NetworkOptions {
    pub strategy: Option<NetworkStrategy>,
    pub network_type: Vec<InterfaceType>,
    pub fallback_network_type: Vec<InterfaceType>,
    pub fallback_delay: Option<Duration>,
}

/// What [`Host::select`](crate::host::Host::select) chose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection {
    /// Dial by the routing table, as without these options: no strategy asked for an interface.
    Default,
    /// These interfaces, the primary ones first; the fallback ones are dialed after the delay.
    Interfaces {
        primary: Vec<String>,
        fallback: Vec<String>,
    },
}

impl NetworkOptions {
    /// Whether any of them would change a dial.
    pub fn is_empty(&self) -> bool {
        self.strategy
            .is_none_or(|strategy| strategy == NetworkStrategy::Default)
            && self.network_type.is_empty()
            && self.fallback_network_type.is_empty()
    }

    /// The options a connection's routing set, over those of the dialer.
    pub fn merged(&self, over: &NetworkOptions) -> NetworkOptions {
        NetworkOptions {
            strategy: over.strategy.or(self.strategy),
            network_type: if over.network_type.is_empty() {
                self.network_type.clone()
            } else {
                over.network_type.clone()
            },
            fallback_network_type: if over.fallback_network_type.is_empty() {
                self.fallback_network_type.clone()
            } else {
                over.fallback_network_type.clone()
            },
            fallback_delay: over.fallback_delay.or(self.fallback_delay),
        }
    }
}
