//! The `route` section apart from its rules and rule-sets: what the kernel and every dialer read.

use super::{DomainResolveOptions, FwMark, Interfaces};
use ours_codec::Options;
use ours_codec::types::{Duration, Listable};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RouteOptions {
    #[config(reference = "outbound")]
    pub r#final: String,
    pub find_process: bool,
    pub find_neighbor: bool,
    pub dhcp_lease_files: Listable<String>,
    pub auto_detect_interface: bool,
    pub override_android_vpn: bool,
    pub default_domain_resolver: Option<DomainResolveOptions>,
    pub dial: RouteDial,
    /// Ours: how long a half-closed TCP connection waits for the other way to move.
    pub tcp_half_close_timeout: Duration,
    pub default_http_client: String,
}

/// `route.dial`: what the sockets the core opens dial with unless their own `dial` says otherwise.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct RouteDial {
    pub interface: String,
    pub fwmark: FwMark,
    pub interfaces: Interfaces,
    pub tcp: RouteTcp,
    pub fallback_delay: Duration,
}

/// `route.dial.tcp`.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct RouteTcp {
    /// Ours: the congestion control of dialers that set none.
    pub congestion: String,
}
