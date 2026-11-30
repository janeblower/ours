//! The `route` section apart from its rules and rule-sets: what the kernel and every dialer read.

use ours_api::options::{InterfaceType, NetworkStrategy};

use super::{DomainResolveOptions, FwMark};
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
    pub default_interface: String,
    pub default_mark: FwMark,
    pub default_domain_resolver: Option<DomainResolveOptions>,
    pub default_network_strategy: Option<NetworkStrategy>,
    pub default_network_type: Listable<InterfaceType>,
    pub default_fallback_network_type: Listable<InterfaceType>,
    pub default_fallback_delay: Duration,
    /// Ours: the `tcp_congestion` of dialers that set none.
    pub default_tcp_congestion: String,
    /// Ours: how long a half-closed TCP connection waits for the other way to move.
    pub tcp_half_close_timeout: Duration,
    pub default_http_client: String,
}
