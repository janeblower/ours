use ours_api::options::UDPNATBehavior;
use ours_codec::Options;
use ours_codec::types::{Addr, Listable, Prefix};
use ours_config::options::{FwMark, UDPTimeoutCompat};

/// sing-box's `TunInboundOptions`; the UDP NAT fields come from the `nat` block.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct TunInboundOptions {
    pub interface_name: String,
    pub netns: String,
    pub mtu: u32,
    pub address: Listable<Prefix>,
    pub dns_mode: String,
    pub dns_address: Listable<Addr>,
    pub auto_route: bool,
    pub iproute2_table_index: u32,
    pub iproute2_rule_index: u32,
    pub auto_redirect: bool,
    pub auto_redirect_input_mark: FwMark,
    pub auto_redirect_output_mark: FwMark,
    pub auto_redirect_reset_mark: FwMark,
    pub auto_redirect_nfqueue: u16,
    pub auto_redirect_iproute2_fallback_rule_index: u32,
    pub exclude_mptcp: bool,
    pub loopback_address: Listable<Addr>,
    pub strict_route: bool,
    pub route_address: Listable<Prefix>,
    #[config(reference = "rule_set")]
    pub route_address_set: Listable<String>,
    pub route_exclude_address: Listable<Prefix>,
    #[config(reference = "rule_set")]
    pub route_exclude_address_set: Listable<String>,
    pub include_interface: Listable<String>,
    pub exclude_interface: Listable<String>,
    pub include_uid: Listable<u32>,
    pub include_uid_range: Listable<String>,
    pub exclude_uid: Listable<u32>,
    pub exclude_uid_range: Listable<String>,
    pub include_mac_address: Listable<String>,
    pub exclude_mac_address: Listable<String>,
    pub udp_timeout: UDPTimeoutCompat,
    pub udp_mapping: UDPNATBehavior,
    pub udp_filtering: UDPNATBehavior,
    pub udp_nat_max: u32,
    /// `system`, `gvisor` or `mixed`: the stack is always the system one.
    pub stack: String,
}
