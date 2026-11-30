use ours_api::options::UDPNATBehavior;
use ours_codec::Options;
use ours_codec::types::{Listable, Prefixable};
use ours_config::options::{ListenOptions, NetworkList};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct TProxyInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub network: NetworkList,
    pub udp_mapping: UDPNATBehavior,
    pub udp_filtering: UDPNATBehavior,
    pub udp_nat_max: u32,
    pub auto_nft: Option<AutoNftOptions>,
}

/// `auto_nft`: the nftables table and policy routing that send traffic to this inbound, an
/// extension of this implementation. The loader writes every field out.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct AutoNftOptions {
    pub interfaces: Listable<String>,
    /// `rules` or `all`.
    pub capture: String,
    pub router: bool,
    pub dns: bool,
    pub exclude: Listable<Prefixable>,
    pub fakeip_for_direct: bool,
    pub mark: u32,
    pub mark_mask: u32,
    pub route_table: u32,
}
