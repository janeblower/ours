use ours_codec::Options;
use ours_config::options::{DialerOptions, NetworkList, ServerOptions, UDPOverTCPOptions};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct SOCKSOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    pub version: String,
    pub username: String,
    pub password: String,
    pub network: NetworkList,
    pub udp_over_tcp: Option<UDPOverTCPOptions>,
}
