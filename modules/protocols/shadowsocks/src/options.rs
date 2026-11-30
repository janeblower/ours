use ours_codec::Options;
use ours_config::options::{
    DialerOptions, InboundMultiplexOptions, ListenOptions, NetworkList, OutboundMultiplexOptions,
    ServerOptions, UDPOverTCPOptions,
};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct ShadowsocksInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub network: NetworkList,
    #[config(always)]
    pub method: String,
    pub password: String,
    pub users: Vec<ShadowsocksUser>,
    pub destinations: Vec<ShadowsocksDestination>,
    pub multiplex: Option<InboundMultiplexOptions>,
    pub managed: bool,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct ShadowsocksUser {
    pub name: String,
    #[config(always)]
    pub password: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct ShadowsocksDestination {
    pub name: String,
    #[config(always)]
    pub password: String,
    #[config(flatten)]
    pub server: ServerOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct ShadowsocksOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    #[config(always)]
    pub method: String,
    pub password: String,
    pub plugin: String,
    #[config(rename = "plugin_opts")]
    pub plugin_options: String,
    pub network: NetworkList,
    pub udp_over_tcp: Option<UDPOverTCPOptions>,
    pub multiplex: Option<OutboundMultiplexOptions>,
}
