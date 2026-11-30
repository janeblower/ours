use std::collections::BTreeMap;

use ours_codec::Options;
use ours_config::options::{
    DialerOptions, InboundMultiplexOptions, ListenOptions, NetworkList, OutboundMultiplexOptions,
    ServerOptions,
};
use ours_tls_options::{InboundTLSOptionsContainer, OutboundTLSOptionsContainer};
use ours_transport_api::options::V2RayTransportOptions;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct TrojanInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub users: Vec<TrojanUser>,
    #[config(flatten)]
    pub tls: InboundTLSOptionsContainer,
    pub fallback: Option<ServerOptions>,
    pub fallback_for_alpn: BTreeMap<String, Option<ServerOptions>>,
    /// Ours: Xray's `fallbacks`, by server name, ALPN and path; `fallback` and
    /// `fallback_for_alpn` are rules of this list too.
    pub fallbacks: Vec<ours_proto::fallback::FallbackOptions>,
    pub multiplex: Option<InboundMultiplexOptions>,
    pub transport: Option<V2RayTransportOptions>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct TrojanUser {
    pub name: String,
    #[config(always)]
    pub password: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct TrojanOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    #[config(always)]
    pub password: String,
    pub network: NetworkList,
    #[config(flatten)]
    pub tls: OutboundTLSOptionsContainer,
    pub multiplex: Option<OutboundMultiplexOptions>,
    pub transport: Option<V2RayTransportOptions>,
}
