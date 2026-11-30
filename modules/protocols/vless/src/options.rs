use ours_codec::Options;
use ours_config::options::{
    DialerOptions, InboundMultiplexOptions, ListenOptions, NetworkList, OutboundMultiplexOptions,
    ServerOptions,
};
use ours_tls_options::{InboundTLSOptionsContainer, OutboundTLSOptionsContainer};
use ours_transport_api::options::V2RayTransportOptions;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct VLESSInboundOptions {
    pub decryption: String,
    #[config(flatten)]
    pub listen: ListenOptions,
    pub users: Vec<VLESSUser>,
    #[config(flatten)]
    pub tls: InboundTLSOptionsContainer,
    pub multiplex: Option<InboundMultiplexOptions>,
    pub transport: Option<V2RayTransportOptions>,
    /// Ours: Xray's `fallbacks`, by server name, ALPN and path.
    pub fallbacks: Vec<ours_proto::fallback::FallbackOptions>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct VLESSUser {
    pub name: String,
    #[config(always)]
    pub uuid: String,
    pub flow: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct VLESSOutboundOptions {
    pub encryption: String,
    pub encryption_cipher: String,
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    #[config(always)]
    pub uuid: String,
    pub flow: String,
    pub network: NetworkList,
    #[config(flatten)]
    pub tls: OutboundTLSOptionsContainer,
    pub multiplex: Option<OutboundMultiplexOptions>,
    pub transport: Option<V2RayTransportOptions>,
    pub packet_encoding: Option<String>,
}
