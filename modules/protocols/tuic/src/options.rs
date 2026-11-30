use ours_codec::Options;
use ours_codec::types::Duration;
use ours_config::options::{DialerOptions, ListenOptions, NetworkList, QUICOptions, ServerOptions};
use ours_tls_options::{InboundTLSOptionsContainer, OutboundTLSOptionsContainer};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct TUICInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub users: Vec<TUICUser>,
    pub congestion_control: String,
    pub auth_timeout: Duration,
    pub zero_rtt_handshake: bool,
    pub heartbeat: Duration,
    #[config(flatten)]
    pub tls: InboundTLSOptionsContainer,
    #[config(flatten)]
    pub quic: QUICOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct TUICUser {
    pub name: String,
    pub uuid: String,
    pub password: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct TUICOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    pub uuid: String,
    pub password: String,
    pub congestion_control: String,
    pub udp_relay_mode: String,
    pub udp_over_stream: bool,
    pub zero_rtt_handshake: bool,
    pub heartbeat: Duration,
    pub network: NetworkList,
    #[config(flatten)]
    pub tls: OutboundTLSOptionsContainer,
    #[config(flatten)]
    pub quic: QUICOptions,
}
