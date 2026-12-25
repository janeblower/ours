use ours_codec::Options;
use ours_codec::types::Duration;
use ours_config::options::{DialerOptions, ListenOptions, NetworkList, QUICOptions, ServerOptions};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct TUICInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub users: Vec<TUICUser>,
    pub congestion_control: String,
    pub auth_timeout: Duration,
    pub zero_rtt_handshake: bool,
    pub heartbeat: Duration,
    pub quic: QUICOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct TUICUser {
    pub name: String,
    pub uuid: String,
    pub password: String,
    /// `false` keeps the entry and refuses who signs in with it.
    pub enabled: Option<bool>,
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
    pub quic: QUICOptions,
}
