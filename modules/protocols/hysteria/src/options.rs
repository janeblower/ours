use ours_codec::Options;
use ours_codec::types::{ByteSlice, Duration, Listable, NetworkBytesCompat};
use ours_config::options::{DialerOptions, ListenOptions, NetworkList, QUICOptions, ServerOptions};
use ours_tls_options::{InboundTLSOptionsContainer, OutboundTLSOptionsContainer};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct HysteriaInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub up: Option<NetworkBytesCompat>,
    pub up_mbps: i64,
    pub down: Option<NetworkBytesCompat>,
    pub down_mbps: i64,
    pub obfs: String,
    pub users: Vec<HysteriaUser>,
    /// Deprecated: use QUIC fields instead.
    #[config(rename = "recv_window_conn")]
    pub receive_window_conn: u64,
    /// Deprecated: use QUIC fields instead.
    #[config(rename = "recv_window_client")]
    pub receive_window_client: u64,
    /// Deprecated: use QUIC fields instead.
    pub max_conn_client: i64,
    /// Deprecated: use QUIC fields instead.
    pub disable_mtu_discovery: bool,
    #[config(flatten)]
    pub tls: InboundTLSOptionsContainer,
    #[config(flatten)]
    pub quic: QUICOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct HysteriaUser {
    pub name: String,
    pub auth: ByteSlice,
    #[config(rename = "auth_str")]
    pub auth_string: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct HysteriaOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    pub server_ports: Listable<String>,
    pub hop_interval: Duration,
    pub up: Option<NetworkBytesCompat>,
    pub up_mbps: i64,
    pub down: Option<NetworkBytesCompat>,
    pub down_mbps: i64,
    pub obfs: String,
    pub auth: ByteSlice,
    #[config(rename = "auth_str")]
    pub auth_string: String,
    /// Deprecated: use QUIC fields instead.
    #[config(rename = "recv_window_conn")]
    pub receive_window_conn: u64,
    /// Deprecated: use QUIC fields instead.
    #[config(rename = "recv_window")]
    pub receive_window: u64,
    /// Deprecated: use QUIC fields instead.
    pub disable_mtu_discovery: bool,
    pub network: NetworkList,
    #[config(flatten)]
    pub tls: OutboundTLSOptionsContainer,
    #[config(flatten)]
    pub quic: QUICOptions,
}
