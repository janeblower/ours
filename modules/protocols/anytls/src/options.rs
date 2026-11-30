use ours_codec::Options;
use ours_codec::types::{Duration, Listable};
use ours_config::options::{DialerOptions, ListenOptions, ServerOptions};
use ours_tls_options::{InboundTLSOptionsContainer, OutboundTLSOptionsContainer};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct AnyTLSInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    #[config(flatten)]
    pub tls: InboundTLSOptionsContainer,
    pub users: Vec<AnyTLSUser>,
    pub padding_scheme: Listable<String>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct AnyTLSUser {
    pub name: String,
    pub password: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct AnyTLSOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    #[config(flatten)]
    pub tls: OutboundTLSOptionsContainer,
    pub password: String,
    pub idle_session_check_interval: Duration,
    pub idle_session_timeout: Duration,
    pub min_idle_session: i64,
    pub client_metadata: String,
}
