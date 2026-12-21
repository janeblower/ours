use ours_codec::Options;
use ours_codec::types::{Duration, Listable};
use ours_config::options::{DialerOptions, ListenOptions, ServerOptions};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct AnyTLSInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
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
    pub password: String,
    pub idle_session: IdleSession,
    pub client_metadata: String,
}

/// How idle sessions are checked, closed and kept.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct IdleSession {
    pub check_interval: Duration,
    pub timeout: Duration,
    pub min: i64,
}
