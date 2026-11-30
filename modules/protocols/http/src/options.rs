use ours_codec::Options;
use ours_codec::types::HttpHeader;
use ours_config::options::{DialerOptions, ServerOptions};
use ours_tls_options::OutboundTLSOptionsContainer;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct HTTPOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    pub username: String,
    pub password: String,
    #[config(flatten)]
    pub tls: OutboundTLSOptionsContainer,
    pub path: String,
    pub headers: HttpHeader,
}
