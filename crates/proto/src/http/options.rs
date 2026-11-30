use ours_codec::Options;
use ours_codec::types::User;
use ours_config::options::{DomainResolveOptions, ListenOptions};
use ours_tls_options::InboundTLSOptionsContainer;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct HTTPMixedInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub users: Vec<User>,
    pub domain_resolver: Option<DomainResolveOptions>,
    pub set_system_proxy: bool,
    #[config(flatten)]
    pub tls: InboundTLSOptionsContainer,
}
