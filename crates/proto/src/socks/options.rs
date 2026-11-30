use ours_codec::Options;
use ours_codec::types::User;
use ours_config::options::{DomainResolveOptions, ListenOptions};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct SocksInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub users: Vec<User>,
    pub domain_resolver: Option<DomainResolveOptions>,
}
