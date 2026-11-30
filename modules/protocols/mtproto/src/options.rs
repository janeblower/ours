use ours_codec::Options;
use ours_config::options::ListenOptions;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct MtprotoInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub users: Vec<MtprotoUser>,
    /// Connect to the datacenters over IPv6 rather than IPv4.
    pub ipv6: bool,
    pub fallbacks: Vec<ours_proto::fallback::FallbackOptions>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct MtprotoUser {
    pub name: String,
    /// 32 hex digits, or a client's whole `ee` secret: `ee`, those digits, the domain in hex.
    #[config(always)]
    pub secret: String,
}
