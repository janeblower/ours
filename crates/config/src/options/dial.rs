//! How an outbound dials: the members of its `dial` block.

use ours_codec::types::{Addr, Duration, Listable, Prefixable};
use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct, encode_struct};
use ours_json::{Node, Value};

use ours_api::options::{DomainStrategy, InterfaceType, NetworkStrategy};

use super::FwMark;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct DialerOptions {
    #[config(reference = "outbound")]
    pub detour: String,
    #[config(flatten)]
    pub dialer: AbstractDialerOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct AbstractDialerOptions {
    pub bind_interface: String,
    pub inet4_bind_address: Option<Addr>,
    pub inet6_bind_address: Option<Addr>,
    pub bind_address_no_port: bool,
    pub protect_path: String,
    pub routing_mark: FwMark,
    pub reuse_addr: bool,
    #[config(reference = "network_namespace")]
    pub netns: String,
    pub connect_timeout: Duration,
    pub tcp_fast_open: bool,
    pub tcp_multi_path: bool,
    /// Ours: `TCP_CONGESTION`.
    pub tcp_congestion: String,
    pub disable_tcp_keep_alive: bool,
    pub tcp_keep_alive: Duration,
    pub tcp_keep_alive_interval: Duration,
    pub udp_fragment: Option<bool>,
    pub domain_resolver: Option<DomainResolveOptions>,
    pub network_strategy: Option<NetworkStrategy>,
    pub network_type: Listable<InterfaceType>,
    pub fallback_network_type: Listable<InterfaceType>,
    pub fallback_delay: Duration,
    /// Deprecated: migrated to `domain_resolver`.
    pub domain_strategy: DomainStrategy,
}

/// `DomainResolveOptions`: a DNS server tag, or an object when more than the server is set.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct DomainResolveOptions {
    #[config(always)]
    #[config(reference = "dns_server")]
    pub server: String,
    pub timeout: Duration,
    pub strategy: DomainStrategy,
    pub disable_cache: bool,
    pub disable_optimistic_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub client_subnet: Option<Prefixable>,
}

impl Decode for DomainResolveOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        // A plain `json.Unmarshal` into a string first; `null` sets the empty server.
        let mut server = String::new();
        if server.decode(node, cx).is_ok() {
            self.server = server;
            return Ok(());
        }
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        if self.server.is_empty() {
            return Err(cx.error(node, "empty domain_resolver.server"));
        }
        Ok(())
    }
}

impl Encode for DomainResolveOptions {
    fn encode(&self) -> Value {
        if self.server.is_empty() {
            Value::Object(Vec::new())
        } else if *self
            == (DomainResolveOptions {
                server: self.server.clone(),
                ..Default::default()
            })
        {
            Value::String(self.server.clone())
        } else {
            encode_struct(self)
        }
    }
}
