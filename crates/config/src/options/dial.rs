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
    #[config(rename = "interface")]
    pub bind_interface: String,
    pub bind: Bind,
    pub protect_path: String,
    #[config(rename = "fwmark")]
    pub routing_mark: FwMark,
    pub reuse_addr: bool,
    #[config(reference = "network_namespace")]
    pub netns: String,
    pub connect_timeout: Duration,
    pub tcp: Tcp,
    pub udp: DialUdp,
    pub domain_resolver: Option<DomainResolveOptions>,
    pub interfaces: Interfaces,
    pub fallback_delay: Duration,
    /// Deprecated: migrated to `domain_resolver`.
    pub domain_strategy: DomainStrategy,
}

/// The source addresses a dialer binds to, and whether the port waits for `connect`.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Bind {
    pub inet4: Option<Addr>,
    pub inet6: Option<Addr>,
    pub no_port: bool,
}

/// The choice of interface by network type: the strategy, the types and the types to fall back
/// to. `fallback_delay` stays beside it: it also delays the second address family.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Interfaces {
    pub strategy: Option<NetworkStrategy>,
    #[config(rename = "type")]
    pub types: Listable<InterfaceType>,
    pub fallback: Listable<InterfaceType>,
}

/// The shared `tcp` block, the same on both sides.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Tcp {
    pub fast_open: bool,
    pub multi_path: bool,
    /// Ours: `TCP_CONGESTION`.
    pub congestion: String,
    pub keep_alive: KeepAlive,
}

/// TCP keep-alive: `false`, or `{idle, interval}`.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct KeepAlive {
    #[config(skip)]
    pub off: bool,
    pub idle: Duration,
    pub interval: Duration,
}

impl Decode for KeepAlive {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match node.value {
            Value::Bool(false) => {
                self.off = true;
                Ok(())
            }
            Value::Bool(true) => {
                Err(cx.error(node, "keep_alive: `false`, or the block `{idle, interval}`"))
            }
            _ => decode_struct(self, node, cx),
        }
    }
}

impl Encode for KeepAlive {
    fn encode(&self) -> Value {
        if self.off {
            Value::Bool(false)
        } else {
            encode_struct(self)
        }
    }

    fn is_empty_value(&self) -> bool {
        *self == KeepAlive::default()
    }
}

/// The shared `udp` block of a dialer.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct DialUdp {
    pub fragment: Option<bool>,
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
