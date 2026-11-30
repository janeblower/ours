use ours_json::{Node, Value};

use super::DNSRule;
use ours_api::options::DomainStrategy;
use ours_codec::types::{
    Duration, HttpHeader, IpAddr, Listable, Prefix, Prefixable, RawJson, TypedMap,
};
use ours_codec::{
    Cx, Decode, Encode, Options, Result, decode_struct, encode_struct, goany, typed, typed_options,
};
use ours_config::options::DialerOptions;
use ours_tls_options::OutboundTLSOptionsContainer;

const LEGACY_DNS_FAKEIP_REMOVED_MESSAGE: &str =
    "legacy DNS fakeip options are no longer supported, use a DNS server of type `fakeip`";
const LEGACY_DNS_SERVER_REMOVED_MESSAGE: &str =
    "legacy DNS server formats are no longer supported, give each server a `type`";

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RawDNSOptions {
    pub servers: Vec<DNSServerOptions>,
    pub rules: Vec<DNSRule>,
    #[config(reference = "dns_server")]
    pub r#final: String,
    pub reverse_mapping: bool,
    #[config(flatten)]
    pub client: DNSClientOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode)]
pub struct DNSOptions {
    #[config(flatten)]
    pub raw: RawDNSOptions,
    /// What the native form keeps from the filters (`crate::filter::POINT`).
    #[config(skip)]
    pub skip_filter: SkipFilter,
}

/// The upstreams, by tag, and the rules, by index, whose queries skip the filters.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SkipFilter {
    pub upstreams: Vec<String>,
    pub rules: Vec<usize>,
}

impl SkipFilter {
    pub fn is_empty(&self) -> bool {
        self.upstreams.is_empty() && self.rules.is_empty()
    }

    /// As the router part of a reload sees it.
    pub fn encode(&self) -> Value {
        let upstreams = self
            .upstreams
            .iter()
            .map(|tag| Node::new(Value::String(tag.clone())))
            .collect();
        let rules = self
            .rules
            .iter()
            .map(|index| Node::new(Value::Number((*index as u64).into())))
            .collect();
        Value::Array(vec![
            Node::new(Value::Array(upstreams)),
            Node::new(Value::Array(rules)),
        ])
    }
}

impl ours_codec::References for SkipFilter {}

#[derive(Options, Clone, Debug, Default, PartialEq)]
struct RemovedLegacyDNSOptions {
    fakeip: RawJson,
}

impl Decode for DNSOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut legacy = RemovedLegacyDNSOptions::default();
        typed::decode_plain(&mut legacy, node, cx)?;
        if legacy.fakeip.0.is_some() {
            return Err(cx.error(node, LEGACY_DNS_FAKEIP_REMOVED_MESSAGE));
        }
        typed::decode_excluded::<RemovedLegacyDNSOptions, _>(&mut self.raw, node, cx)
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct DNSClientOptions {
    pub strategy: DomainStrategy,
    pub timeout: Duration,
    pub disable_cache: bool,
    pub disable_expire: bool,
    /// Deprecated.
    pub independent_cache: bool,
    pub cache_capacity: u32,
    pub optimistic: Option<OptimisticDNSOptions>,
    pub client_subnet: Option<Prefixable>,
}

/// `optimistic`: `true`/`false`, or an object when a timeout is set.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct OptimisticDNSOptions {
    pub enabled: bool,
    pub timeout: Duration,
}

impl Decode for OptimisticDNSOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        if self.enabled.decode(node, cx).is_ok() {
            return Ok(());
        }
        cx.with_disallow(true, |cx| decode_struct(self, node, cx))
    }
}

impl Encode for OptimisticDNSOptions {
    fn encode(&self) -> Value {
        if self.timeout.0 == 0 {
            Value::Bool(self.enabled)
        } else {
            encode_struct(self)
        }
    }
}

typed_options! {
    #[allow(clippy::large_enum_variant, reason = "decoded once per configuration and kept by value like in Go")]
    pub enum DNSTransportOptions {
        "tcp" => TCP(RemoteDNSServerOptions),
        "udp" => UDP(RemoteDNSServerOptions),
        "tls" => TLS(RemoteTLSDNSServerOptions),
        "https" => HTTPS(RemoteHTTPSDNSServerOptions),
        "hosts" => Hosts(HostsDNSServerOptions),
        "local" => Local(LocalDNSServerOptions),
        "mdns" => MDNS(MDNSDNSServerOptions),
        "fakeip" => FakeIP(FakeIPDNSServerOptions),
        "quic" => QUIC(RemoteTLSDNSServerOptions),
        "h3" => HTTP3(RemoteHTTPSDNSServerOptions),
        "dhcp" => DHCP(DHCPDNSServerOptions),
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct DNSServerOptions {
    #[config(rename = "type")]
    pub type_name: String,
    pub tag: String,
    #[config(skip)]
    pub options: Option<DNSTransportOptions>,
}

impl Decode for DNSServerOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        if matches!(self.type_name.as_str(), "" | "legacy") {
            return Err(cx.error(node, LEGACY_DNS_SERVER_REMOVED_MESSAGE));
        }
        let mut options = DNSTransportOptions::create(&self.type_name).ok_or_else(|| {
            cx.error(
                node,
                format_args!("unknown transport type: {}", self.type_name),
            )
        })?;
        typed::decode_excluded::<DNSServerOptions, _>(&mut options, node, cx)?;
        self.options = Some(options);
        Ok(())
    }
}

impl Encode for DNSServerOptions {
    fn encode(&self) -> Value {
        match &self.options {
            Some(options) => goany::merge([encode_struct(self), options.encode()]),
            None => encode_struct(self),
        }
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct DNSServerAddressOptions {
    #[config(always)]
    pub server: String,
    pub server_port: u16,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct HostsDNSServerOptions {
    pub path: Listable<String>,
    pub predefined: Option<TypedMap<String, Listable<IpAddr>>>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RawLocalDNSServerOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct LocalDNSServerOptions {
    #[config(flatten)]
    pub raw: RawLocalDNSServerOptions,
    pub prefer_go: bool,
    pub neighbor_domain: Listable<String>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RemoteDNSServerOptions {
    #[config(flatten)]
    pub local: RawLocalDNSServerOptions,
    #[config(flatten)]
    pub address: DNSServerAddressOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RemoteTLSDNSServerOptions {
    #[config(flatten)]
    pub remote: RemoteDNSServerOptions,
    #[config(flatten)]
    pub tls: OutboundTLSOptionsContainer,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RemoteHTTPSDNSServerOptions {
    #[config(flatten)]
    pub remote: RemoteTLSDNSServerOptions,
    pub path: String,
    pub method: String,
    pub headers: HttpHeader,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct FakeIPDNSServerOptions {
    pub inet4_range: Option<Prefix>,
    pub inet6_range: Option<Prefix>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct DHCPDNSServerOptions {
    #[config(flatten)]
    pub local: LocalDNSServerOptions,
    pub interface: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct MDNSDNSServerOptions {
    #[config(flatten)]
    pub local: LocalDNSServerOptions,
    pub interface: Listable<String>,
}
