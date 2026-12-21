//! The loaded configuration laid out as sing-box options, for the checks that read what the
//! modules decoded in those terms.

use ours_api::config::Blocks;
use ours_api::options::ReloadPolicy;
use ours_codec::{
    Cx, Decode, Encode, Options, Result, decode_struct, encode_struct, goany, typed, typed_options,
};
use ours_config::options::{CacheFileOptions, LogOptions, ReloadOptions};
use ours_http_config::HTTPClient;

use super::option::*;
use ours_dns_types::options::DNSOptions;
use ours_json::{Member, Node, Value};
use ours_mod_dial::NetworkNamespace;
use ours_mod_ntp::NTPOptions;
use ours_mod_tls::CertificateOptions;

// The inbounds and the outbounds as sing-box writes them, one type for all protocols: what the
// checks of the loader read a loaded configuration back as.
typed_options! {
    #[allow(clippy::large_enum_variant, reason = "decoded once per configuration and kept by value like in Go")]
    pub enum InboundOptions {
        "direct" => Direct(DirectInboundOptions),
        "socks" => Socks(SocksInboundOptions),
        "http" => HTTP(HTTPMixedInboundOptions),
        "mixed" => Mixed(HTTPMixedInboundOptions),
        "vless" => VLESS(VLESSInboundOptions),
        "shadowsocks" => Shadowsocks(ShadowsocksInboundOptions),
        "trojan" => Trojan(TrojanInboundOptions),
        "shadowtls" => ShadowTLS(ShadowTLSInboundOptions),
        "anytls" => AnyTLS(AnyTLSInboundOptions),
        "hysteria" => Hysteria(HysteriaInboundOptions),
        "tuic" => TUIC(TUICInboundOptions),
        "hysteria2" => Hysteria2(Hysteria2InboundOptions),
    }
}

impl InboundOptions {
    /// The listen options of the types that embed them.
    pub fn listen(&self) -> Option<&ListenOptions> {
        match self {
            InboundOptions::Direct(options) => Some(&options.listen),
            InboundOptions::Socks(options) => Some(&options.listen),
            InboundOptions::HTTP(options) | InboundOptions::Mixed(options) => Some(&options.listen),
            InboundOptions::VLESS(options) => Some(&options.listen),
            InboundOptions::Shadowsocks(options) => Some(&options.listen),
            InboundOptions::Trojan(options) => Some(&options.listen),
            InboundOptions::ShadowTLS(options) => Some(&options.listen),
            InboundOptions::AnyTLS(options) => Some(&options.listen),
            InboundOptions::Hysteria(options) => Some(&options.listen),
            InboundOptions::TUIC(options) => Some(&options.listen),
            InboundOptions::Hysteria2(options) => Some(&options.listen),
        }
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct Inbound {
    #[config(rename = "type", always)]
    pub type_name: String,
    pub tag: String,
    pub reload: Option<ReloadPolicy>,
    pub tls: Option<InboundTLSOptions>,
    #[config(skip)]
    pub options: Option<InboundOptions>,
}

impl Decode for Inbound {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        let mut options = InboundOptions::create(&self.type_name).ok_or_else(|| {
            cx.error(
                node,
                format_args!("unknown inbound type: {}", self.type_name),
            )
        })?;
        typed::decode_excluded::<Inbound, _>(&mut options, node, cx)?;
        self.options = Some(options);
        Ok(())
    }
}

impl Encode for Inbound {
    fn encode(&self) -> Value {
        match &self.options {
            Some(options) => goany::merge([encode_struct(self), options.encode()]),
            None => encode_struct(self),
        }
    }
}

typed_options! {
    #[allow(clippy::large_enum_variant, reason = "decoded once per configuration and kept by value like in Go")]
    pub enum OutboundOptions {
        "direct" => Direct(DirectOutboundOptions),
        "block" => Block(StubOptions),
        "dns" => DNS(StubOptions),
        "socks" => SOCKS(SOCKSOutboundOptions),
        "http" => HTTP(HTTPOutboundOptions),
        "vless" => VLESS(VLESSOutboundOptions),
        "shadowsocks" => Shadowsocks(ShadowsocksOutboundOptions),
        "trojan" => Trojan(TrojanOutboundOptions),
        "shadowtls" => ShadowTLS(ShadowTLSOutboundOptions),
        "anytls" => AnyTLS(AnyTLSOutboundOptions),
        "hysteria" => Hysteria(HysteriaOutboundOptions),
        "tuic" => TUIC(TUICOutboundOptions),
        "hysteria2" => Hysteria2(Hysteria2OutboundOptions),
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct Outbound {
    #[config(rename = "type", always)]
    pub type_name: String,
    pub tag: String,
    pub reload: Option<ReloadPolicy>,
    pub tls: Option<OutboundTLSOptions>,
    #[config(skip)]
    pub options: Option<OutboundOptions>,
}

impl Decode for Outbound {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        if self.type_name == "dns" {
            return Err(cx.error(node, "dns outbound is deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use rule actions instead"));
        }
        let mut options = OutboundOptions::create(&self.type_name).ok_or_else(|| {
            cx.error(
                node,
                format_args!("unknown outbound type: {}", self.type_name),
            )
        })?;
        typed::decode_excluded::<Outbound, _>(&mut options, node, cx)?;
        self.options = Some(options);
        Ok(())
    }
}

impl Encode for Outbound {
    fn encode(&self) -> Value {
        match &self.options {
            Some(options) => goany::merge([encode_struct(self), options.encode()]),
            None => encode_struct(self),
        }
    }
}

/// An entity of a kind its module owns the type of, as sing-box would write it.
macro_rules! entity {
    ($name:ident, $options:ty) => {
        #[derive(Options, Clone, Debug, Default, PartialEq)]
        pub struct $name {
            #[config(rename = "type", always)]
            pub type_name: String,
            pub tag: String,
            pub reload: Option<ReloadPolicy>,
            #[config(flatten)]
            pub options: $options,
        }
    };
}

entity!(TProxy, ours_mod_tproxy::options::TProxyInboundOptions);
entity!(Group, ours_mod_group::options::GroupOptions);

/// The kinds that are not among the types `Inbound` and `Outbound` decode: each has its own list.
const OWNED: &[&str] = &["tproxy", "group"];

/// What the modules decoded, section by section, as sing-box lays a configuration out.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Options {
    pub log: Option<LogOptions>,
    pub dns: Option<DNSOptions>,
    pub ntp: Option<NTPOptions>,
    pub certificate: Option<CertificateOptions>,
    pub http_clients: Vec<HTTPClient>,
    pub network_namespaces: Vec<NetworkNamespace>,
    pub inbounds: Vec<Inbound>,
    pub outbounds: Vec<Outbound>,
    pub tproxy: Vec<TProxy>,
    pub group: Vec<Group>,
    pub route: Option<ours_mod_router::options::RouteRules>,
    pub cache: Option<CacheFileOptions>,
    pub reload: Option<ReloadOptions>,
}

/// `transport: { ws: ... }` as sing-box's `transport` with its `type`.
fn sing_box_transport(node: Node) -> Result<Value, ()> {
    let Value::Object(mut variants) = node.value else {
        return Err(());
    };
    let variant = variants.pop().filter(|_| variants.is_empty()).ok_or(())?;
    let mut members = vec![Member::new("type", Value::String(variant.key.clone()))];
    if let Value::Object(fields) = variant.value.value {
        members.extend(fields);
    }
    Ok(Value::Object(members))
}

/// The shared blocks as the sing-box members they stand for, added to an entity's.
fn lay_blocks(members: &mut Vec<Member>, blocks: &Blocks, outbound: bool) {
    if let Some(Value::Object(dial)) = blocks.canonical_of("dial") {
        for field in dial {
            if !members.iter().any(|member| member.key == field.key) {
                members.push(field.clone());
            }
        }
    }
    // What `dns.rules` say an outbound resolves its server with is a dialer field in sing-box.
    if let Some(resolver) = blocks.canonical_of("domain_resolver")
        && !members.iter().any(|member| member.key == "domain_resolver")
    {
        members.push(Member::new("domain_resolver", resolver.clone()));
    }
    if let Some(tls) = blocks.canonical_of("tls") {
        members.push(Member::new("tls", tls.clone()));
    }
    if let Some(transport) = blocks.canonical_of("transport")
        && let Ok(node) = sing_box_transport(Node::new(transport.clone()))
    {
        members.push(Member::new("transport", node));
    }
    if let Some(mux) = blocks.canonical_of("mux") {
        let multiplex = match mux {
            Value::Object(variants) if outbound => match variants.as_slice() {
                [variant] => {
                    fields(&variant.value.value).map(|fields| multiplex(fields, Some(&variant.key)))
                }
                _ => None,
            },
            other => fields(other).map(|fields| multiplex(fields, None)),
        };
        members.extend(multiplex.map(|value| Member::new("multiplex", value)));
    }
}

fn fields(value: &Value) -> Option<Vec<Member>> {
    match value {
        Value::Object(fields) => Some(fields.clone()),
        _ => None,
    }
}

/// A `mux` block as sing-box's `multiplex`: switched on, with its protocol, and `brutal` switched
/// on where present.
fn multiplex(fields: Vec<Member>, protocol: Option<&str>) -> Value {
    let mut members = vec![Member::new("enabled", Value::Bool(true))];
    if let Some(protocol) = protocol {
        members.push(Member::new("protocol", Value::String(protocol.to_string())));
    }
    for mut field in fields {
        if field.key == "brutal"
            && let Value::Object(brutal) = &mut field.value.value
        {
            brutal.insert(0, Member::new("enabled", Value::Bool(true)));
        }
        members.push(field);
    }
    Value::Object(members)
}

/// The configuration the modules decoded, in sing-box terms: for what shows or converts it. Each
/// section and block is laid out from what its module decoded of it.
pub fn sing_box(config: &ours_api::config::Config) -> Options {
    let mut members = Vec::new();
    let section = |key: &str| {
        config
            .sections
            .canonical_of(key)
            .filter(|value| !matches!(value, Value::Null))
            .cloned()
    };
    for key in [
        "log",
        "dns",
        "ntp",
        "certificate",
        "network_namespaces",
        "http_clients",
        "cache",
        "reload",
    ] {
        members.extend(section(key).map(|value| Member::new(key, value)));
    }
    let mut route = match section("route") {
        Some(Value::Object(route)) => route,
        _ => Vec::new(),
    };
    route.retain(|member| !matches!(member.key.as_str(), "rules" | "rule_set"));
    route.extend(section("route.rules").map(|rules| Member::new("rules", rules)));
    // The members of `route` that modules own, each under its own key.
    for (key, decoded) in config.sections.entries() {
        if let Some(member) = key
            .strip_prefix("route.")
            .filter(|member| *member != "rules")
        {
            route.push(Member::new(member, decoded.canonical.clone()));
        }
    }
    let rule_sets: Vec<Node> = config
        .rule_sets
        .iter()
        .filter_map(|(_, blocks)| Some(Node::new(blocks.canonical_of(blocks.kind()?)?.clone())))
        .collect();
    if !rule_sets.is_empty() {
        route.push(Member::new("rule_set", Value::Array(rule_sets)));
    }
    members.push(Member::new("route", Value::Object(route)));
    for (key, entities, outbound) in [
        ("inbounds", &config.inbounds, false),
        ("outbounds", &config.outbounds, true),
    ] {
        let of = |kind: Option<&str>| -> Vec<Node> {
            let among = |blocks: &Blocks| match kind {
                Some(kind) => blocks.kind() == Some(kind),
                None => !blocks.kind().is_some_and(|kind| OWNED.contains(&kind)),
            };
            entities
                .iter()
                .filter(|(_, blocks)| among(blocks))
                .filter_map(|(name, blocks)| entity(name, blocks, outbound))
                .map(Node::new)
                .collect()
        };
        for (key, items) in
            std::iter::once((key, of(None))).chain(OWNED.iter().map(|kind| (*kind, of(Some(kind)))))
        {
            if !items.is_empty() {
                members.push(Member::new(key, Value::Array(items)));
            }
        }
    }
    let mut cx = Cx::new();
    ours_codec::decode_new(&Node::new(Value::Object(members)), &mut cx).unwrap_or_default()
}

/// An inbound or outbound as sing-box writes it: its type and tag, the members of its protocol
/// block, and the other blocks as the members they stand for.
fn entity(name: &str, blocks: &Blocks, outbound: bool) -> Option<Value> {
    let kind = blocks.kind()?;
    let mut members = vec![
        Member::new("type", Value::String(kind.to_string())),
        Member::new("tag", Value::String(name.to_string())),
    ];
    let protocol = blocks
        .entries()
        .find(|(name, _)| *name == kind)
        .map(|(_, decoded)| &decoded.canonical);
    if let Some(Value::Object(protocol)) = protocol {
        members.extend(
            protocol
                .iter()
                .filter(|member| !matches!(member.key.as_str(), "type" | "tag"))
                .cloned(),
        );
    }
    members.extend(
        blocks
            .canonical_of("reload")
            .map(|policy| Member::new("reload", policy.clone())),
    );
    lay_blocks(&mut members, blocks, outbound);
    Some(Value::Object(members))
}
