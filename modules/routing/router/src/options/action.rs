use std::ops::{Deref, DerefMut};

use ours_api::options::{DomainStrategy, ReloadPolicy};
use ours_codec::types::{Duration, Listable, Prefixable};
use ours_codec::{
    Cx, Decode, Encode, Options, Reference, References, Result, decode_struct, encode_struct,
    goany, typed,
};
use ours_dns_types::options::RejectActionOptions;
use ours_json::{Node, Value};

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct RuleAction {
    pub action: String,
    #[config(skip)]
    pub route_options: RouteActionOptions,
    #[config(skip)]
    pub route_options_options: RouteOptionsActionOptions,
    #[config(skip)]
    pub bypass_options: RouteActionOptions,
    #[config(skip)]
    pub reject_options: RejectActionOptions,
    #[config(skip)]
    pub sniff_options: RouteActionSniff,
    #[config(skip)]
    pub resolve_options: RouteActionResolve,
}

impl Decode for RuleAction {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        match self.action.as_str() {
            "" | "route" => {
                self.action = "route".to_string();
                typed::decode_excluded::<RuleAction, _>(&mut self.route_options, node, cx)
            }
            "route-options" => {
                typed::decode_excluded::<RuleAction, _>(&mut self.route_options_options, node, cx)
            }
            "bypass" => typed::decode_excluded::<RuleAction, _>(&mut self.bypass_options, node, cx),
            "reject" => typed::decode_excluded::<RuleAction, _>(&mut self.reject_options, node, cx),
            "hijack-dns" => cx.with_disallow(true, |cx| {
                decode_struct(&mut RuleAction::default(), node, cx)
            }),
            "sniff" => typed::decode_excluded::<RuleAction, _>(&mut self.sniff_options, node, cx),
            "resolve" => {
                typed::decode_excluded::<RuleAction, _>(&mut self.resolve_options, node, cx)
            }
            action => Err(cx.error(node, format_args!("unknown rule action: {action}"))),
        }
    }
}

impl Encode for RuleAction {
    fn encode(&self) -> Value {
        if self.action.is_empty() {
            return Value::Object(Vec::new());
        }
        let base = |action: &str| {
            encode_struct(&RuleAction {
                action: action.to_string(),
                ..Default::default()
            })
        };
        let (base, options) = match self.action.as_str() {
            "route" => (base(""), self.route_options.encode()),
            "route-options" => (base("route-options"), self.route_options_options.encode()),
            "bypass" => (base("bypass"), self.bypass_options.encode()),
            "reject" => (base("reject"), self.reject_options.encode()),
            "sniff" => (base("sniff"), self.sniff_options.encode()),
            "resolve" => (base("resolve"), self.resolve_options.encode()),
            action => return base(action),
        };
        goany::merge([base, options])
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RouteActionOptions {
    #[config(reference = "outbound")]
    pub outbound: String,
    #[config(flatten)]
    pub route_options: RawRouteOptionsActionOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RawRouteOptionsActionOptions {
    pub override_address: String,
    pub override_port: u16,
    pub interfaces: ours_config::options::Interfaces,
    pub fallback_delay: u32,
    pub udp: RouteUdp,
    pub tls: RouteTls,
    /// What a reload does to the connections this rule routes; an extension of this
    /// implementation.
    pub reload: Option<ReloadPolicy>,
}

/// The UDP of a connection a rule routes.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct RouteUdp {
    pub disable_domain_unmapping: bool,
    pub connect: bool,
    pub timeout: Duration,
}

/// What a rule changes of the TLS of the connections it routes.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct RouteTls {
    pub fragment: RouteFragment,
    pub spoof: RouteSpoof,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct RouteFragment {
    pub packet: bool,
    pub fallback_delay: Duration,
    pub record: bool,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct RouteSpoof {
    pub sni: String,
    pub method: String,
}

/// The options of the `route-options` action; unknown fields are ignored, as Go decodes them
/// with a plain `json.Unmarshal`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RouteOptionsActionOptions(pub RawRouteOptionsActionOptions);

impl Deref for RouteOptionsActionOptions {
    type Target = RawRouteOptionsActionOptions;

    fn deref(&self) -> &RawRouteOptionsActionOptions {
        &self.0
    }
}

impl DerefMut for RouteOptionsActionOptions {
    fn deref_mut(&mut self) -> &mut RawRouteOptionsActionOptions {
        &mut self.0
    }
}

impl RouteOptionsActionOptions {
    /// What the action refuses of its options.
    pub fn check(&self) -> std::result::Result<(), &'static str> {
        if self.0 == RawRouteOptionsActionOptions::default() {
            return Err("empty route option action");
        }
        if self.tls.fragment.packet && self.tls.fragment.record {
            return Err("`tls.fragment.packet` and `tls.fragment.record` are mutually exclusive");
        }
        Ok(())
    }
}

impl Decode for RouteOptionsActionOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        typed::decode_plain(&mut self.0, node, cx)?;
        self.check().map_err(|problem| cx.error(node, problem))
    }
}

impl Encode for RouteOptionsActionOptions {
    fn encode(&self) -> Value {
        self.0.encode()
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RouteActionSniff {
    pub sniffer: Listable<String>,
    pub timeout: Duration,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RouteActionResolve {
    #[config(reference = "dns_server")]
    pub server: String,
    pub timeout: Duration,
    pub strategy: DomainStrategy,
    pub disable_cache: bool,
    pub disable_optimistic_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub client_subnet: Option<Prefixable>,
}

impl References for RouteOptionsActionOptions {
    fn references(&self, out: &mut Vec<Reference>) {
        self.0.references(out);
    }
}
