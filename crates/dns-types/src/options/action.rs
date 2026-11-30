use std::ops::{Deref, DerefMut};

use ours_api::options::DomainStrategy;
use ours_codec::types::{Duration, Listable, Prefixable};
use ours_codec::{
    Cx, Decode, Encode, Options, Reference, References, Result, decode_struct, encode_struct,
    goany, typed,
};
use ours_json::{Node, Value};

use super::{DNSRCode, DNSRecordOptions};

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct DNSRuleAction {
    pub action: String,
    pub race: bool,
    #[config(skip)]
    pub route_options: DNSRouteActionOptions,
    #[config(skip)]
    pub evaluate_options: DNSEvaluateActionOptions,
    #[config(skip)]
    pub route_options_options: DNSRouteOptionsActionOptions,
    #[config(skip)]
    pub reject_options: RejectActionOptions,
    #[config(skip)]
    pub predefined_options: DNSRouteActionPredefined,
    #[config(skip)]
    pub fakeip_options: DNSFakeIPActionOptions,
}

impl Decode for DNSRuleAction {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        match self.action.as_str() {
            "" | "route" => {
                self.action = "route".to_string();
                typed::decode_excluded::<DNSRuleAction, _>(&mut self.route_options, node, cx)
            }
            "evaluate" => {
                typed::decode_excluded::<DNSRuleAction, _>(&mut self.evaluate_options, node, cx)
            }
            "respond" => cx.with_disallow(true, |cx| {
                decode_struct(&mut DNSRuleAction::default(), node, cx)
            }),
            "route-options" => typed::decode_excluded::<DNSRuleAction, _>(
                &mut self.route_options_options,
                node,
                cx,
            ),
            "reject" => {
                typed::decode_excluded::<DNSRuleAction, _>(&mut self.reject_options, node, cx)
            }
            "predefined" => {
                typed::decode_excluded::<DNSRuleAction, _>(&mut self.predefined_options, node, cx)
            }
            "fakeip" => {
                typed::decode_excluded::<DNSRuleAction, _>(&mut self.fakeip_options, node, cx)
            }
            action => Err(cx.error(node, format_args!("unknown DNS rule action: {action}"))),
        }
    }
}

impl Encode for DNSRuleAction {
    fn encode(&self) -> Value {
        if self.action.is_empty() {
            return Value::Object(Vec::new());
        }
        let base = |action: &str| {
            encode_struct(&DNSRuleAction {
                action: action.to_string(),
                race: self.race,
                ..Default::default()
            })
        };
        let (base, options) = match self.action.as_str() {
            "route" => (base(""), self.route_options.encode()),
            "evaluate" => (base("evaluate"), self.evaluate_options.encode()),
            "route-options" => (base("route-options"), self.route_options_options.encode()),
            "reject" => (base("reject"), self.reject_options.encode()),
            "predefined" => (base("predefined"), self.predefined_options.encode()),
            "fakeip" => (base("fakeip"), self.fakeip_options.encode()),
            action => return base(action),
        };
        goany::merge([base, options])
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct DNSRouteActionOptions {
    #[config(reference = "dns_server")]
    pub server: String,
    pub speculative: bool,
    #[config(flatten)]
    pub options: AbstractDNSRouteActionOptions,
}

/// This implementation's `fakeip` label: the query is resolved on, and the client gets an
/// address from `server`'s pool for the answer's addresses.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct DNSFakeIPActionOptions {
    #[config(reference = "dns_server")]
    pub server: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct DNSEvaluateActionOptions {
    #[config(reference = "dns_server")]
    pub server: String,
    pub tag: String,
    pub speculative: bool,
    #[config(flatten)]
    pub options: AbstractDNSRouteActionOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct AbstractDNSRouteActionOptions {
    pub timeout: Duration,
    /// Deprecated.
    pub strategy: DomainStrategy,
    pub disable_cache: bool,
    pub disable_optimistic_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub client_subnet: Option<Prefixable>,
    pub remove_client_subnet: bool,
}

/// The options of the DNS `route-options` action; unknown fields are ignored, as Go decodes
/// them with a plain `json.Unmarshal`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DNSRouteOptionsActionOptions(pub AbstractDNSRouteActionOptions);

impl Deref for DNSRouteOptionsActionOptions {
    type Target = AbstractDNSRouteActionOptions;

    fn deref(&self) -> &AbstractDNSRouteActionOptions {
        &self.0
    }
}

impl DerefMut for DNSRouteOptionsActionOptions {
    fn deref_mut(&mut self) -> &mut AbstractDNSRouteActionOptions {
        &mut self.0
    }
}

impl Decode for DNSRouteOptionsActionOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        typed::decode_plain(&mut self.0, node, cx)?;
        if self.0 == AbstractDNSRouteActionOptions::default() {
            return Err(cx.error(node, "empty DNS route option action"));
        }
        Ok(())
    }
}

impl Encode for DNSRouteOptionsActionOptions {
    fn encode(&self) -> Value {
        self.0.encode()
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct RejectActionOptions {
    pub method: String,
    pub no_drop: bool,
}

impl Decode for RejectActionOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        match self.method.as_str() {
            "" | "default" => self.method = "default".to_string(),
            "drop" | "reply" => {}
            method => return Err(cx.error(node, format_args!("unknown reject method: {method}"))),
        }
        if self.method == "drop" && self.no_drop {
            return Err(cx.error(node, "no_drop is not available in current context"));
        }
        Ok(())
    }
}

impl Encode for RejectActionOptions {
    fn encode(&self) -> Value {
        let method = if self.method == "default" {
            String::new()
        } else {
            self.method.clone()
        };
        encode_struct(&RejectActionOptions {
            method,
            no_drop: self.no_drop,
        })
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct DNSRouteActionPredefined {
    pub rcode: Option<DNSRCode>,
    pub answer: Listable<DNSRecordOptions>,
    pub ns: Listable<DNSRecordOptions>,
    pub extra: Listable<DNSRecordOptions>,
}

impl References for DNSRouteOptionsActionOptions {
    fn references(&self, out: &mut Vec<Reference>) {
        self.0.references(out);
    }
}
