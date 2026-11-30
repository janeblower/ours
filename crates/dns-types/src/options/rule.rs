use ours_json::{Node, Value};

use super::nested::reject_nested_dns_rule_action;
use super::{
    DNSRCode, DNSRecordOptions, DNSRouteActionOptions, DNSRuleAction, decode_logical_fields,
};
use ours_api::options::{DNSQueryType, InterfaceType};
use ours_codec::types::{Listable, Prefixable, TypedMap};
use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct, encode_struct, goany, typed};

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct DNSRule {
    #[config(rename = "type")]
    pub type_name: String,
    #[config(skip)]
    pub default_options: DefaultDNSRule,
    #[config(skip)]
    pub logical_options: LogicalDNSRule,
}

impl DNSRule {
    /// Has the conditions of other modules read, in the rule and the rules inside it.
    pub fn resolve(&mut self, scope: &dyn ours_api::config::Scope) -> Result<()> {
        self.default_options
            .raw
            .extensions
            .resolve(scope, ours_api::rules::Place::Dns)?;
        self.logical_options
            .raw
            .rules
            .iter_mut()
            .try_for_each(|rule| rule.resolve(scope))
    }

    fn decode_nested(&mut self, node: &Node, cx: &mut Cx, depth: usize) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        let is_default = match self.type_name.as_str() {
            "" | "default" => {
                self.type_name = "default".to_string();
                true
            }
            "logical" => false,
            other => return Err(cx.error(node, format_args!("unknown rule type: {other}"))),
        };
        let content = typed::excluded::<DNSRule>(node, cx)?;
        if is_default {
            self.default_options.decode_nested(&content, cx, depth)
        } else {
            self.logical_options.decode_nested(&content, cx, depth)
        }
    }
}

impl Decode for DNSRule {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        self.decode_nested(node, cx, 0)
    }
}

impl Encode for DNSRule {
    fn encode(&self) -> Value {
        match self.type_name.as_str() {
            "default" => goany::merge([Value::Object(Vec::new()), self.default_options.encode()]),
            "logical" => goany::merge([encode_struct(self), self.logical_options.encode()]),
            _ => encode_struct(self),
        }
    }
}

/// `match_response`: `true`/`false`, or the tag of the server whose response is matched.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DNSRuleMatchResponse {
    pub enabled: bool,
    pub tag: String,
}

impl Decode for DNSRuleMatchResponse {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut enabled = false;
        if enabled.decode(node, cx).is_ok() {
            self.enabled = enabled;
            self.tag.clear();
            return Ok(());
        }
        let mut tag = String::new();
        if tag.decode(node, cx).is_err() {
            return Err(cx.error(node, "invalid match_response value"));
        }
        if tag.is_empty() {
            return Err(cx.error(node, "empty match_response tag"));
        }
        self.enabled = true;
        self.tag = tag;
        Ok(())
    }
}

impl Encode for DNSRuleMatchResponse {
    fn encode(&self) -> Value {
        if self.tag.is_empty() {
            Value::Bool(self.enabled)
        } else {
            Value::String(self.tag.clone())
        }
    }
}

/// `inspectDNSRuleAction`: the action and route options as plain decodes of the rule see them.
fn inspect_dns_rule_action(node: &Node, cx: &mut Cx) -> Result<(String, DNSRouteActionOptions)> {
    let mut action = DNSRuleAction::default();
    cx.with_disallow(false, |cx| decode_struct(&mut action, node, cx))?;
    let mut route_options = DNSRouteActionOptions::default();
    typed::decode_plain(&mut route_options, node, cx)?;
    Ok((action.action, route_options))
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RawDefaultDNSRule {
    #[config(reference = "inbound")]
    pub inbound: Listable<String>,
    pub ip_version: i64,
    pub query_type: Listable<DNSQueryType>,
    pub query_client_subnet: Listable<Option<Prefixable>>,
    pub query_dnssec: bool,
    pub network: Listable<String>,
    pub auth_user: Listable<String>,
    pub protocol: Listable<String>,
    pub domain: Listable<String>,
    pub domain_suffix: Listable<String>,
    pub domain_keyword: Listable<String>,
    pub domain_regex: Listable<String>,
    pub source_ip_cidr: Listable<String>,
    pub source_ip_is_private: bool,
    pub source_port: Listable<u16>,
    pub source_port_range: Listable<String>,
    pub port: Listable<u16>,
    pub port_range: Listable<String>,
    /// The conditions other modules add, by key.
    pub extensions: ours_route_api::rules::Written,
    /// Deprecated.
    #[config(reference = "outbound")]
    pub outbound: Listable<String>,
    pub clash_mode: String,
    pub network_type: Listable<InterfaceType>,
    pub network_is_expensive: bool,
    pub network_is_constrained: bool,
    pub wifi_ssid: Listable<String>,
    pub wifi_bssid: Listable<String>,
    pub interface_address: Option<TypedMap<String, Listable<Option<Prefixable>>>>,
    pub network_interface_address: Option<TypedMap<InterfaceType, Listable<Option<Prefixable>>>>,
    pub default_interface_address: Listable<Option<Prefixable>>,
    pub source_mac_address: Listable<String>,
    pub source_hostname: Listable<String>,
    pub preferred_by: Listable<String>,
    #[config(reference = "rule_set")]
    pub rule_set: Listable<String>,
    pub rule_set_ip_cidr_match_source: bool,
    pub match_response: Option<DNSRuleMatchResponse>,
    pub ip_cidr: Listable<String>,
    pub ip_is_private: bool,
    pub ip_accept_any: bool,
    pub response_rcode: Option<DNSRCode>,
    pub response_answer: Listable<DNSRecordOptions>,
    pub response_ns: Listable<DNSRecordOptions>,
    pub response_extra: Listable<DNSRecordOptions>,
    pub invert: bool,
    /// Deprecated: removed in sing-box 1.12.0.
    pub geosite: Listable<String>,
    /// Deprecated: removed in sing-box 1.12.0.
    pub source_geoip: Listable<String>,
    /// Deprecated: removed in sing-box 1.12.0.
    pub geoip: Listable<String>,
    /// Deprecated: removed in sing-box 1.11.0.
    pub rule_set_ip_cidr_accept_empty: bool,
    /// Deprecated: renamed to `rule_set_ip_cidr_match_source`.
    #[config(rename = "rule_set_ipcidr_match_source")]
    pub deprecated_rule_set_ipcidr_match_source: bool,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct DefaultDNSRule {
    #[config(flatten)]
    pub raw: RawDefaultDNSRule,
    #[config(flatten)]
    pub rule_action: DNSRuleAction,
}

impl DefaultDNSRule {
    fn decode_nested(&mut self, node: &Node, cx: &mut Cx, depth: usize) -> Result<()> {
        let (action, route_options) = inspect_dns_rule_action(node, cx)?;
        reject_nested_dns_rule_action(node, depth, cx)?;
        typed::decode_plain(&mut self.raw, node, cx)?;
        typed::decode_excluded::<RawDefaultDNSRule, _>(&mut self.rule_action, node, cx)?;
        if depth > 0 && action.is_empty() && route_options == DNSRouteActionOptions::default() {
            self.rule_action = DNSRuleAction::default();
        }
        Ok(())
    }
}

impl Decode for DefaultDNSRule {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        self.decode_nested(node, cx, 0)
    }
}

impl Encode for DefaultDNSRule {
    fn encode(&self) -> Value {
        ours_route_api::rules::flat(goany::merge([self.raw.encode(), self.rule_action.encode()]))
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RawLogicalDNSRule {
    #[config(always)]
    pub mode: String,
    pub rules: Vec<DNSRule>,
    pub invert: bool,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct LogicalDNSRule {
    #[config(flatten)]
    pub raw: RawLogicalDNSRule,
    #[config(flatten)]
    pub rule_action: DNSRuleAction,
}

impl LogicalDNSRule {
    fn decode_nested(&mut self, node: &Node, cx: &mut Cx, depth: usize) -> Result<()> {
        let (action, route_options) = inspect_dns_rule_action(node, cx)?;
        reject_nested_dns_rule_action(node, depth, cx)?;
        cx.with_disallow(false, |cx| {
            decode_logical_fields(
                &mut self.raw,
                node,
                cx,
                |raw| &mut raw.rules,
                |rule, node, cx| rule.decode_nested(node, cx, depth + 1),
            )
        })?;
        typed::decode_excluded::<RawLogicalDNSRule, _>(&mut self.rule_action, node, cx)?;
        if depth > 0 && action.is_empty() && route_options == DNSRouteActionOptions::default() {
            self.rule_action = DNSRuleAction::default();
        }
        Ok(())
    }
}

impl Decode for LogicalDNSRule {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        self.decode_nested(node, cx, 0)
    }
}

impl Encode for LogicalDNSRule {
    fn encode(&self) -> Value {
        goany::merge([self.raw.encode(), self.rule_action.encode()])
    }
}

impl ours_codec::References for DNSRuleMatchResponse {}
