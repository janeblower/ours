use ours_json::{Node, Value};

use super::nested::reject_nested_route_rule_action;
use super::{RouteActionOptions, RuleAction};
use ours_api::options::{InterfaceType, NetworkStrategy};
use ours_codec::types::{Listable, Prefixable, TypedMap};
use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct, encode_struct, goany, typed};
use ours_dns_types::options::decode_logical_fields;

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct Rule {
    #[config(rename = "type")]
    pub type_name: String,
    #[config(skip)]
    pub default_options: DefaultRule,
    #[config(skip)]
    pub logical_options: LogicalRule,
    /// What this implementation adds to the rule: not decoded from nor written to a
    /// configuration, set after one is read.
    #[config(skip)]
    pub host: RuleHost,
}

/// The parts of the host a rule matches on, filled in by whoever builds the rules.
///
/// A rule is decoded before the component that knows the host exists, so the conditions that are
/// not made of the rule's own fields look here: `network_type` is the type of the default
/// interface, and the dialer's strategies are what a `route` action's `network_strategy` picks
/// from. A configuration never carries any of them.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct RuleHost {
    /// `network_type`: the default interface's kind, as the interface table sees it.
    pub network_type: Option<InterfaceType>,
    pub network_strategy: Option<NetworkStrategy>,
    pub interface_network_type: Vec<InterfaceType>,
    pub interface_fallback_network_type: Vec<InterfaceType>,
    /// The `network_strategy` and lists of a `route`/`route-options`/`bypass` action.
    #[config(skip)]
    pub action: ActionHost,
}

/// The networking a `route` action's options change.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct ActionHost {
    pub network_strategy: Option<NetworkStrategy>,
    pub network_type: Vec<InterfaceType>,
    pub fallback_network_type: Vec<InterfaceType>,
}

impl Rule {
    fn decode_nested(&mut self, node: &Node, cx: &mut Cx, depth: usize) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        // `rulePayloadWithoutType`: the object through badjson, without its `type` key.
        let payload = typed::excluded::<Rule>(node, cx)?;
        match self.type_name.as_str() {
            "" | "default" => {
                self.type_name = "default".to_string();
                self.default_options.decode_nested(&payload, cx, depth)
            }
            "logical" => self.logical_options.decode_nested(&payload, cx, depth),
            other => Err(cx.error(node, format_args!("unknown rule type: {other}"))),
        }
    }
}

impl Decode for Rule {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        self.decode_nested(node, cx, 0)
    }
}

impl Rule {
    /// Fills in what the host adds to a rule before it is compiled: the kind of interface
    /// `network_type` matches, and the strategy list its `route` action carries, which is the
    /// rule's own `network_strategy` when a configuration writes one there.
    pub fn attach_host(&mut self, network_type: Option<InterfaceType>) {
        self.host.network_type = network_type;
        self.host.action.network_type = self
            .default_options
            .rule_action
            .route_options
            .route_options
            .interfaces
            .types
            .to_vec();
        self.host.action.fallback_network_type = self
            .default_options
            .rule_action
            .route_options
            .route_options
            .interfaces
            .fallback
            .to_vec();
        self.host.action.network_strategy = self
            .default_options
            .rule_action
            .route_options
            .route_options
            .interfaces
            .strategy;
        for rule in self.logical_options.raw.rules.iter_mut() {
            rule.host.action.network_type = self
                .default_options
                .rule_action
                .route_options
                .route_options
                .interfaces
                .types
                .to_vec();
            rule.attach_host(network_type);
        }
    }

    /// Has the conditions of other modules read, in the rule and the rules inside it.
    pub fn resolve(&mut self, scope: &dyn ours_api::config::Scope) -> Result<()> {
        self.default_options
            .raw
            .extensions
            .resolve(scope, ours_api::rules::Place::Route)?;
        self.logical_options
            .raw
            .rules
            .iter_mut()
            .try_for_each(|rule| rule.resolve(scope))
    }
}

impl Encode for Rule {
    fn encode(&self) -> Value {
        match self.type_name.as_str() {
            "default" => goany::merge([Value::Object(Vec::new()), self.default_options.encode()]),
            "logical" => goany::merge([encode_struct(self), self.logical_options.encode()]),
            _ => encode_struct(self),
        }
    }
}

/// `inspectRouteRuleAction`: the action and route options as plain decodes of the rule see them.
fn inspect_route_rule_action(node: &Node, cx: &mut Cx) -> Result<(String, RouteActionOptions)> {
    let mut action = RuleAction::default();
    cx.with_disallow(false, |cx| decode_struct(&mut action, node, cx))?;
    let mut route_options = RouteActionOptions::default();
    typed::decode_plain(&mut route_options, node, cx)?;
    Ok((action.action, route_options))
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RawDefaultRule {
    #[config(reference = "inbound")]
    pub inbound: Listable<String>,
    pub ip_version: i64,
    pub network: Listable<String>,
    pub auth_user: Listable<String>,
    pub protocol: Listable<String>,
    pub client: Listable<String>,
    pub domain: Listable<String>,
    pub domain_suffix: Listable<String>,
    pub domain_keyword: Listable<String>,
    pub domain_regex: Listable<String>,
    /// Deprecated: removed.
    pub geosite: Listable<String>,
    /// Deprecated: removed.
    pub source_geoip: Listable<String>,
    /// Deprecated: removed.
    pub geoip: Listable<String>,
    pub source_ip_cidr: Listable<String>,
    pub source_ip_is_private: bool,
    pub ip_cidr: Listable<String>,
    pub ip_is_private: bool,
    pub source_port: Listable<u16>,
    pub source_port_range: Listable<String>,
    pub port: Listable<u16>,
    pub port_range: Listable<String>,
    /// The conditions other modules add, by key.
    pub extensions: ours_route_api::rules::Written,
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
    pub invert: bool,
    /// Deprecated: renamed to `rule_set_ip_cidr_match_source`.
    #[config(rename = "rule_set_ipcidr_match_source")]
    pub deprecated_rule_set_ipcidr_match_source: bool,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct DefaultRule {
    #[config(flatten)]
    pub raw: RawDefaultRule,
    #[config(flatten)]
    pub rule_action: RuleAction,
}

impl DefaultRule {
    /// `unmarshalDefaultRuleContext`.
    fn decode_nested(&mut self, node: &Node, cx: &mut Cx, depth: usize) -> Result<()> {
        let (action, route_options) = inspect_route_rule_action(node, cx)?;
        reject_nested_route_rule_action(node, depth, cx)?;
        typed::decode_plain(&mut self.raw, node, cx)?;
        typed::decode_excluded::<RawDefaultRule, _>(&mut self.rule_action, node, cx)?;
        if depth > 0 && action.is_empty() && route_options == RouteActionOptions::default() {
            self.rule_action = RuleAction::default();
        }
        Ok(())
    }
}

impl Decode for DefaultRule {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        typed::decode_plain(&mut self.raw, node, cx)?;
        typed::decode_excluded::<RawDefaultRule, _>(&mut self.rule_action, node, cx)
    }
}

impl Encode for DefaultRule {
    fn encode(&self) -> Value {
        ours_route_api::rules::flat(goany::merge([self.raw.encode(), self.rule_action.encode()]))
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RawLogicalRule {
    #[config(always)]
    pub mode: String,
    pub rules: Vec<Rule>,
    pub invert: bool,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct LogicalRule {
    #[config(flatten)]
    pub raw: RawLogicalRule,
    #[config(flatten)]
    pub rule_action: RuleAction,
}

impl LogicalRule {
    /// `unmarshalLogicalRuleContext`.
    fn decode_nested(&mut self, node: &Node, cx: &mut Cx, depth: usize) -> Result<()> {
        let (action, route_options) = inspect_route_rule_action(node, cx)?;
        reject_nested_route_rule_action(node, depth, cx)?;
        cx.with_disallow(false, |cx| {
            decode_logical_fields(
                &mut self.raw,
                node,
                cx,
                |raw| &mut raw.rules,
                |rule, node, cx| rule.decode_nested(node, cx, depth + 1),
            )
        })?;
        typed::decode_excluded::<RawLogicalRule, _>(&mut self.rule_action, node, cx)?;
        if depth > 0 && action.is_empty() && route_options == RouteActionOptions::default() {
            self.rule_action = RuleAction::default();
        }
        Ok(())
    }
}

impl Decode for LogicalRule {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        typed::decode_plain(&mut self.raw, node, cx)?;
        typed::decode_excluded::<RawLogicalRule, _>(&mut self.rule_action, node, cx)
    }
}

impl Encode for LogicalRule {
    fn encode(&self) -> Value {
        goany::merge([self.raw.encode(), self.rule_action.encode()])
    }
}

/// A `route` section with its rules and rule-sets nested in it as sing-box has them, for what
/// writes it so.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RouteRules {
    #[config(flatten)]
    pub options: ours_config::options::RouteOptions,
    pub rules: Vec<Rule>,
    pub rule_set: Vec<super::RuleSet>,
}
