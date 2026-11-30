//! DNS rules (`route/rule/rule_dns.go` and the mode checks of `dns/router.go` in sing-box
//! 1.14.4): the conditions route rules have, those of DNS queries and their answers, and the
//! actions that pick a server.
//!
//! Which mode the rules run in depends on the rule-sets they refer to, so it is decided once
//! those are loaded, and an update of a rule-set that would change it is turned down.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use ours_api::options::DomainStrategy;
use ours_dns_types::client::Subnet;
use ours_dns_types::options::{DNSRule, DNSRuleAction, DefaultDNSRule, RawDefaultDNSRule};
use ours_dns_types::rules::{
    Action, LEGACY_ADDRESS_FILTER, LEGACY_RULE_STRATEGY, Mode, Query, Responses, RouteOptions,
    Rule, Rules,
};
use ours_dns_types::{Message, Record};
use tracing::warn;

use crate::item::{Asked, Item, Scope, Section, Subject};
use crate::rule_set::{Metadata, RuleSet, RuleSetItem, Validator};
use crate::{Condition, Group, Groups, duration};

const ACCEPT_EMPTY: &str = "legacy `rule_set_ip_cidr_accept_empty` DNS rule item is deprecated, match the response instead";
const OUTBOUND_ITEM: &str = "outbound DNS rule item is deprecated, use `domain_resolver` instead";

/// Which answer a rule's conditions look at (`match_response`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Binding {
    Anonymous,
    Tag(String),
}

struct Compiled {
    condition: Condition,
    rule: Rule,
    address_limit: bool,
}

struct DnsRules {
    rules: Vec<Compiled>,
    raw: Vec<DNSRule>,
    rule_sets: HashMap<String, Arc<RuleSet>>,
    /// The mode once decided, for checking rule-set updates against.
    started: Mutex<Option<bool>>,
    /// What the rule-sets referred to check their updates with; they hold it weakly.
    validator: Mutex<Option<Arc<Validator>>>,
}

/// Compiles `dns.rules`; an error names the rule it is in, as sing-box does.
pub fn compile_dns(
    rules: &[DNSRule],
    rule_sets: &HashMap<String, Arc<dyn ours_api::RuleSet>>,
) -> Result<Arc<dyn Rules>, String> {
    let rule_sets: HashMap<String, Arc<RuleSet>> = rule_sets
        .iter()
        .map(|(tag, rule_set)| (tag.clone(), RuleSet::from_core(Arc::clone(rule_set))))
        .collect();
    let by_tag: HashMap<&str, Arc<RuleSet>> = rule_sets
        .iter()
        .map(|(tag, set)| (tag.as_str(), Arc::clone(set)))
        .collect();
    let compiled = rules
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            compile_rule(rule, &by_tag, true)
                .map_err(|error| format!("parse dns rule[{index}]: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let referenced: HashSet<String> = rules.iter().flat_map(rule_set_tags).collect();
    let dns = Arc::new(DnsRules {
        rules: compiled,
        raw: rules.to_vec(),
        rule_sets,
        started: Mutex::new(None),
        validator: Mutex::new(None),
    });
    let weak = Arc::downgrade(&dns);
    let validator: Arc<Validator> =
        Arc::new(move |tag: &str, metadata: Metadata| match weak.upgrade() {
            Some(dns) => dns.validate_update(tag, metadata),
            None => Ok(()),
        });
    for tag in &referenced {
        if let Some(set) = dns.rule_sets.get(tag) {
            set.add_validator(Arc::downgrade(&validator));
        }
    }
    *dns.validator
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(validator);
    Ok(dns)
}

fn rule_set_tags(rule: &DNSRule) -> Vec<String> {
    match rule.type_name.as_str() {
        "logical" => rule
            .logical_options
            .raw
            .rules
            .iter()
            .flat_map(rule_set_tags)
            .collect(),
        _ => rule.default_options.raw.rule_set.to_vec(),
    }
}

/// sing-box's `IsValid`: a rule with nothing but an inverted flag has no conditions; a rule at
/// the top has an action, which counts.
fn valid(rule: &DNSRule) -> bool {
    match rule.type_name.as_str() {
        "logical" => {
            !rule.logical_options.raw.rules.is_empty()
                && rule.logical_options.raw.rules.iter().all(valid)
        }
        _ => {
            let without_invert = RawDefaultDNSRule {
                invert: false,
                ..rule.default_options.raw.clone()
            };
            DefaultDNSRule {
                raw: without_invert,
                ..rule.default_options.clone()
            } != DefaultDNSRule::default()
        }
    }
}

fn compile_rule(
    rule: &DNSRule,
    rule_sets: &HashMap<&str, Arc<RuleSet>>,
    top: bool,
) -> Result<Compiled, String> {
    if !valid(rule) {
        return Err("missing conditions".to_string());
    }
    let action = action_of(rule);
    if !top && action.action == "evaluate" {
        return Err("evaluate is only allowed on top-level DNS rules".to_string());
    }
    validate_action(action)?;
    if top {
        let server = match action.action.as_str() {
            "evaluate" => Some(&action.evaluate_options.server),
            "" | "route" => Some(&action.route_options.server),
            _ => None,
        };
        if server.is_some_and(String::is_empty) {
            return Err("missing server field".to_string());
        }
    }
    let compiled_action = if top {
        compile_action(action)?
    } else {
        Action::RouteOptions(RouteOptions::default())
    };
    match rule.type_name.as_str() {
        "logical" => {
            let raw = &rule.logical_options.raw;
            let and = match raw.mode.as_str() {
                "and" => true,
                "or" => false,
                mode => return Err(format!("unknown logical mode: {mode}")),
            };
            let subs = raw
                .rules
                .iter()
                .enumerate()
                .map(|(index, rule)| {
                    compile_rule(rule, rule_sets, false)
                        .map_err(|error| format!("sub rule[{index}]: {error}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut tags: Vec<String> = Vec::new();
            for tag in subs.iter().flat_map(|sub| &sub.rule.response_tags) {
                if !tags.contains(tag) {
                    tags.push(tag.clone());
                }
            }
            let anonymous = subs.iter().any(|sub| sub.rule.response_anonymous);
            if action.race && tags.is_empty() && !anonymous {
                return Err("`race` requires `match_response` in sub-rules".to_string());
            }
            let address_limit = subs.iter().any(|sub| sub.address_limit);
            let condition = Condition::Logical {
                and,
                rules: subs.into_iter().map(|sub| sub.condition).collect(),
                invert: raw.invert,
            };
            let rule = Rule {
                action: compiled_action,
                description: condition.describe(),
                response_tags: tags,
                response_anonymous: anonymous,
                response_tag: None,
                race: action.race,
            };
            Ok(Compiled {
                condition,
                rule,
                address_limit,
            })
        }
        "" | "default" => {
            let raw = &rule.default_options.raw;
            if action.race
                && !raw
                    .match_response
                    .as_ref()
                    .is_some_and(|response| response.enabled)
            {
                return Err("`race` requires `match_response`".to_string());
            }
            let groups = default(raw, rule_sets)?;
            let address_limit = groups
                .items
                .iter()
                .any(|(group, _)| matches!(group, Group::DestinationIp))
                || groups
                    .rule_set
                    .as_ref()
                    .is_some_and(RuleSetItem::has_destination_ip);
            let binding = groups.response.clone();
            let condition = Condition::Default(groups);
            let response_tag = match &binding {
                Some(Binding::Tag(tag)) => Some(tag.clone()),
                _ => None,
            };
            let rule = Rule {
                action: compiled_action,
                description: condition.describe(),
                response_tags: response_tag.iter().cloned().collect(),
                response_anonymous: binding == Some(Binding::Anonymous),
                response_tag,
                race: action.race,
            };
            Ok(Compiled {
                condition,
                rule,
                address_limit,
            })
        }
        other => Err(format!("unknown rule type: {other}")),
    }
}

fn validate_action(action: &DNSRuleAction) -> Result<(), String> {
    if action.action == "reject" && action.reject_options.method == "reply" {
        return Err("reject method `reply` is not supported for DNS rules".to_string());
    }
    let options = match action.action.as_str() {
        "" | "route" => Some(&action.route_options.options),
        "evaluate" => Some(&action.evaluate_options.options),
        "route-options" => Some(&action.route_options_options.0),
        _ => None,
    };
    if options
        .is_some_and(|options| options.remove_client_subnet && options.client_subnet.is_some())
    {
        return Err(
            "`client_subnet` and `remove_client_subnet` are mutually exclusive".to_string(),
        );
    }
    if action.race {
        if !matches!(
            action.action.as_str(),
            "" | "route" | "respond" | "reject" | "predefined"
        ) {
            return Err("`race` requires a final action".to_string());
        }
        if action.route_options.speculative {
            return Err("`race` and `speculative` cannot be combined on the same rule".to_string());
        }
    }
    Ok(())
}

fn route_options(options: &ours_dns_types::options::AbstractDNSRouteActionOptions) -> RouteOptions {
    RouteOptions {
        strategy: options.strategy,
        disable_cache: options.disable_cache,
        disable_optimistic_cache: options.disable_optimistic_cache,
        rewrite_ttl: options.rewrite_ttl,
        timeout: duration(&options.timeout),
        client_subnet: options
            .client_subnet
            .as_ref()
            .and_then(|prefix| Subnet::from_config(&prefix.0)),
        remove_client_subnet: options.remove_client_subnet,
    }
}

#[cfg(feature = "rule-dns")]
fn records(options: &[ours_dns_types::options::DNSRecordOptions]) -> Result<Vec<Record>, String> {
    options
        .iter()
        .filter_map(|record| record.record.as_ref())
        .map(|record| Record::unpack(&record.pack()?).map_err(|error| error.0))
        .collect()
}

#[cfg(not(feature = "rule-dns"))]
fn records(_: &[ours_dns_types::options::DNSRecordOptions]) -> Result<Vec<Record>, String> {
    Err("DNS records need the feature `rule-dns`".to_string())
}

fn compile_action(action: &DNSRuleAction) -> Result<Action, String> {
    Ok(match action.action.as_str() {
        "" | "route" => Action::Route {
            server: action.route_options.server.clone(),
            speculative: action.route_options.speculative,
            options: route_options(&action.route_options.options),
        },
        "evaluate" => Action::Evaluate {
            server: action.evaluate_options.server.clone(),
            tag: action.evaluate_options.tag.clone(),
            speculative: action.evaluate_options.speculative,
            options: route_options(&action.evaluate_options.options),
        },
        "respond" => Action::Respond,
        "fakeip" => Action::FakeIp {
            server: action.fakeip_options.server.clone(),
        },
        "route-options" => Action::RouteOptions(route_options(&action.route_options_options.0)),
        "reject" => Action::Reject {
            drop: action.reject_options.method == "drop",
        },
        "predefined" => {
            let predefined = &action.predefined_options;
            Action::Predefined {
                rcode: predefined.rcode.map_or(0, |rcode| rcode.0 as u16),
                answer: records(&predefined.answer)?,
                ns: records(&predefined.ns)?,
                extra: records(&predefined.extra)?,
            }
        }
        other => return Err(format!("unknown DNS rule action: {other}")),
    })
}

/// The DNS conditions this build cannot match on, with the reason: the same mechanisms route
/// rules lack, and the same Android-only ones.
fn unsupported(raw: &RawDefaultDNSRule) -> Option<String> {
    let set = [
        (
            !raw.clash_mode.is_empty(),
            "clash_mode",
            "clash mode is not available until the clash API lands",
        ),
        (
            raw.network_is_expensive,
            "network_is_expensive",
            "the host does not report metered networks",
        ),
        (
            raw.network_is_constrained,
            "network_is_constrained",
            "the host does not report constrained networks",
        ),
        (
            !raw.wifi_ssid.is_empty(),
            "wifi_ssid",
            "Wi-Fi state is only supported on Android, Apple platforms and Windows",
        ),
        (
            !raw.wifi_bssid.is_empty(),
            "wifi_bssid",
            "Wi-Fi state is only supported on Android, Apple platforms and Windows",
        ),
        (
            raw.interface_address.is_some(),
            "interface_address",
            "not implemented yet",
        ),
        (
            raw.network_interface_address.is_some(),
            "network_interface_address",
            "not implemented yet",
        ),
        (
            !raw.default_interface_address.is_empty(),
            "default_interface_address",
            "not implemented yet",
        ),
        (
            !raw.preferred_by.is_empty(),
            "preferred_by",
            "not implemented yet",
        ),
    ];
    set.into_iter()
        .find(|(present, _, _)| *present)
        .map(|(_, name, reason)| format!("{name}: {reason}"))
}

/// `NewDefaultDNSRule`, in its order.
fn default(
    raw: &RawDefaultDNSRule,
    rule_sets: &HashMap<&str, Arc<RuleSet>>,
) -> Result<Groups, String> {
    if let Some(reason) = unsupported(raw) {
        return Err(reason);
    }
    let mut groups = Groups::new(raw.invert);
    groups.response = match &raw.match_response {
        Some(response) if response.enabled && response.tag.is_empty() => Some(Binding::Anonymous),
        Some(response) if response.enabled => Some(Binding::Tag(response.tag.clone())),
        _ => None,
    };
    if !raw.inbound.is_empty() {
        groups.push(Group::Each, Item::inbound(&raw.inbound)?);
    }
    if raw.ip_version > 0 {
        groups.push(Group::Each, Item::ip_version(raw.ip_version)?);
    }
    if !raw.query_type.is_empty() {
        groups.push(Group::Each, Item::query_type(&raw.query_type)?);
    }
    if !raw.query_client_subnet.is_empty() {
        let subnets = raw
            .query_client_subnet
            .iter()
            .flatten()
            .filter_map(|prefix| Subnet::from_config(&prefix.0))
            .collect();
        groups.push(Group::Each, Item::query_client_subnet(subnets)?);
    }
    if raw.query_dnssec {
        groups.push(Group::Each, Item::query_dnssec()?);
    }
    if !raw.network.is_empty() {
        groups.push(Group::Each, Item::network(&raw.network)?);
    }
    if !raw.auth_user.is_empty() {
        groups.push(Group::Each, Item::auth_user(&raw.auth_user)?);
    }
    if !raw.protocol.is_empty() {
        groups.push(Group::Each, Item::protocol(&raw.protocol)?);
    }
    if !raw.domain.is_empty() || !raw.domain_suffix.is_empty() {
        groups.push(
            Group::DestinationAddress,
            Item::domain(&raw.domain, &raw.domain_suffix)?,
        );
    }
    if !raw.domain_keyword.is_empty() {
        groups.push(
            Group::DestinationAddress,
            Item::domain_keyword(&raw.domain_keyword)?,
        );
    }
    if !raw.domain_regex.is_empty() {
        let item = Item::domain_regex(&raw.domain_regex)
            .map_err(|error| format!("domain_regex: {error}"))?;
        groups.push(Group::DestinationAddress, item);
    }
    if !raw.geosite.is_empty() {
        return Err("geosite database is no longer supported, use rule sets instead".to_string());
    }
    if !raw.source_geoip.is_empty() || !raw.geoip.is_empty() {
        return Err("geoip database is no longer supported, use rule sets instead".to_string());
    }
    if !raw.source_ip_cidr.is_empty() {
        let item = Item::cidr(true, &raw.source_ip_cidr)
            .map_err(|error| format!("source_ip_cidr: {error}"))?;
        groups.push(Group::SourceAddress, item);
    }
    if !raw.ip_cidr.is_empty() {
        groups.push(
            Group::DestinationIp,
            Item::cidr(false, &raw.ip_cidr).map_err(|error| format!("ip_cidr: {error}"))?,
        );
    }
    if raw.source_ip_is_private {
        groups.push(Group::SourceAddress, Item::is_private(true)?);
    }
    if raw.ip_is_private {
        groups.push(Group::DestinationIp, Item::is_private(false)?);
    }
    if raw.ip_accept_any {
        groups.push(Group::DestinationIp, Item::accept_any()?);
    }
    if let Some(rcode) = raw.response_rcode {
        groups.push(Group::Each, Item::response_rcode(rcode.0 as u16)?);
    }
    for (name, section, options) in [
        ("response_answer", Section::Answer, &raw.response_answer),
        ("response_ns", Section::Ns, &raw.response_ns),
        ("response_extra", Section::Extra, &raw.response_extra),
    ] {
        if !options.is_empty() {
            groups.push(
                Group::Each,
                Item::response_records(name, section, records(options)?)?,
            );
        }
    }
    if !raw.source_port.is_empty() {
        groups.push(Group::SourcePort, Item::ports(true, &raw.source_port)?);
    }
    if !raw.source_port_range.is_empty() {
        let item = Item::port_ranges(true, &raw.source_port_range)
            .map_err(|error| format!("source_port_range: {error}"))?;
        groups.push(Group::SourcePort, item);
    }
    if !raw.port.is_empty() {
        groups.push(Group::DestinationPort, Item::ports(false, &raw.port)?);
    }
    if !raw.port_range.is_empty() {
        let item = Item::port_ranges(false, &raw.port_range)
            .map_err(|error| format!("port_range: {error}"))?;
        groups.push(Group::DestinationPort, item);
    }
    if !raw.network_type.is_empty() {
        groups.push(Group::Each, Item::network_type(&raw.network_type)?);
    }
    if !raw.source_mac_address.is_empty() {
        let item = Item::source_mac_address(&raw.source_mac_address)
            .map_err(|error| format!("source_mac_address: {error}"))?;
        groups.push(Group::Each, item);
    }
    if !raw.source_hostname.is_empty() {
        groups.push(Group::Each, Item::source_hostname(&raw.source_hostname)?);
    }
    for (group, condition) in raw.extensions.conditions()? {
        groups.push(group, Item::extension(condition));
    }
    if !raw.outbound.is_empty() {
        warn!("{OUTBOUND_ITEM}");
        groups.push(Group::Each, Item::outbound(&raw.outbound)?);
    }
    if !raw.rule_set.is_empty() {
        if raw.deprecated_rule_set_ipcidr_match_source {
            return Err("rule_set_ipcidr_match_source is no longer supported, use rule_set_ip_cidr_match_source".to_string());
        }
        let item = RuleSetItem::new(
            &raw.rule_set,
            raw.rule_set_ip_cidr_match_source,
            raw.rule_set_ip_cidr_accept_empty,
            rule_sets,
        )?;
        groups.rule_set = Some(item);
    }
    Ok(groups)
}

fn action_of(rule: &DNSRule) -> &DNSRuleAction {
    match rule.type_name.as_str() {
        "logical" => &rule.logical_options.rule_action,
        _ => &rule.default_options.rule_action,
    }
}

/// Which evaluations a rule's answers come from.
#[derive(Default)]
struct Usage {
    anonymous: bool,
    tags: Vec<String>,
}

/// What the rules say about the legacy mode (`dnsRuleModeFlags`).
#[derive(Clone, Copy, Default)]
struct Flags {
    disabled: bool,
    needed: bool,
    from_strategy: bool,
}

impl Flags {
    fn merge(&mut self, other: Flags) {
        self.disabled |= other.disabled;
        self.needed |= other.needed;
        self.from_strategy |= other.from_strategy;
    }
}

fn has_response_fields(raw: &RawDefaultDNSRule) -> bool {
    raw.response_rcode.is_some()
        || !raw.response_answer.is_empty()
        || !raw.response_ns.is_empty()
        || !raw.response_extra.is_empty()
}

fn disables_legacy(raw: &RawDefaultDNSRule, action: &DNSRuleAction) -> bool {
    raw.match_response
        .as_ref()
        .is_some_and(|response| response.enabled)
        || has_response_fields(raw)
        || matches!(action.action.as_str(), "evaluate" | "respond")
        || raw.ip_version > 0
        || !raw.query_type.is_empty()
}

fn action_disables_legacy(action: &DNSRuleAction) -> bool {
    if action.race {
        return true;
    }
    match action.action.as_str() {
        "" | "route" => {
            action.route_options.options.disable_optimistic_cache
                || action.route_options.speculative
        }
        "evaluate" => {
            action.evaluate_options.options.disable_optimistic_cache
                || action.evaluate_options.speculative
        }
        "route-options" => action.route_options_options.0.disable_optimistic_cache,
        _ => false,
    }
}

fn has_strategy(action: &DNSRuleAction) -> bool {
    let strategy = match action.action.as_str() {
        "" | "route" => action.route_options.options.strategy,
        "evaluate" => action.evaluate_options.options.strategy,
        "route-options" => action.route_options_options.0.strategy,
        _ => DomainStrategy::AsIs,
    };
    strategy != DomainStrategy::AsIs
}

fn accepts_empty(rule: &DNSRule) -> bool {
    match rule.type_name.as_str() {
        "logical" => rule.logical_options.raw.rules.iter().any(accepts_empty),
        _ => rule.default_options.raw.rule_set_ip_cidr_accept_empty,
    }
}

impl DnsRules {
    fn subject<'a>(query: &'a Query<'a>, responses: Responses<'a>, ignore: bool) -> Subject<'a> {
        Subject::Query(Asked {
            query,
            response: responses.anonymous,
            responses,
            from_response: false,
            ignore_destination_ip: ignore,
        })
    }

    fn metadata(&self, tag: &str, overrides: &HashMap<&str, Metadata>) -> Result<Metadata, String> {
        if let Some(metadata) = overrides.get(tag) {
            return Ok(*metadata);
        }
        self.rule_sets
            .get(tag)
            .map(|set| set.metadata())
            .ok_or_else(|| format!("rule-set not found: {tag}"))
    }

    /// `resolveLegacyDNSMode`: whether the legacy mode runs, and the flags it came from.
    fn resolve_mode(&self, overrides: &HashMap<&str, Metadata>) -> Result<(bool, Flags), String> {
        let mut flags = Flags::default();
        for (index, rule) in self.raw.iter().enumerate() {
            flags.merge(
                self.requirements(rule, overrides)
                    .map_err(|error| format!("dns rule[{index}]: {error}"))?,
            );
        }
        if flags.disabled && flags.from_strategy {
            return Err(LEGACY_RULE_STRATEGY.to_string());
        }
        Ok((!flags.disabled && flags.needed, flags))
    }

    fn requirements(
        &self,
        rule: &DNSRule,
        overrides: &HashMap<&str, Metadata>,
    ) -> Result<Flags, String> {
        let action = action_of(rule);
        let from_strategy = has_strategy(action);
        if rule.type_name == "logical" {
            let mut flags = Flags {
                disabled: matches!(action.action.as_str(), "evaluate" | "respond")
                    || action_disables_legacy(action),
                needed: from_strategy,
                from_strategy,
            };
            for (index, sub) in rule.logical_options.raw.rules.iter().enumerate() {
                flags.merge(
                    self.requirements(sub, overrides)
                        .map_err(|error| format!("sub rule[{index}]: {error}"))?,
                );
            }
            return Ok(flags);
        }
        let raw = &rule.default_options.raw;
        let match_response = raw
            .match_response
            .as_ref()
            .is_some_and(|response| response.enabled);
        let address_filter =
            !match_response && (raw.ip_accept_any || !raw.ip_cidr.is_empty() || raw.ip_is_private);
        let mut flags = Flags {
            disabled: disables_legacy(raw, action) || action_disables_legacy(action),
            needed: raw.rule_set_ip_cidr_accept_empty || address_filter || from_strategy,
            from_strategy,
        };
        for tag in raw.rule_set.iter() {
            let metadata = self.metadata(tag, overrides)?;
            flags.disabled |= metadata.query_type;
            if !raw.rule_set_ip_cidr_match_source && metadata.ip_cidr {
                flags.needed = true;
            }
        }
        Ok(flags)
    }

    /// `validateLegacyDNSModeDisabledRules`: the rules of the current mode refer to answers they
    /// can have; returns warnings for what has no effect.
    fn validate_current(&self, overrides: &HashMap<&str, Metadata>) -> Result<Vec<String>, String> {
        let mut warnings = Vec::new();
        let (mut anonymous_evaluated, mut race_seen) = (false, false);
        let mut defined: Vec<String> = Vec::new();
        let mut referenced: HashSet<String> = HashSet::new();
        let mut last_anonymous: Option<usize> = None;
        let mut anonymous_read = false;
        for (index, rule) in self.raw.iter().enumerate() {
            let usage = self
                .validate_tree(rule, overrides)
                .map_err(|error| format!("validate dns rule[{index}]: {error}"))?;
            let action = action_of(rule);
            let evaluate = action.action == "evaluate";
            let speculative = if evaluate {
                action.evaluate_options.speculative
            } else {
                action.route_options.speculative
            };
            if speculative && !race_seen {
                warnings.push(format!(
                    "dns rule[{index}]: `speculative` has no effect without a preceding `race` rule"
                ));
            }
            race_seen |= action.race;
            if usage.anonymous {
                if !anonymous_evaluated {
                    if !defined.is_empty() {
                        return Err(format!(
                            "dns rule[{index}]: response-based matching requires a preceding evaluate action without `tag`; use `match_response` with an evaluate tag to reference a tagged result"
                        ));
                    }
                    return Err(format!(
                        "dns rule[{index}]: response-based matching requires a preceding evaluate action"
                    ));
                }
                anonymous_read = true;
            }
            for tag in &usage.tags {
                if !defined.contains(tag) {
                    return Err(format!("dns rule[{index}]: undefined evaluate tag: {tag}"));
                }
                referenced.insert(tag.clone());
            }
            if evaluate {
                let tag = &action.evaluate_options.tag;
                if tag.is_empty() {
                    if let Some(last) = last_anonymous.filter(|_| !anonymous_read) {
                        warnings.push(format!("dns rule[{last}]: evaluated response is overwritten by dns rule[{index}] before any use"));
                    }
                    anonymous_evaluated = true;
                    last_anonymous = Some(index);
                    anonymous_read = false;
                } else {
                    if defined.contains(tag) {
                        return Err(format!("dns rule[{index}]: duplicate evaluate tag: {tag}"));
                    }
                    defined.push(tag.clone());
                }
            }
        }
        for tag in defined {
            if !referenced.contains(&tag) {
                warnings.push(format!("evaluate tag is never referenced: {tag}"));
            }
        }
        Ok(warnings)
    }

    fn validate_tree(
        &self,
        rule: &DNSRule,
        overrides: &HashMap<&str, Metadata>,
    ) -> Result<Usage, String> {
        if rule.type_name == "logical" {
            let mut usage = Usage::default();
            for (index, sub) in rule.logical_options.raw.rules.iter().enumerate() {
                let sub = self
                    .validate_tree(sub, overrides)
                    .map_err(|error| format!("sub rule[{index}]: {error}"))?;
                usage.anonymous |= sub.anonymous;
                usage.tags.extend(sub.tags);
            }
            if rule.logical_options.rule_action.action == "respond" {
                if !usage.tags.is_empty() {
                    return Err("respond on a logical rule cannot bind a `match_response` tag from its sub rules; use a non-logical rule".to_string());
                }
                usage.anonymous = true;
            }
            return Ok(usage);
        }
        let (raw, action) = (&rule.default_options.raw, &rule.default_options.rule_action);
        let match_response = raw
            .match_response
            .as_ref()
            .filter(|response| response.enabled);
        if (has_response_fields(raw)
            || !raw.ip_cidr.is_empty()
            || raw.ip_is_private
            || raw.ip_accept_any)
            && match_response.is_none()
        {
            return Err("Response Match Fields (ip_cidr, ip_is_private, ip_accept_any, response_rcode, response_answer, response_ns, response_extra) require match_response to be enabled".to_string());
        }
        if match_response.is_none() {
            for tag in raw.rule_set.iter() {
                let metadata = self.metadata(tag, overrides)?;
                if metadata.ip_cidr && !metadata.non_ip_cidr {
                    return Err(LEGACY_ADDRESS_FILTER.to_string());
                }
            }
        }
        if raw.rule_set_ip_cidr_accept_empty {
            return Err(ACCEPT_EMPTY.to_string());
        }
        let mut usage = Usage::default();
        match match_response {
            Some(response) if !response.tag.is_empty() => usage.tags.push(response.tag.clone()),
            Some(_) => usage.anonymous = true,
            None => {}
        }
        if action.action == "respond"
            && match_response.is_none_or(|response| response.tag.is_empty())
        {
            usage.anonymous = true;
        }
        Ok(usage)
    }

    /// `ValidateRuleSetMetadataUpdate`: whether the rules can run with a rule-set's new rules.
    fn validate_update(&self, tag: &str, metadata: Metadata) -> Result<(), String> {
        if self.raw.is_empty() {
            return Ok(());
        }
        let overrides = HashMap::from([(tag, metadata)]);
        let started = *self
            .started
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (candidate, flags) = self.resolve_mode(&overrides)?;
        match started {
            None if candidate => Ok(()),
            None => self.validate_current(&overrides).map(drop),
            Some(true) if !candidate && flags.disabled => {
                self.validate_current(&overrides)?;
                Err(LEGACY_ADDRESS_FILTER.to_string())
            }
            Some(true) => Ok(()),
            Some(false) if candidate => Err(LEGACY_ADDRESS_FILTER.to_string()),
            Some(false) => self.validate_current(&overrides).map(drop),
        }
    }
}

impl Rules for DnsRules {
    fn len(&self) -> usize {
        self.rules.len()
    }

    fn rule(&self, index: usize) -> &Rule {
        &self.rules[index].rule
    }

    fn matches(
        &self,
        index: usize,
        query: &Query<'_>,
        responses: Responses<'_>,
        why: Option<&mut String>,
    ) -> bool {
        let subject = DnsRules::subject(query, responses, false);
        self.rules[index]
            .condition
            .matches(&subject, Scope::default(), why)
    }

    fn pre_match(&self, index: usize, query: &Query<'_>, why: Option<&mut String>) -> bool {
        let condition = &self.rules[index].condition;
        if matches!(condition, Condition::Default(groups) if groups.response.is_some()) {
            return false;
        }
        condition.matches(
            &DnsRules::subject(query, Responses::default(), true),
            Scope::default(),
            why,
        )
    }

    fn with_address_limit(&self, index: usize) -> bool {
        self.rules[index].address_limit
    }

    fn match_address_limit(&self, index: usize, query: &Query<'_>, response: &Message) -> bool {
        let subject = Subject::Query(Asked {
            query,
            response: Some(response),
            responses: Responses::default(),
            from_response: true,
            ignore_destination_ip: false,
        });
        match &self.rules[index].condition {
            Condition::Default(groups) => groups.eval_unbound(&subject, Scope::default(), &mut 0),
            condition => condition.eval(&subject, Scope::default(), &mut 0),
        }
    }

    fn mode(&self) -> Result<Mode, String> {
        let overrides = HashMap::new();
        let (legacy, flags) = self.resolve_mode(&overrides)?;
        let mut warnings = Vec::new();
        if !legacy {
            warnings = self.validate_current(&overrides)?;
        } else if self.raw.iter().any(accepts_empty) {
            warnings.push(ACCEPT_EMPTY.to_string());
        }
        *self
            .started
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(legacy);
        let legacy_address_filter = self.rules.iter().any(|rule| rule.address_limit);
        Ok(Mode {
            legacy,
            warnings,
            legacy_address_filter,
            legacy_strategy: flags.from_strategy,
        })
    }

    fn uses_rule_set(&self, index: usize, tag: &str) -> bool {
        self.rules[index].condition.uses(tag)
    }
}
