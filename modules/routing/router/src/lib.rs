//! Route rules compiled for matching, and the rule-sets they match against.
//!
//! A default rule groups its conditions as sing-box 1.14.4 does (`route/rule/rule_abstract.go`):
//! within a group any condition may match, and every group must. The domain conditions and the
//! destination address conditions are one group, so `domain_suffix` OR `ip_cidr`; the source
//! addresses, the source ports and the destination ports are a group each; every other condition
//! stands alone. A logical rule combines rules with `and` or `or`. Either kind may be inverted.
//!
//! A rule's `rule_set` matches when any of its rule-sets does. A rule-set of a single default
//! rule merges into the groups of the rule that refers to it, so `domain_suffix` there OR the
//! rule-set's domains; any other rule-set is matched only once the rule's own groups are.

pub mod bypass;
mod dns;
mod item;
pub mod options;
mod schema;
pub mod syntax;
pub use item::AVAILABLE as AVAILABLE_CONDITIONS;
#[cfg(all(feature = "rule-set-binary", feature = "rule-set-local"))]
mod adguard;
#[cfg(all(
    feature = "rule-set-dat",
    any(feature = "rule-set-local", feature = "rule-set-remote")
))]
mod dat;
#[cfg(all(feature = "rule-set-binary", feature = "rule-set-local"))]
pub mod files;
#[cfg(feature = "rule-set-remote")]
mod remote;
mod rule_set;
// Binary and dat rule-sets are read from files and downloads: without either source the formats
// read nothing.
#[cfg(all(
    feature = "rule-set-dat",
    not(any(feature = "rule-set-local", feature = "rule-set-remote"))
))]
use ours_geodat as _;
#[cfg(all(
    feature = "rule-set-binary",
    not(any(feature = "rule-set-local", feature = "rule-set-remote"))
))]
use ours_srs as _;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::options::{
    RawDefaultRule, RawLogicalRule, RawRouteOptionsActionOptions, Rule, RuleAction, RuleHost,
};
use ours_api::Metadata;
use ours_api::route::{Action, Override, Reject, RejectMethod, RouteOptions, Rules, Sniff};

use dns::Binding;
pub use dns::compile_dns;
use item::{Asked, Item, Scope, Subject};
use rule_set::RuleSetItem;
pub use rule_set::{RuleSet, build_from_options, build_rule_set};

/// Compiles `route.rules`; an error names the rule it is in, as sing-box does.
pub fn compile(
    rules: &[Rule],
    rule_sets: &HashMap<String, Arc<dyn ours_api::RuleSet>>,
) -> Result<Arc<dyn Rules>, String> {
    compile_with(rules, rule_sets, None)
}

/// Compiles `route.rules` against the host, which the conditions that read its interface table
/// need. Without one, a configuration whose rules name such a condition is refused: the rule
/// could never match, which is worse than not starting.
/// Compiles the rules this module decoded as the section `route.rules`.
pub fn compile_section(
    sections: &ours_api::config::Blocks,
    rule_sets: &HashMap<String, Arc<dyn ours_api::RuleSet>>,
    host: Option<&Arc<dyn ours_api::host::Host>>,
) -> Result<Arc<dyn Rules>, String> {
    let mut rules = sections
        .get::<Vec<Rule>>("route.rules")
        .cloned()
        .unwrap_or_default();
    let network_type = host.and_then(|host| host.default_interface_type().ok().flatten());
    for rule in &mut rules {
        rule.attach_host(network_type);
    }
    compile_with(&rules, rule_sets, host)
}

pub fn compile_with(
    rules: &[Rule],
    rule_sets: &HashMap<String, Arc<dyn ours_api::RuleSet>>,
    host: Option<&Arc<dyn ours_api::host::Host>>,
) -> Result<Arc<dyn Rules>, String> {
    let rule_sets: HashMap<&str, Arc<RuleSet>> = rule_sets
        .iter()
        .map(|(tag, rule_set)| (tag.as_str(), RuleSet::from_core(Arc::clone(rule_set))))
        .collect();
    let rules: Vec<Compiled> = rules
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            compile_rule(rule, &rule_sets, host)
                .map_err(|error| format!("parse rule[{index}]: {error}"))
        })
        .collect::<Result<_, _>>()?;
    let mut needs = RuleNeeds::default();
    let mut sets = Vec::new();
    for rule in &rules {
        needs = needs.or(rule.condition.needs());
        rule.condition.rule_sets(&mut sets);
    }
    Ok(Arc::new(Router { rules, needs, sets }))
}

/// The rule-sets rules may refer to, by tag.
type RuleSets<'a> = HashMap<&'a str, Arc<RuleSet>>;

pub(crate) struct Router {
    rules: Vec<Compiled>,
    /// What the rules' own conditions need; their rule-sets' may change with an update.
    needs: RuleNeeds,
    sets: Vec<Arc<RuleSet>>,
}

impl Router {
    fn rule_needs(&self) -> RuleNeeds {
        self.sets
            .iter()
            .fold(self.needs, |needs, set| needs.or(set.content.load().needs))
    }
}

struct Compiled {
    condition: Condition,
    description: String,
    action: Action,
}

impl Rules for Router {
    fn len(&self) -> usize {
        self.rules.len()
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn matches(&self, index: usize, metadata: &Metadata, why: Option<&mut String>) -> bool {
        self.rules[index]
            .condition
            .matches(&Subject::Connection(metadata), Scope::default(), why)
    }

    fn action(&self, index: usize) -> &Action {
        &self.rules[index].action
    }

    fn describe(&self, index: usize) -> &str {
        &self.rules[index].description
    }

    fn uses_rule_set(&self, index: usize, tag: &str) -> bool {
        self.rules[index].condition.uses(tag)
    }

    fn needs(&self, metadata: &ours_api::Metadata) -> ours_api::route::Needs {
        // The route options a connection's routing set are the dialer's business, which knows
        // them before the rules do; what the rules add is the process, the neighbour and the
        // default interface's type.
        let mut needs: ours_api::route::Needs = self.rule_needs().into();
        // A connection with a process, neighbour or interface type already known needs no lookup.
        let learned = metadata.learned();
        needs.process &= learned.process.is_none();
        needs.neighbour &= learned.source_mac.is_none();
        needs.network_type &= learned.network_type.is_none();
        needs
    }

    fn dependencies(&self) -> ours_api::route::Needs {
        self.rule_needs().into()
    }
}

pub(crate) enum Condition {
    Default(Groups),
    Logical {
        and: bool,
        rules: Vec<Condition>,
        invert: bool,
    },
}

pub(crate) use ours_api::rules::Group;

const SOURCE_ADDRESS: u8 = 1;
const SOURCE_PORT: u8 = 2;
const DESTINATION_ADDRESS: u8 = 4;
const DESTINATION_PORT: u8 = 8;

/// Which groups a rule has, and which of them matched (`ruleGroupMatch`).
#[derive(Clone, Copy, Default)]
pub(crate) struct GroupMatch {
    required: u8,
    satisfied: u8,
}

impl GroupMatch {
    fn done(self) -> bool {
        self.required & !self.satisfied == 0
    }

    fn merge(self, other: GroupMatch) -> GroupMatch {
        GroupMatch {
            required: self.required | other.required,
            satisfied: self.satisfied | other.satisfied,
        }
    }
}

/// A default rule: its conditions in the order sing-box describes them, each with its group,
/// and its rule-sets. Without any condition, it matches everything.
pub(crate) struct Groups {
    items: Vec<(Group, Item)>,
    rule_set: Option<RuleSetItem>,
    invert: bool,
    /// Of a DNS rule: the answer its conditions look at.
    response: Option<Binding>,
}

impl Groups {
    fn new(invert: bool) -> Groups {
        Groups {
            items: Vec::new(),
            rule_set: None,
            invert,
            response: None,
        }
    }

    fn push(&mut self, group: Group, item: Item) {
        self.items.push((group, item));
    }

    /// Whether every condition of its own matches (`evaluateForMerge`), then which groups do
    /// (`evaluateGroups`). Pre-matching for the legacy DNS mode leaves the destination
    /// address conditions out and records them in `deferred` for the answer to decide.
    ///
    /// sing-box asks the groups first. The conditions have no side effects, and a rule whose own
    /// condition fails matches nothing whatever its groups say, so asking the cheap ones first
    /// changes only the cost.
    fn evaluate(
        &self,
        subject: &Subject<'_>,
        scope: Scope,
        deferred: &mut u8,
    ) -> Option<GroupMatch> {
        for (group, item) in &self.items {
            if matches!(group, Group::Each) && !item.matches(subject, scope) {
                return None;
            }
        }
        let ignore = subject.ignores_destination_ip();
        let mut groups = GroupMatch::default();
        let (mut destination_ip, mut destination_address) = (false, false);
        for (group, item) in &self.items {
            let bit = match group {
                Group::Each => continue,
                Group::SourceAddress => SOURCE_ADDRESS,
                Group::SourcePort => SOURCE_PORT,
                Group::DestinationAddress => {
                    destination_address = true;
                    DESTINATION_ADDRESS
                }
                Group::DestinationIp => {
                    destination_ip = true;
                    if scope.match_source {
                        SOURCE_ADDRESS
                    } else if ignore {
                        continue;
                    } else {
                        DESTINATION_ADDRESS
                    }
                }
                Group::DestinationPort => DESTINATION_PORT,
            };
            groups.required |= bit;
            if groups.satisfied & bit == 0 && item.matches(subject, scope) {
                groups.satisfied |= bit;
            }
        }
        if ignore && !scope.match_source && destination_ip && !destination_address {
            *deferred |= DESTINATION_ADDRESS;
        }
        Some(groups)
    }

    /// sing-box's `DefaultDNSRule.Match`: a rule that matches answers does so on the one it
    /// names, and without one only an inverted rule matches.
    fn eval(&self, subject: &Subject<'_>, scope: Scope, deferred: &mut u8) -> bool {
        match (&self.response, subject) {
            (Some(binding), Subject::Query(asked)) => {
                let response = match binding {
                    Binding::Anonymous => asked.responses.anonymous,
                    Binding::Tag(tag) => asked
                        .responses
                        .named
                        .and_then(|named| named.get(tag))
                        .and_then(Option::as_ref),
                };
                let Some(response) = response else {
                    return self.invert;
                };
                let bound = Subject::Query(Asked {
                    response: Some(response),
                    from_response: true,
                    ..*asked
                });
                self.eval_unbound(&bound, scope, deferred)
            }
            _ => self.eval_unbound(subject, scope, deferred),
        }
    }

    /// sing-box's `abstractDefaultRule.Match`.
    fn eval_unbound(&self, subject: &Subject<'_>, scope: Scope, deferred: &mut u8) -> bool {
        if self.items.is_empty() && self.rule_set.is_none() {
            return true;
        }
        let matched = self.inner(subject, scope, deferred).is_some();
        if self.invert {
            if !matched {
                *deferred = 0;
                return true;
            }
            return *deferred != 0;
        }
        matched
    }

    /// Whether the rule matches, with the rule-set rule that did when one did.
    fn inner(
        &self,
        subject: &Subject<'_>,
        scope: Scope,
        deferred: &mut u8,
    ) -> Option<Option<(&str, usize)>> {
        let groups = self.evaluate(subject, scope, deferred)?;
        let found = match &self.rule_set {
            Some(rule_set) => Some(rule_set.matches(groups, subject, deferred)?),
            None if groups.done() => None,
            None => return None,
        };
        *deferred &= !groups.satisfied;
        Some(found)
    }

    fn matches(&self, subject: &Subject<'_>, scope: Scope, why: Option<&mut String>) -> bool {
        let mut deferred = 0;
        let matched = self.eval(subject, scope, &mut deferred);
        if let Some(why) = why {
            let found = self.inner(subject, scope, &mut 0).flatten();
            let mut results: Vec<String> = self
                .items
                .iter()
                .map(|(_, item)| {
                    format!(
                        "{} {}",
                        item.description,
                        if item.matches(subject, scope) {
                            "✓"
                        } else {
                            "✗"
                        }
                    )
                })
                .collect();
            if let Some(rule_set) = &self.rule_set {
                results.push(match &found {
                    Some((tag, index)) => {
                        format!("{} ✓ ({tag}: rule[{index}])", rule_set.description)
                    }
                    None => format!("{} ✗", rule_set.description),
                });
            }
            why.push_str(&results.join(", "));
            if self.invert {
                why.push_str(", inverted");
            }
        }
        matched
    }

    fn describe(&self) -> String {
        let items = self.items.iter().map(|(_, item)| item.description.as_str());
        items
            .chain(
                self.rule_set
                    .iter()
                    .map(|rule_set| rule_set.description.as_str()),
            )
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// What its conditions need, its rule-sets' left out.
    fn needs(&self) -> RuleNeeds {
        let mut needs = RuleNeeds::default();
        for (_, item) in &self.items {
            let item = item.needs();
            needs.process |= item.process;
            needs.neighbour |= item.neighbour;
            needs.network_type |= item.network_type;
        }
        needs
    }
}

impl Condition {
    /// sing-box's `Match` of either rule, `deferred` its `DeferredIPCIDRMatchGroups`.
    pub(crate) fn eval(&self, subject: &Subject<'_>, scope: Scope, deferred: &mut u8) -> bool {
        match self {
            Condition::Default(groups) => groups.eval(subject, scope, deferred),
            Condition::Logical { and, rules, invert } => {
                let before = *deferred;
                let mut matched = *and;
                let mut gathered = 0;
                for rule in rules {
                    // sing-box resets the rule cache for each sub-rule: rule-set flags too.
                    *deferred = 0;
                    let sub = rule.eval(subject, Scope::default(), deferred);
                    if *and {
                        if !sub {
                            matched = false;
                            gathered = 0;
                            break;
                        }
                        gathered |= *deferred;
                    } else if sub {
                        matched = true;
                        if *deferred == 0 {
                            gathered = 0;
                            break;
                        }
                        gathered |= *deferred;
                    }
                }
                *deferred = before;
                if matched {
                    *deferred |= gathered;
                }
                if *invert {
                    return !matched || gathered != 0;
                }
                matched
            }
        }
    }

    pub(crate) fn matches(
        &self,
        subject: &Subject<'_>,
        scope: Scope,
        why: Option<&mut String>,
    ) -> bool {
        match self {
            Condition::Default(groups) => groups.matches(subject, scope, why),
            Condition::Logical { and, rules, invert } => {
                let matched = self.eval(subject, scope, &mut 0);
                if let Some(why) = why {
                    let parts: Vec<String> = rules
                        .iter()
                        .map(|rule| {
                            let mut part = String::new();
                            let sub = rule.matches(subject, Scope::default(), Some(&mut part));
                            format!("({part}) {}", if sub { "✓" } else { "✗" })
                        })
                        .collect();
                    why.push_str(&parts.join(if *and { " && " } else { " || " }));
                    if *invert {
                        why.push_str(", inverted");
                    }
                }
                matched
            }
        }
    }

    /// As sing-box writes the rule in its logs.
    pub(crate) fn describe(&self) -> String {
        let (text, invert) = match self {
            Condition::Default(groups) => (groups.describe(), groups.invert),
            Condition::Logical { and, rules, invert } => {
                let parts: Vec<String> = rules.iter().map(Condition::describe).collect();
                (parts.join(if *and { " && " } else { " || " }), *invert)
            }
        };
        if invert { format!("!({text})") } else { text }
    }

    pub(crate) fn uses(&self, tag: &str) -> bool {
        match self {
            Condition::Default(groups) => groups
                .rule_set
                .as_ref()
                .is_some_and(|rule_set| rule_set.uses(tag)),
            Condition::Logical { rules, .. } => rules.iter().any(|rule| rule.uses(tag)),
        }
    }

    /// Adds the rule-sets it matches against to `sets`.
    fn rule_sets(&self, sets: &mut Vec<Arc<RuleSet>>) {
        match self {
            Condition::Default(groups) => {
                for set in groups.rule_set.iter().flat_map(|item| &item.sets) {
                    if !sets.iter().any(|known| Arc::ptr_eq(known, set)) {
                        sets.push(Arc::clone(set));
                    }
                }
            }
            Condition::Logical { rules, .. } => {
                for rule in rules {
                    rule.rule_sets(sets);
                }
            }
        }
    }

    /// What its conditions need looked up before the walk, its rule-sets' left out: an update
    /// may change those.
    pub(crate) fn needs(&self) -> RuleNeeds {
        match self {
            Condition::Default(groups) => groups.needs(),
            Condition::Logical { rules, .. } => {
                let mut needs = RuleNeeds::default();
                for rule in rules {
                    let rule = rule.needs();
                    needs.process |= rule.process;
                    needs.neighbour |= rule.neighbour;
                    needs.network_type |= rule.network_type;
                }
                needs
            }
        }
    }
}

/// sing-box's `IsValid`: a logical rule needs rules, and a rule inside one needs conditions of
/// its own. A rule at the top always has an action, which counts.
fn valid(rule: &Rule, nested: bool) -> bool {
    match rule.type_name.as_str() {
        "logical" => {
            !rule.logical_options.raw.rules.is_empty()
                && rule
                    .logical_options
                    .raw
                    .rules
                    .iter()
                    .all(|rule| valid(rule, true))
        }
        _ => {
            !nested
                || RawDefaultRule {
                    invert: false,
                    ..rule.default_options.raw.clone()
                } != RawDefaultRule::default()
        }
    }
}

/// What the rules of a configuration need looked up before they are walked.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RuleNeeds {
    process: bool,
    neighbour: bool,
    network_type: bool,
}

impl From<RuleNeeds> for ours_api::route::Needs {
    fn from(needs: RuleNeeds) -> Self {
        ours_api::route::Needs {
            process: needs.process,
            neighbour: needs.neighbour,
            network_type: needs.network_type,
        }
    }
}

impl RuleNeeds {
    pub(crate) fn or(self, other: RuleNeeds) -> RuleNeeds {
        RuleNeeds {
            process: self.process | other.process,
            neighbour: self.neighbour | other.neighbour,
            network_type: self.network_type | other.network_type,
        }
    }
}

fn compile_rule(
    rule: &Rule,
    rule_sets: &RuleSets,
    host: Option<&Arc<dyn ours_api::host::Host>>,
) -> Result<Compiled, String> {
    if !valid(rule, false) {
        return Err("missing conditions".to_string());
    }
    let (condition, action) = match rule.type_name.as_str() {
        "logical" => (
            logical(&rule.logical_options.raw, rule_sets, host)?,
            &rule.logical_options.rule_action,
        ),
        _ => (
            default(&rule.default_options.raw, rule_sets, host)?,
            &rule.default_options.rule_action,
        ),
    };
    let action = compile_action(action, &rule.host).map_err(|error| format!("action: {error}"))?;
    Ok(Compiled {
        description: condition.describe(),
        condition,
        action,
    })
}

fn logical(
    raw: &RawLogicalRule,
    rule_sets: &RuleSets,
    host: Option<&Arc<dyn ours_api::host::Host>>,
) -> Result<Condition, String> {
    let and = match raw.mode.as_str() {
        "and" => true,
        "or" => false,
        mode => return Err(format!("unknown logical mode: {mode}")),
    };
    let rules = raw
        .rules
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            let condition = match rule.type_name.as_str() {
                "logical" => logical(&rule.logical_options.raw, rule_sets, host),
                _ => default(&rule.default_options.raw, rule_sets, host),
            };
            condition.map_err(|error| format!("sub rule[{index}]: {error}"))
        })
        .collect::<Result<_, _>>()?;
    Ok(Condition::Logical {
        and,
        rules,
        invert: raw.invert,
    })
}

/// The conditions this build cannot match on, with the reason: a mechanism the platform does not
/// offer, or a component a later phase brings.
fn unsupported(raw: &RawDefaultRule) -> Option<String> {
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

fn default(
    raw: &RawDefaultRule,
    rule_sets: &RuleSets,
    host: Option<&Arc<dyn ours_api::host::Host>>,
) -> Result<Condition, String> {
    // The conditions ask the host at match time, through what `Dispatcher::enrich` learned; a
    // rule built without one matches nothing, and the instance refuses such a configuration.
    let _ = host;
    if !raw.geosite.is_empty() {
        return Err("geosite database is no longer supported, use rule sets instead".to_string());
    }
    if !raw.source_geoip.is_empty() || !raw.geoip.is_empty() {
        return Err("geoip database is no longer supported, use rule sets instead".to_string());
    }
    let unsupported = unsupported(raw);

    if let Some(reason) = unsupported {
        return Err(reason);
    }
    let mut groups = Groups::new(raw.invert);
    // The order of sing-box's `NewDefaultRule`, which its descriptions follow.
    if !raw.inbound.is_empty() {
        groups.push(Group::Each, Item::inbound(&raw.inbound)?);
    }
    if raw.ip_version > 0 {
        groups.push(Group::Each, Item::ip_version(raw.ip_version)?);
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
    if !raw.client.is_empty() {
        groups.push(Group::Each, Item::client(&raw.client)?);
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
        groups.push(
            Group::DestinationAddress,
            Item::domain_regex(&raw.domain_regex)
                .map_err(|error| format!("domain_regex: {error}"))?,
        );
    }
    if !raw.source_ip_cidr.is_empty() {
        let item = Item::cidr(true, &raw.source_ip_cidr)
            .map_err(|error| format!("source_ip_cidr: {error}"))?;
        groups.push(Group::SourceAddress, item);
    }
    if raw.source_ip_is_private {
        groups.push(Group::SourceAddress, Item::is_private(true)?);
    }
    if !raw.ip_cidr.is_empty() {
        groups.push(
            Group::DestinationIp,
            Item::cidr(false, &raw.ip_cidr).map_err(|error| format!("ip_cidr: {error}"))?,
        );
    }
    if raw.ip_is_private {
        groups.push(Group::DestinationIp, Item::is_private(false)?);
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
    if !raw.rule_set.is_empty() {
        if raw.deprecated_rule_set_ipcidr_match_source {
            return Err("rule_set_ipcidr_match_source is no longer supported, use rule_set_ip_cidr_match_source".to_string());
        }
        groups.rule_set = Some(RuleSetItem::new(
            &raw.rule_set,
            raw.rule_set_ip_cidr_match_source,
            false,
            rule_sets,
        )?);
    }
    Ok(Condition::Default(groups))
}

pub(crate) fn duration(value: ours_codec::types::Duration) -> Option<Duration> {
    u64::try_from(value.as_nanos())
        .ok()
        .filter(|&nanos| nanos > 0)
        .map(Duration::from_nanos)
}

fn route_options(
    raw: &RawRouteOptionsActionOptions,
    host: &RuleHost,
) -> Result<RouteOptions, String> {
    // The lists a dialer takes are the rule's own; `RuleHost` carries them because the action
    // options do not hold them in the decoded form. A rule compiled without `attach_host` has
    // none, and its strategy then picks by the default interface alone.
    let _ = host;
    let unsupported = [
        (
            raw.tls_fragment
                || raw.tls_record_fragment
                || raw.tls_fragment_fallback_delay.as_nanos() != 0,
            "tls.fragment",
        ),
        (
            !raw.tls_spoof.is_empty() || !raw.tls_spoof_method.is_empty(),
            "tls.spoof",
        ),
    ];
    if let Some((_, name)) = unsupported.iter().find(|(present, _)| *present) {
        return Err(format!("{name}: not implemented yet"));
    }
    let override_address = match raw.override_address.as_str() {
        "" => None,
        address => {
            let unwrapped = address
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
                .unwrap_or(address);
            Some(match unwrapped.parse() {
                Ok(ip) => Override::Ip(ip),
                Err(_) => Override::Domain(address.into()),
            })
        }
    };
    Ok(RouteOptions {
        override_address,
        override_port: Some(raw.override_port).filter(|&port| port != 0),
        udp_timeout: duration(raw.udp_timeout),
        udp_connect: raw.udp_connect,
        udp_disable_domain_unmapping: raw.udp_disable_domain_unmapping,
        reload: raw.reload,
        network: ours_api::NetworkOptions {
            strategy: raw.network_strategy,
            network_type: host.action.network_type.clone(),
            fallback_network_type: host.action.fallback_network_type.clone(),
            fallback_delay: (raw.fallback_delay != 0)
                .then(|| Duration::from_millis(u64::from(raw.fallback_delay))),
        },
    })
}

fn compile_action(action: &RuleAction, host: &RuleHost) -> Result<Action, String> {
    Ok(match action.action.as_str() {
        "" | "route" => Action::Route {
            outbound: action.route_options.outbound.clone(),
            options: route_options(&action.route_options.route_options, host)?,
        },
        "route-options" => {
            Action::RouteOptions(route_options(&action.route_options_options, host)?)
        }
        "bypass" => Action::Bypass {
            outbound: Some(action.bypass_options.outbound.clone())
                .filter(|outbound| !outbound.is_empty()),
            options: route_options(&action.bypass_options.route_options, host)?,
        },
        "reject" => Action::Reject(Reject {
            method: match action.reject_options.method.as_str() {
                "drop" => RejectMethod::Drop,
                "reply" => RejectMethod::Reply,
                _ => RejectMethod::Default,
            },
            no_drop: action.reject_options.no_drop,
        }),
        "sniff" => {
            let names = action.sniff_options.sniffer.to_vec();
            let (stream, packet) = ours_sniff::by_names(&names)?;
            Action::Sniff(Sniff {
                names,
                selected: std::sync::Arc::new(ours_sniff::Selected { stream, packet }),
                timeout: duration(action.sniff_options.timeout),
            })
        }
        "hijack-dns" => Action::HijackDns,
        "resolve" => {
            let resolve = &action.resolve_options;
            Action::Resolve(ours_api::Resolver {
                server: resolve.server.clone(),
                strategy: resolve.strategy,
                disable_cache: resolve.disable_cache,
                disable_optimistic_cache: resolve.disable_optimistic_cache,
                rewrite_ttl: resolve.rewrite_ttl,
                timeout: duration(resolve.timeout),
                client_subnet: resolve
                    .client_subnet
                    .as_ref()
                    .and_then(|prefix| Some((prefix.0.addr.to_std()?, prefix.0.bits))),
            })
        }
        other => return Err(format!("unknown rule action: {other}")),
    })
}

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "router",
    requires: &["tls", "cache"],
    provides: &[
        ours_api::Provide::RuleSets(build_rule_set),
        ours_api::Provide::Rules(compile_section),
        ours_api::Provide::Unit(|| Box::new(DnsRules)),
        ours_api::Provide::Section {
            key: "http_clients",
            kind: None,
            decode: |node, _| {
                let decoded = ours_api::config::Decoded::of::<Vec<ours_http_config::HTTPClient>>(
                    &ours_config::tagged(node, "http_clients")?,
                )?;
                Ok(decoded.each::<ours_http_config::HTTPClient>(
                    ours_api::ComponentKind::HttpClient,
                    |client| &client.tag,
                ))
            },
        },
        ours_api::Provide::Section {
            key: "route.rules",
            kind: Some(ours_api::ComponentKind::Route),
            decode: syntax::route_rules,
        },
        ours_api::Provide::Schema {
            name: "route",
            schema: schema::route,
        },
        ours_api::Provide::Schema {
            name: "rule_sets",
            schema: schema::rule_sets,
        },
        ours_api::Provide::Section {
            key: "route.default_http_client",
            kind: None,
            decode: syntax::default_http_client,
        },
        ours_api::Provide::Point("conditions"),
        ours_api::Provide::Extension {
            point: "conditions",
            key: "dns",
            value: &(syntax::dns_conditions as ours_dns_types::rules::ReadConditions),
        },
        ours_api::Provide::RuleSet {
            key: "remote",
            decode: syntax::remote_rule_set,
        },
        ours_api::Provide::RuleSet {
            key: "file",
            decode: syntax::file_rule_set,
        },
        ours_api::Provide::RuleSet {
            key: "inline",
            decode: syntax::inline_rule_set,
        },
    ],
};

/// Publishes the compiler of DNS rules, whose conditions are the route rules', and the HTTP
/// clients remote rule-sets download with.
struct DnsRules;

impl ours_api::Unit for DnsRules {
    fn build(&self, build: &mut ours_api::Build<'_>) -> Result<Box<dyn ours_api::Stage>, String> {
        build
            .services
            .insert(Arc::new(ours_dns_types::rules::Compiler(compile_dns)));
        #[cfg(feature = "rule-set-remote")]
        {
            let clients = build
                .section::<Vec<ours_http_config::HTTPClient>>("http_clients")
                .map(Vec::as_slice)
                .unwrap_or_default();
            build.services.insert(Arc::new(remote::Clients::of(
                build.section::<String>("route.default_http_client"),
                clients,
            )));
        }
        Ok(Box::new(ours_api::Done))
    }
}

#[cfg(test)]
mod feature_tests {
    #[test]
    fn omitted_conditions_fail_after_full_schema_decoding() {
        for (enabled, feature, field) in [
            (
                cfg!(feature = "rule-metadata"),
                "rule-metadata",
                r#""inbound":"lan""#,
            ),
            (
                cfg!(feature = "rule-ip"),
                "rule-ip",
                r#""ip_cidr":"192.0.2.0/24""#,
            ),
            (
                cfg!(feature = "rule-domain"),
                "rule-domain",
                r#""domain":"example.com""#,
            ),
            (cfg!(feature = "rule-port"), "rule-port", r#""port":443"#),
            (
                cfg!(feature = "rule-network"),
                "rule-network",
                r#""network_type":"ethernet""#,
            ),
            (
                cfg!(feature = "rule-neighbor"),
                "rule-neighbor",
                r#""source_hostname":"client""#,
            ),
        ] {
            if enabled {
                continue;
            }
            let written: crate::options::RouteRules = ours_codec::section(
                format!(r#"{{"route":{{"rules":[{{{field},"action":"reject"}}]}}}}"#).as_bytes(),
                "route",
            )
            .unwrap();
            let error = super::compile(&written.rules, &Default::default())
                .err()
                .expect("omitted condition must fail");
            assert!(
                error.contains(feature) && error.contains("available:"),
                "{feature}: {error}"
            );
        }
    }

    #[cfg(not(feature = "rule-dns"))]
    #[test]
    fn omitted_dns_condition_fails_after_schema_decoding() {
        let dns: ours_dns_types::options::DNSOptions = ours_codec::section(
            br#"{"dns":{"rules":[{"query_type":"A","action":"reject"}]}}"#,
            "dns",
        )
        .unwrap();
        let error = super::compile_dns(&dns.raw.rules, &Default::default())
            .err()
            .expect("omitted DNS condition must fail");
        assert!(error.contains("rule-dns"), "{error}");
    }
}

#[cfg(all(test, feature = "rule-conditions"))]
mod order_tests {
    use std::net::SocketAddr;

    use super::*;
    use ours_api::{Destination, Network};

    /// `Groups::evaluate` asking the groups before the conditions of their own, as sing-box does.
    fn groups_first(
        groups: &Groups,
        subject: &Subject<'_>,
        scope: Scope,
        deferred: &mut u8,
    ) -> Option<GroupMatch> {
        let ignore = subject.ignores_destination_ip();
        let mut matched = GroupMatch::default();
        let (mut destination_ip, mut destination_address) = (false, false);
        for (group, item) in &groups.items {
            let bit = match group {
                Group::Each => continue,
                Group::SourceAddress => SOURCE_ADDRESS,
                Group::SourcePort => SOURCE_PORT,
                Group::DestinationAddress => {
                    destination_address = true;
                    DESTINATION_ADDRESS
                }
                Group::DestinationIp => {
                    destination_ip = true;
                    if scope.match_source {
                        SOURCE_ADDRESS
                    } else if ignore {
                        continue;
                    } else {
                        DESTINATION_ADDRESS
                    }
                }
                Group::DestinationPort => DESTINATION_PORT,
            };
            matched.required |= bit;
            if matched.satisfied & bit == 0 && item.matches(subject, scope) {
                matched.satisfied |= bit;
            }
        }
        if ignore && !scope.match_source && destination_ip && !destination_address {
            *deferred |= DESTINATION_ADDRESS;
        }
        for (group, item) in &groups.items {
            if matches!(group, Group::Each) && !item.matches(subject, scope) {
                return None;
            }
        }
        Some(matched)
    }

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }

        fn pick<'a>(&mut self, of: &[&'a str]) -> &'a str {
            of[self.below(of.len())]
        }
    }

    const INBOUNDS: &[&str] = &["in", "lan", "vpn"];
    const DOMAINS: &[&str] = &["a.example", "b.example", "example", "c.test"];
    const CIDRS: &[&str] = &["10.0.0.0/8", "192.0.2.0/24", "2001:db8::/32", "0.0.0.0/0"];
    const ADDRESSES: &[&str] = &["10.1.2.3", "192.0.2.7", "2001:db8::1", "203.0.113.5"];

    fn rule(rng: &mut Rng, depth: usize) -> String {
        if depth < 2 && rng.below(5) == 0 {
            let members: Vec<String> = (0..1 + rng.below(3))
                .map(|_| rule(rng, depth + 1))
                .collect();
            return format!(
                r#"{{"type": "logical", "mode": "{}", "rules": [{}], "invert": {}}}"#,
                rng.pick(&["and", "or"]),
                members.join(", "),
                rng.below(2) == 0
            );
        }
        let mut fields = Vec::new();
        while fields.is_empty() {
            for kind in 0..11 {
                if rng.below(4) != 0 {
                    continue;
                }
                fields.push(match kind {
                    0 => format!(r#""inbound": "{}""#, rng.pick(INBOUNDS)),
                    1 => format!(r#""network": "{}""#, rng.pick(&["tcp", "udp"])),
                    2 => format!(r#""protocol": "{}""#, rng.pick(&["tls", "http"])),
                    3 => format!(r#""domain_suffix": "{}""#, rng.pick(DOMAINS)),
                    4 => format!(r#""domain_keyword": "{}""#, rng.pick(&["a", "test"])),
                    5 => format!(r#""ip_cidr": "{}""#, rng.pick(CIDRS)),
                    6 => format!(r#""source_ip_cidr": "{}""#, rng.pick(CIDRS)),
                    7 => format!(r#""port": {}"#, rng.pick(&["53", "443", "80"])),
                    8 => format!(r#""port_range": "{}""#, rng.pick(&["1:100", "400:500"])),
                    9 => format!(r#""source_port": {}"#, rng.pick(&["1000", "2000"])),
                    _ => r#""ip_is_private": true"#.to_string(),
                });
            }
        }
        format!(
            r#"{{{}, "invert": {}}}"#,
            fields.join(", "),
            rng.below(3) == 0
        )
    }

    fn connection(rng: &mut Rng) -> Metadata {
        let port = [53, 443, 80, 450][rng.below(4)];
        let destination = if rng.below(2) == 0 {
            Destination::Domain(rng.pick(DOMAINS).into(), port)
        } else {
            Destination::Socket(SocketAddr::new(rng.pick(ADDRESSES).parse().unwrap(), port))
        };
        let source = SocketAddr::new(
            rng.pick(ADDRESSES).parse().unwrap(),
            [1000, 2000][rng.below(2)],
        );
        let network = [Network::Tcp, Network::Udp][rng.below(2)];
        let mut metadata = Metadata::new(
            rng.pick(INBOUNDS).into(),
            "test",
            network,
            source,
            destination,
        );
        if rng.below(2) == 0 {
            let learned = metadata.learn();
            learned.protocol = Some("tls");
            learned.domain = Some(rng.pick(DOMAINS).into());
        }
        metadata
    }

    fn every_groups<'a>(condition: &'a Condition, out: &mut Vec<&'a Groups>) {
        match condition {
            Condition::Default(groups) => out.push(groups),
            Condition::Logical { rules, .. } => {
                for rule in rules {
                    every_groups(rule, out);
                }
            }
        }
    }

    #[test]
    fn own_conditions_first_change_no_answer() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..2000 {
            let rules: Vec<String> = (0..1 + rng.below(6))
                .map(|_| {
                    let body = rule(&mut rng, 0);
                    format!(r#"{}, "outbound": "o"}}"#, &body[..body.len() - 1])
                })
                .collect();
            let text = format!(r#"{{"route": {{"rules": [{}]}}}}"#, rules.join(", "));
            let written: crate::options::RouteRules =
                ours_codec::section(text.as_bytes(), "route").unwrap();
            let compiled = compile(&written.rules, &Default::default()).unwrap();
            let router = compiled.as_any().unwrap().downcast_ref::<Router>().unwrap();
            let mut all = Vec::new();
            for rule in &router.rules {
                every_groups(&rule.condition, &mut all);
            }
            for _ in 0..8 {
                let metadata = connection(&mut rng);
                let query = ours_dns_types::rules::Query {
                    metadata: Some(&metadata),
                    domain: rng.pick(DOMAINS).to_string(),
                    query_type: 1,
                    ip_version: 0,
                    client_subnet: None,
                    dnssec: false,
                    outbound: None,
                };
                let subjects = [
                    Subject::Connection(&metadata),
                    Subject::Query(Asked {
                        query: &query,
                        response: None,
                        responses: Default::default(),
                        from_response: false,
                        ignore_destination_ip: true,
                    }),
                ];
                for subject in &subjects {
                    for groups in &all {
                        for match_source in [false, true] {
                            let scope = Scope {
                                match_source,
                                accept_empty: false,
                            };
                            let (mut old, mut new) = (0, 0);
                            let want = groups_first(groups, subject, scope, &mut old);
                            let got = groups.evaluate(subject, scope, &mut new);
                            assert_eq!(
                                want.map(|m| (m.required, m.satisfied, old)),
                                got.map(|m| (m.required, m.satisfied, new)),
                                "{text}"
                            );
                        }
                    }
                }
            }
        }
    }
}
