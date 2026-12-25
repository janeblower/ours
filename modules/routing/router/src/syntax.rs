//! Route rules, their conditions and rule-sets as the native configuration writes them, read
//! into the nodes the option types decode.

use ours_api::config::Scope;
use ours_api::rules::Place;
use ours_codec::Result;
use ours_codec::types::Listable;
use ours_codec::{Cx, Fields, decode_struct};
use ours_config::{self as config, error};
use ours_dns_types::options::{
    DNSRule, DefaultDNSRule, LogicalDNSRule, RawDefaultDNSRule, RawLogicalDNSRule,
    RejectActionOptions,
};
use ours_json::{Member, Node, Span, Value};

use crate::options::{
    DefaultHeadlessRule, DefaultRule, HeadlessRule, LogicalHeadlessRule, LogicalRule,
    RawDefaultRule, RawLogicalRule, RawRouteOptionsActionOptions, RouteActionOptions, Rule,
    RuleAction,
};

const RULE_KEYS: &[&str] = &["match", "do", "to"];
const PATTERN_CHARS: &[char] = &['*', '?', '[', ']', '{', '}'];

fn member(key: &str, value: Node) -> Member {
    Member {
        key: key.to_string(),
        key_span: value.span,
        value,
    }
}

fn text(value: &str, span: Span) -> Node {
    Node {
        value: Value::String(value.to_string()),
        span,
    }
}

fn object(members: Vec<Member>, span: Span) -> Node {
    Node {
        value: Value::Object(members),
        span,
    }
}

fn array(items: Vec<Node>, span: Span) -> Node {
    Node {
        value: Value::Array(items),
        span,
    }
}

fn renamed(member: Member, key: &str) -> Member {
    Member {
        key: key.to_string(),
        ..member
    }
}

fn strict() -> Cx {
    let mut cx = Cx::new();
    cx.exact_names = true;
    cx
}

/// The UDP of a connection a rule routes.
const UDP: &[(&str, &str)] = &[
    ("timeout", "udp_timeout"),
    ("connect", "udp_connect"),
    ("disable_domain_unmapping", "udp_disable_domain_unmapping"),
];
const TLS_FRAGMENT: &[(&str, &str)] = &[
    ("packet", "tls_fragment"),
    ("record", "tls_record_fragment"),
    ("fallback_delay", "tls_fragment_fallback_delay"),
];
const TLS_SPOOF: &[(&str, &str)] = &[("sni", "tls_spoof"), ("method", "tls_spoof_method")];

/// The members of a rule's `options`: `override: host:port` as sing-box's two members, and
/// `fallback_delay` in sing-box's milliseconds; sing-box's flat names of the blocks `interfaces`,
/// `udp` and `tls` (`fragment`, `spoof`) are refused.
fn route_options(mut members: Vec<Member>) -> Result<Vec<Member>> {
    for (block, fields) in [("tls.fragment", TLS_FRAGMENT), ("tls.spoof", TLS_SPOOF)] {
        if let Some((member, (key, _))) = members
            .iter()
            .find_map(|member| Some((member, fields.iter().find(|(_, name)| *name == member.key)?)))
        {
            return Err(error(
                member.key_span,
                format!("`{}` is `{block}.{key}`", member.key),
            ));
        }
    }
    config::override_address(&mut members)?;
    config::nested(&members, "interfaces", config::INTERFACES)?;
    config::nested(&members, "udp", UDP)?;
    if let Some(member) = members
        .iter_mut()
        .find(|member| member.key == "fallback_delay")
    {
        // sing-box counts this one in milliseconds; every other duration is written as one.
        let Value::String(text) = &member.value.value else {
            return Err(error(
                member.value.span,
                "fallback_delay: a duration, as `300ms`",
            ));
        };
        let parsed = ours_codec::types::Duration::parse(text)
            .map_err(|message| error(member.value.span, format!("fallback_delay: {message}")))?;
        let millis = u64::try_from(parsed.as_nanos() / 1_000_000)
            .map_err(|_| error(member.value.span, "fallback_delay: a positive duration"))?;
        member.value.value = Value::Number(ours_json::Number::from(millis));
    }
    if let Some(tls) = members.iter().find(|member| member.key == "tls") {
        let fields = config::members(&tls.value, "tls")?;
        config::nested(&fields, "fragment", TLS_FRAGMENT)?;
        config::nested(&fields, "spoof", TLS_SPOOF)?;
        if let Some(field) = fields
            .iter()
            .find(|field| field.key != "fragment" && field.key != "spoof")
        {
            return Err(error(
                field.key_span,
                ours_codec::suggest::unknown_field("tls", &field.key, &["fragment", "spoof"]),
            ));
        }
    }
    Ok(members)
}

/// Reads the members of a block into the fields of `target`, by their exact names.
fn read<T: Fields>(target: &mut T, members: Vec<Member>, span: Span) -> Result<()> {
    decode_struct(
        target,
        &Node {
            value: Value::Object(members),
            span,
        },
        &mut strict(),
    )
}

/// The rules of `route`, in order; each keeps the position of the first item it was written as,
/// and a `do: options` with the `to` after it is one rule.
pub fn route_rules(node: &Node, scope: &dyn Scope) -> Result<ours_api::config::Decoded> {
    let items = config::list(node, "rules")?;
    let mut rules = Vec::new();
    let mut written = Vec::new();
    let mut index = 0;
    while index < items.len() {
        let fused = items
            .get(index + 1)
            .and_then(|next| config::fuse_options(&items[index], next));
        let (rule, taken) = match fused {
            Some((options, rule)) => {
                // The rules the loader adds before the written ones are none of the section.
                let written = |item: &&Node| {
                    node.span.start <= item.span.start && item.span.end <= node.span.end
                };
                let place = items[..=index].iter().filter(written).count();
                (route_rule(scope, &rule, Some((options, place)))?, 2)
            }
            None => (route_rule(scope, &items[index], None)?, 1),
        };
        written.push(items[index].span);
        rules.push(rule);
        index += taken;
    }
    let mut decoded = ours_api::config::Decoded::new(rules);
    decoded.written = written;
    Ok(decoded)
}

enum Target {
    Outbound(String),
    /// A refusal: `None` for the default method.
    Block(Option<Node>),
    HijackDns,
    Bypass,
}

/// A `to` of a route rule.
fn target(scope: &dyn Scope, node: &Node) -> Result<Target> {
    const EXPECTED: &str = "expected `block`, `hijack-dns`, `bypass`, `outbound: <name>`, `group: <name>` or `block: <method>`";
    match &node.value {
        Value::String(word) => match word.as_str() {
            "block" => Ok(Target::Block(None)),
            "hijack-dns" => Ok(Target::HijackDns),
            "bypass" => Ok(Target::Bypass),
            other => {
                let hint = match scope.kind(other) {
                    Some(kind) => {
                        let article = if kind == "outbound" { "an" } else { "a" };
                        format!(": `{other}` is {article} {kind}, use `{kind}: {other}`")
                    }
                    None => format!(", not `{other}`"),
                };
                Err(error(node.span, format!("to: {EXPECTED}{hint}")))
            }
        },
        Value::Object(_) => {
            let choice = config::single(node, "to")?;
            match choice.key.as_str() {
                "outbound" | "group" => {
                    Ok(Target::Outbound(scope.of_kind(&choice.value, &choice.key)?))
                }
                "block" => {
                    config::string(&choice.value, "block")?;
                    Ok(Target::Block(Some(choice.value)))
                }
                other => Err(error(
                    choice.key_span,
                    format!("to: {EXPECTED}, not `{other}`"),
                )),
            }
        }
        _ => Err(error(node.span, format!("to: {EXPECTED}"))),
    }
}

fn reject(method: Option<&Node>) -> Result<RejectActionOptions> {
    let method = match method {
        Some(node) => match config::string(node, "block")?.as_str() {
            "" | "default" => "default".to_string(),
            method @ ("drop" | "reply") => method.to_string(),
            method => return Err(error(node.span, format!("unknown reject method: {method}"))),
        },
        None => "default".to_string(),
    };
    Ok(RejectActionOptions {
        method,
        no_drop: false,
    })
}

/// `options` are those of the `do: options` right before the rule, with the rule's place in the
/// list as written.
fn route_rule(scope: &dyn Scope, node: &Node, options: Option<(Node, usize)>) -> Result<Rule> {
    let span = node.span;
    let mut rule = config::members(node, "rule")?;
    let matched = match config::take(&mut rule, "match") {
        Some(condition) => conditions::<RawDefaultRule>(scope, &condition.value)?,
        None => None,
    };
    let foreign = |member: &&Member| {
        matches!(
            member.key.as_str(),
            "action" | "outbound" | "invert" | "type" | "mode" | "rules"
        )
    };
    if let Some(member) = rule.iter().find(foreign).or_else(|| {
        rule.iter()
            .find(|member| !RULE_KEYS.contains(&member.key.as_str()))
    }) {
        return Err(error(member.key_span, foreign_rule_key(scope, member)));
    }
    let action = match (config::take(&mut rule, "do"), config::take(&mut rule, "to")) {
        (Some(_), Some(to)) => {
            return Err(error(
                to.key_span,
                "a rule has either `do` or `to`, not both",
            ));
        }
        (None, None) => return Err(error(span, "a rule needs `do` or `to`")),
        (None, Some(to)) => {
            let target = target(scope, &to.value)?;
            let mut route = RawRouteOptionsActionOptions::default();
            if let Some((options, place)) = &options {
                if let Target::Block(_) = target {
                    return Err(error(
                        to.value.span,
                        format!(
                            "rule {place}: `do: options` right before `to: block` changes nothing: connection options do not apply to a refusal; put `do: sniff` between the two rules"
                        ),
                    ));
                }
                if !matches!(target, Target::Outbound(_) | Target::Bypass) {
                    return Err(error(
                        to.value.span,
                        "route options apply to `outbound`, `group` and `bypass`",
                    ));
                }
                read(
                    &mut route,
                    route_options(config::members(options, "options")?)?,
                    options.span,
                )?;
            }
            match target {
                Target::Outbound(outbound) => RuleAction {
                    action: "route".to_string(),
                    route_options: RouteActionOptions {
                        outbound,
                        route_options: route,
                    },
                    ..RuleAction::default()
                },
                Target::Bypass => RuleAction {
                    action: "bypass".to_string(),
                    bypass_options: RouteActionOptions {
                        outbound: String::new(),
                        route_options: route,
                    },
                    ..RuleAction::default()
                },
                Target::Block(method) => RuleAction {
                    action: "reject".to_string(),
                    reject_options: reject(method.as_ref())?,
                    ..RuleAction::default()
                },
                Target::HijackDns => RuleAction {
                    action: "hijack-dns".to_string(),
                    ..RuleAction::default()
                },
            }
        }
        (Some(action), None) => do_action(&action.value)?,
    };
    config::finish(&rule, "rule", RULE_KEYS)?;
    Ok(rule_of(
        matched.unwrap_or_else(|| Matched::Default(RawDefaultRule::default())),
        action,
    ))
}

/// What a key a rule does not take means, before it reads as a rule without `do` or `to`: the
/// rules of another configuration format write the conditions, the action and the target side
/// by side.
fn foreign_rule_key(scope: &dyn Scope, member: &Member) -> String {
    let instead = match member.key.as_str() {
        "action" => "a rule goes to an outbound with `to: <name>` and acts with `do: …`",
        "outbound" => "the outbound is `to: <name>`",
        "invert" | "type" | "mode" | "rules" => {
            "logic is written in `match` with `any`, `all` and `not`"
        }
        key => {
            let single = Node {
                value: Value::Object(vec![member.clone()]),
                span: member.key_span,
            };
            return match conditions::<RawDefaultRule>(scope, &single) {
                Ok(_) => format!("`{key}` is a condition: it goes in the rule's `match`"),
                Err(_) => ours_codec::suggest::unknown_field("rule", key, RULE_KEYS),
            };
        }
    };
    format!(
        "`{}` is a field of another configuration format: {instead}; see docs/usage/migration.md",
        member.key
    )
}

/// An intermediate route action.
fn do_action(node: &Node) -> Result<RuleAction> {
    let span = node.span;
    let (name, fields) = match &node.value {
        Value::String(name) => (name.clone(), None),
        _ => {
            let choice = config::single(node, "do")?;
            (choice.key.clone(), Some(choice.value))
        }
    };
    let (fields, fields_span) = match &fields {
        Some(fields) => (config::members(fields, &name)?, fields.span),
        None => (Vec::new(), span),
    };
    let mut action = RuleAction::default();
    match name.as_str() {
        "sniff" => {
            action.action = "sniff".to_string();
            let fields = fields
                .into_iter()
                .map(|field| {
                    if field.key == "protocols" {
                        renamed(field, "sniffer")
                    } else {
                        field
                    }
                })
                .collect();
            read(&mut action.sniff_options, fields, fields_span)?;
        }
        "resolve" => {
            action.action = "resolve".to_string();
            if let Some(server) = fields.iter().find(|field| field.key == "server") {
                return Err(error(
                    server.key_span,
                    "resolve: the upstream is chosen by `dns.rules` with an `outbound` condition",
                ));
            }
            let mut fields = fields;
            config::cache(&mut fields)?;
            read(&mut action.resolve_options, fields, fields_span)?;
        }
        "options" => {
            action.action = "route-options".to_string();
            read(
                &mut action.route_options_options.0,
                route_options(fields)?,
                fields_span,
            )?;
            action
                .route_options_options
                .check()
                .map_err(|problem| error(span, problem))?;
        }
        other => {
            return Err(error(
                span,
                format!("do: expected `sniff`, `resolve` or `options`, not `{other}`"),
            ));
        }
    }
    Ok(action)
}

fn mode(and: bool) -> String {
    if and { "and" } else { "or" }.to_string()
}

fn rule_of(matched: Matched<RawDefaultRule>, action: RuleAction) -> Rule {
    match matched {
        Matched::Default(raw) => Rule {
            type_name: "default".to_string(),
            default_options: DefaultRule {
                raw,
                rule_action: action,
            },
            ..Rule::default()
        },
        Matched::Logical { and, rules, invert } => {
            // A rule inside a logical one has no action of its own.
            let rules = rules
                .into_iter()
                .map(|rule| rule_of(rule, RuleAction::default()))
                .collect();
            Rule {
                type_name: "logical".to_string(),
                logical_options: LogicalRule {
                    raw: RawLogicalRule {
                        mode: mode(and),
                        rules,
                        invert,
                    },
                    rule_action: action,
                },
                ..Rule::default()
            }
        }
    }
}

fn dns_rule_of(matched: Matched<RawDefaultDNSRule>) -> DNSRule {
    match matched {
        Matched::Default(raw) => DNSRule {
            type_name: "default".to_string(),
            default_options: DefaultDNSRule {
                raw,
                ..DefaultDNSRule::default()
            },
            ..DNSRule::default()
        },
        Matched::Logical { and, rules, invert } => {
            let rules = rules.into_iter().map(dns_rule_of).collect();
            let raw = RawLogicalDNSRule {
                mode: mode(and),
                rules,
                invert,
            };
            DNSRule {
                type_name: "logical".to_string(),
                logical_options: LogicalDNSRule {
                    raw,
                    ..LogicalDNSRule::default()
                },
                ..DNSRule::default()
            }
        }
    }
}

fn headless_of(matched: Matched<DefaultHeadlessRule>) -> HeadlessRule {
    match matched {
        Matched::Default(raw) => HeadlessRule {
            type_name: "default".to_string(),
            default_options: raw,
            ..HeadlessRule::default()
        },
        Matched::Logical { and, rules, invert } => {
            let rules = rules.into_iter().map(headless_of).collect();
            HeadlessRule {
                type_name: "logical".to_string(),
                logical_options: LogicalHeadlessRule {
                    mode: mode(and),
                    rules,
                    invert,
                },
                ..HeadlessRule::default()
            }
        }
    }
}

/// The fields of a default rule a `match` is read into: a route rule's, a DNS rule's, or those
/// of a rule of a rule-set.
trait Conditions: Default + Fields {
    /// Where the rule is, for the conditions of other modules; a rule-set's format is sing-box's
    /// and has the conditions of that format alone.
    const PLACE: Option<Place>;
    fn invert(&mut self) -> &mut bool;
    fn rule_sets(&mut self) -> Option<&mut Listable<String>>;
    fn extensions(&mut self) -> Option<&mut ours_route_api::rules::Written>;
}

impl Conditions for RawDefaultRule {
    const PLACE: Option<Place> = Some(Place::Route);

    fn invert(&mut self) -> &mut bool {
        &mut self.invert
    }

    fn rule_sets(&mut self) -> Option<&mut Listable<String>> {
        Some(&mut self.rule_set)
    }

    fn extensions(&mut self) -> Option<&mut ours_route_api::rules::Written> {
        Some(&mut self.extensions)
    }
}

impl Conditions for RawDefaultDNSRule {
    const PLACE: Option<Place> = Some(Place::Dns);

    fn invert(&mut self) -> &mut bool {
        &mut self.invert
    }

    fn rule_sets(&mut self) -> Option<&mut Listable<String>> {
        Some(&mut self.rule_set)
    }

    fn extensions(&mut self) -> Option<&mut ours_route_api::rules::Written> {
        Some(&mut self.extensions)
    }
}

impl Conditions for DefaultHeadlessRule {
    const PLACE: Option<Place> = None;

    fn invert(&mut self) -> &mut bool {
        &mut self.invert
    }

    fn rule_sets(&mut self) -> Option<&mut Listable<String>> {
        None
    }

    fn extensions(&mut self) -> Option<&mut ours_route_api::rules::Written> {
        None
    }
}

/// What a `match` says: the conditions of a default rule, or a logical rule of more.
enum Matched<R> {
    Default(R),
    Logical {
        and: bool,
        rules: Vec<Matched<R>>,
        invert: bool,
    },
}

/// The `match` of a DNS rule as a rule without an action, which its module adds.
pub fn dns_conditions(node: &Node, scope: &dyn Scope) -> Result<DNSRule> {
    Ok(dns_rule_of(conditions(scope, node)?.unwrap_or_else(|| {
        Matched::Default(RawDefaultDNSRule::default())
    })))
}

/// Reads a `match`; `None` when it has no condition.
fn conditions<R: Conditions>(scope: &dyn Scope, node: &Node) -> Result<Option<Matched<R>>> {
    let mut map = config::members(node, "match")?;
    let logical = ["any", "all", "not"]
        .into_iter()
        .find(|key| map.iter().any(|member| member.key == *key));
    if let Some(key) = logical {
        let entry = config::take(&mut map, key).expect("present");
        if let Some(other) = map.first() {
            return Err(error(
                other.key_span,
                format!("`{key}` stands alone; put `{}` inside it", other.key),
            ));
        }
        if key == "not" {
            let Some(mut inner) = conditions::<R>(scope, &entry.value)? else {
                return Err(error(
                    entry.key_span,
                    "`not` of no condition matches nothing",
                ));
            };
            match &mut inner {
                Matched::Default(raw) => *raw.invert() ^= true,
                Matched::Logical { invert, .. } => *invert ^= true,
            }
            return Ok(Some(inner));
        }
        let mut rules = Vec::new();
        for item in config::list(&entry.value, key)? {
            let Some(rule) = conditions::<R>(scope, &item)? else {
                return Err(error(item.span, format!("`{key}`: an empty condition")));
            };
            rules.push(rule);
        }
        if rules.is_empty() {
            return Err(error(
                entry.key_span,
                format!("`{key}` needs at least one condition"),
            ));
        }
        return Ok(Some(Matched::Logical {
            and: key == "all",
            rules,
            invert: false,
        }));
    }

    let empty = map.is_empty();
    let mut raw = R::default();
    let mut own: Vec<Member> = Vec::new();
    let mut rule_sets: Vec<String> = Vec::new();
    let mut rule_set_key: Option<Span> = None;
    for field in map {
        match field.key.as_str() {
            "extensions" if R::PLACE.is_some() => {
                return Err(error(field.key_span, "unknown condition `extensions`"));
            }
            "invert" | "type" | "mode" | "rules" => {
                return Err(error(
                    field.key_span,
                    format!(
                        "`{}`: logic is written with `any`, `all` and `not`",
                        field.key
                    ),
                ));
            }
            "action" => {
                return Err(error(
                    field.key_span,
                    "the action is `do` or `to` next to `match`",
                ));
            }
            // Any other value would make a rule that never matches, silently.
            "network" | "protocol" => {
                let known = if field.key == "network" {
                    &["tcp", "udp"][..]
                } else {
                    ours_sniff::KNOWN
                };
                for (value, item_span) in config::strings(&field.value, &field.key)? {
                    if !known.contains(&value.as_str()) {
                        let hint = match ours_codec::suggest::did_you_mean(
                            &value,
                            known.iter().copied(),
                        ) {
                            hint if hint.is_empty() => ",".to_string(),
                            hint => hint,
                        };
                        return Err(error(
                            item_span,
                            format!(
                                "{}: unknown {} `{value}`{hint} expected one of: {}",
                                field.key,
                                field.key,
                                known.join(", ")
                            ),
                        ));
                    }
                }
                own.push(field);
            }
            "rule_set" | "geoip" | "geosite" => {
                rule_set_key.get_or_insert(field.key_span);
                for (name, item_span) in config::strings(&field.value, &field.key)? {
                    let name = match field.key.as_str() {
                        "rule_set" => name,
                        prefix => format!("{prefix}-{name}"),
                    };
                    if !scope.has_rule_set(&name) {
                        return Err(error(item_span, format!("no rule-set `{name}`")));
                    }
                    rule_sets.push(name);
                }
            }
            "outbound" if R::PLACE == Some(Place::Dns) => {
                let mut selected = Vec::new();
                for (pattern, item_span) in config::strings(&field.value, "outbound")? {
                    for name in outbound_condition(scope, &pattern, item_span)? {
                        selected.push(text(&name, item_span));
                    }
                }
                if selected.is_empty() {
                    // Only subscriptions' servers were named, and none is there now: the
                    // condition holds for no query, and a rule without items inverted is that.
                    let mut never = R::default();
                    *never.invert() = true;
                    return Ok(Some(Matched::Default(never)));
                }
                own.push(Member {
                    value: array(selected, field.value.span),
                    ..field
                });
            }
            key => match R::PLACE.and_then(|place| {
                ours_route_api::rules::entry(scope, key)
                    .filter(|entry| entry.applies.contains(&place))
            }) {
                Some(entry) => {
                    let condition = (entry.decode)(&field.value, scope)?;
                    if let Some(extensions) = raw.extensions() {
                        extensions.push(field.key, field.value, entry.group, condition);
                    }
                }
                None => match R::PLACE.and_then(|_| scope.left_out("conditions", key)) {
                    Some(module) => {
                        return Err(error(
                            field.key_span,
                            format!("condition `{key}` is not built in (feature `{module}`)"),
                        ));
                    }
                    None => own.push(field),
                },
            },
        }
    }
    if let Some(key_span) = rule_set_key {
        match raw.rule_sets() {
            Some(list) => *list = Listable(rule_sets),
            None => return Err(error(key_span, "a rule of a rule-set names no rule-set")),
        }
    }
    read(&mut raw, own, node.span)?;
    Ok((!empty).then_some(Matched::Default(raw)))
}

/// Names an `outbound` condition selects; `*` alone selects every outbound, not groups: a
/// group resolves nothing itself.
fn outbound_condition(scope: &dyn Scope, pattern: &str, span: Span) -> Result<Vec<String>> {
    let (selected, warning) = scope.select(pattern, span)?;
    if let Some(warning) = warning {
        scope.warn(format!("dns.rules: {warning}"));
        return Ok(selected);
    }
    if !pattern.contains(PATTERN_CHARS) {
        return match scope.kind(pattern) {
            Some("group") => Err(error(
                span,
                format!(
                    "`{pattern}` is a group: name its outbounds, the group resolves nothing itself"
                ),
            )),
            _ => Ok(selected),
        };
    }
    Ok(selected
        .into_iter()
        .filter(|name| scope.kind(name) == Some("outbound"))
        .collect())
}

/// The format of a rule-set kept somewhere: written, or what the location ends with.
fn format(fields: &mut Vec<Member>, location: &str, span: Span) -> Result<Member> {
    if let Some(format) = config::take(fields, "format") {
        return Ok(format);
    }
    let format = if location.ends_with(".srs") {
        "binary"
    } else if location.ends_with(".json") {
        "source"
    } else if location.ends_with(".dat") {
        "dat"
    } else {
        return Err(error(
            span,
            format!("the format does not follow from `{location}`: set `format`"),
        ));
    };
    Ok(member("format", text(format, span)))
}

/// The source block of a rule-set: `<source>: <location>`, or `<source>:` with `<location key>`
/// and the fields only that source has. Those fields written beside the source are refused.
fn source_block(
    node: &Node,
    source: &str,
    location: &str,
    allowed: &[&str],
) -> Result<(Member, Vec<Member>)> {
    let mut fields = config::members(node, "rule-set")?;
    let block = config::take(&mut fields, source).expect("the source the rule-set is read by");
    if let Some(field) = fields.iter().find(|field| field.key != "tag") {
        return Err(error(
            field.key_span,
            format!("`{}` belongs inside the `{source}` block", field.key),
        ));
    }
    let tag = fields;
    let (place, mut inner) = match &block.value.value {
        Value::Object(_) => {
            let mut inner = config::members(&block.value, source)?;
            let place = config::take(&mut inner, location)
                .ok_or_else(|| error(block.key_span, format!("{source}: expected `{location}`")))?;
            let unknown: Vec<Member> = inner
                .iter()
                .filter(|field| !allowed.contains(&field.key.as_str()))
                .cloned()
                .collect();
            config::finish(&unknown, source, allowed)?;
            (place, inner)
        }
        _ => (
            Member {
                key: location.to_string(),
                key_span: block.key_span,
                value: block.value,
            },
            Vec::new(),
        ),
    };
    inner.extend(tag);
    Ok((place, inner))
}

/// A rule-set downloaded from `remote`. `node` is the rule-set with its source; so for the others.
pub fn remote_rule_set(node: &Node, scope: &dyn Scope) -> Result<ours_api::config::Decoded> {
    let (source, mut fields) = source_block(
        node,
        "remote",
        "url",
        &[
            "url",
            "format",
            "category",
            "update",
            "via",
            "http_client",
            "initial_path",
        ],
    )?;
    let mut members = vec![member("type", text("remote", source.key_span))];
    let url = config::string(&source.value, "remote")?;
    let span = source.key_span;
    members.push(source);
    if let Some(update) = config::take(&mut fields, "update") {
        members.push(renamed(update, "update_interval"));
    }
    if let Some(via) = config::take(&mut fields, "via") {
        scope.any(&via.value, "via")?;
        members.push(renamed(via, "download_detour"));
    }
    members.push(format(&mut fields, &url, span)?);
    members.extend(fields);
    rule_set(object(members, node.span), Vec::new())
}

/// `route.default_http_client`: the client a remote rule-set that names none downloads through.
pub fn default_http_client(node: &Node, _: &dyn Scope) -> Result<ours_api::config::Decoded> {
    let tag = config::string(node, "default_http_client")?;
    let mut decoded = ours_api::config::Decoded::new(tag.clone());
    decoded.defaults.push(ours_codec::Reference {
        kind: ours_codec::RefKind::HttpClient,
        tag,
    });
    Ok(decoded)
}

/// The rule-set as its own component; a remote one that names no client downloads through the
/// default one.
fn rule_set(node: Node, rules: Vec<HeadlessRule>) -> Result<ours_api::config::Decoded> {
    let mut options: crate::options::RuleSet = ours_codec::decode_new(&node, &mut strict())?;
    options.inline_options.rules = rules;
    let mut decoded = ours_api::config::Decoded::new(options);
    let Some(options) = decoded.value.downcast_ref::<crate::options::RuleSet>() else {
        return Ok(decoded);
    };
    let remote = &options.remote_options;
    let by_default = options.type_name == "remote"
        && remote
            .http_client
            .as_ref()
            .is_none_or(|client| client.is_empty())
        && remote.download_detour.is_empty();
    let mut part = ours_api::config::Part::of(
        ours_api::ComponentKind::RuleSet,
        options.tag.iter().next().cloned().unwrap_or_default(),
        options,
    );
    if by_default {
        part.defaults.push(ours_codec::RefKind::HttpClient);
    }
    decoded.parts = vec![part];
    Ok(decoded)
}

/// A rule-set read from `file`.
pub fn file_rule_set(node: &Node, _: &dyn Scope) -> Result<ours_api::config::Decoded> {
    let (source, mut fields) = source_block(node, "file", "path", &["path", "format", "category"])?;
    let mut members = vec![member("type", text("local", source.key_span))];
    let path = config::string(&source.value, "file")?;
    let span = source.key_span;
    members.push(source);
    members.push(format(&mut fields, &path, span)?);
    members.extend(fields);
    rule_set(object(members, node.span), Vec::new())
}

/// A rule-set written in place: a list of conditions.
pub fn inline_rule_set(node: &Node, scope: &dyn Scope) -> Result<ours_api::config::Decoded> {
    let mut fields = config::members(node, "rule-set")?;
    let source = config::take(&mut fields, "inline").expect("the source the rule-set is read by");
    let mut members = vec![member("type", text("inline", source.key_span))];
    let mut rules = Vec::new();
    for item in config::list(&source.value, "inline")? {
        let Some(condition) = conditions::<DefaultHeadlessRule>(scope, &item)? else {
            return Err(error(item.span, "inline: an empty condition"));
        };
        rules.push(headless_of(condition));
    }
    if let Some(format) = config::take(&mut fields, "format") {
        return Err(error(format.key_span, "an inline rule-set has no `format`"));
    }
    members.extend(fields);
    rule_set(object(members, node.span), rules)
}
