//! The `route` section and the rule-sets: what the loader does around the rules their module
//! reads — the default outbound, where each rule was written, the name of each rule-set.

use ours_api::config::Scope;
use ours_json::{Member, Node, Value};

use crate::entity::{Context, located};
use crate::tree::{Kind, Map, Segment, array, list, member, object, single, text};
use crate::{Error, Result};

const SOURCES: &[&str] = &["remote", "file", "inline"];

/// The `route` section and the rule-sets, each read by its owner: the rules by their module, the
/// rest by the kernel. A `final` of `block` adds a block outbound.
/// `first` is a rule the loader puts before the written ones: the one that answers `dns.listen`.
pub fn route(
    cx: &Context,
    route: Option<Node>,
    rule_sets: Option<Map>,
    outbounds: &mut Vec<String>,
    first: Option<(Node, Vec<Segment>)>,
    default_resolver: Option<Node>,
) -> Result<()> {
    let span = route.as_ref().map(|node| node.span).unwrap_or_default();
    let mut route = Map::new(route.unwrap_or(Node::new(Value::Null)), "route")?;
    for key in ["rule_set", "default_domain_resolver", "geoip", "geosite"] {
        if let Some(member) = route.take(key) {
            let hint = match key {
                "rule_set" => "rule-sets are the top-level `rule_sets`",
                "default_domain_resolver" => {
                    "outbounds resolve names by `dns.rules` with an `outbound` condition"
                }
                _ => "there is no built-in database: use rule-sets",
            };
            return Err(Error::at_span(
                member.key_span,
                format!("route: no `{key}`: {hint}"),
            ));
        }
    }
    let mut members = Vec::new();
    // The rules in the order they apply, as written: the loader's own first, the written ones,
    // and a last one for a `final` that is not an outbound.
    let mut native: Vec<Node> = first.iter().map(|(rule, _)| rule.clone()).collect();
    let written = match route.take("rules") {
        Some(rules) => list(rules.value, "rules")?,
        None => Vec::new(),
    };
    native.extend(written.iter().cloned());
    let Some(final_member) = route.take("final") else {
        return Err(Error::at_span(span, "route: `final` is required"));
    };
    let final_path = vec![Segment::key("route"), Segment::key("final")];
    cx.origin("route.final".to_string(), final_path.clone(), 1);
    let value = &final_member.value;
    match final_outbound(cx, value)? {
        Final::Outbound(name) => members.push(Member {
            value: text(&name, value.span),
            ..final_member.clone()
        }),
        Final::Block => {
            let name = unique_name(cx, "block");
            cx.origin(format!("outbound[{name}]"), final_path.clone(), 1);
            outbounds.push(crate::entity::synthetic(
                cx,
                "outbounds",
                &name,
                "block",
                Vec::new(),
                value.span,
            )?);
            members.push(Member {
                value: text(&name, value.span),
                ..final_member.clone()
            });
        }
        Final::Bypass => {
            let name = unique_name(cx, "bypass");
            cx.origin(format!("outbound[{name}]"), final_path.clone(), 1);
            outbounds.push(crate::entity::synthetic(
                cx,
                "outbounds",
                &name,
                "direct",
                Vec::new(),
                value.span,
            )?);
            members.push(Member {
                value: text(&name, value.span),
                ..final_member.clone()
            });
        }
        // sing-box's `final` is an outbound; anything else is a last rule that always matches.
        Final::Rule => native.push(object(vec![member("to", value.clone())], value.span)),
    }
    if !native.is_empty() {
        let offset = span.start;
        let decoded = cx
            .decoders
            .decode_section("route.rules", &array(native, span), cx, offset)
            .map_err(|error| located(error, offset))?;
        let rules = decoded.written.clone();
        cx.sections.borrow_mut().insert("route.rules", decoded);
        unreachable(cx, &written);
        // Each rule keeps the position of the first item it was written as; a rule written as
        // two items is followed by the next rule two items later.
        let starts: Vec<Option<usize>> = rules
            .iter()
            .map(|rule| written.iter().position(|item| item.span == *rule))
            .collect();
        for (index, start) in starts.iter().enumerate() {
            let id = format!("route.rules[{index}]");
            match start {
                Some(start) => {
                    let end = starts[index + 1..]
                        .iter()
                        .flatten()
                        .next()
                        .copied()
                        .unwrap_or(written.len());
                    cx.origin(id, rules_path(*start), end.saturating_sub(*start).max(1));
                }
                None => match &first {
                    Some((rule, path)) if rule.span == rules[index] => {
                        cx.origin(id, path.clone(), 1)
                    }
                    _ => cx.origin(id, final_path.clone(), 1),
                },
            }
        }
    }
    if let Some(rule_sets) = rule_sets {
        lower_rule_sets(cx, rule_sets)?;
    }
    // A member of `route` a module owns goes to it; the rest is the kernel's.
    for entry in route.drain() {
        if entry.key == "override_android_vpn" {
            cx.warn("route.override_android_vpn: there is no Android VPN to override".to_string());
        }
        let key = format!("route.{}", entry.key);
        if !cx.decoders.knows_section(&key) {
            members.push(entry);
            continue;
        }
        let offset = entry.key_span.start;
        let decoded = cx
            .decoders
            .decode_section(&key, &entry.value, cx, offset)
            .map_err(|error| located(error, offset))?;
        cx.sections.borrow_mut().insert(&key, decoded);
    }
    members.extend(default_resolver.map(|resolver| member("default_domain_resolver", resolver)));
    let offset = span.start;
    let decoded = cx
        .decoders
        .decode_section("route", &object(members, span), cx, offset)
        .map_err(|error| located(error, offset))?;
    cx.sections.borrow_mut().insert("route", decoded);
    Ok(())
}

/// A rule that takes every connection leaves the rules after it and `final` without any.
fn unreachable(cx: &Context, written: &[Node]) {
    let Some(index) = written.iter().position(takes_every_connection) else {
        return;
    };
    let after = if index + 1 == written.len() {
        "`route.final` never applies"
    } else {
        "the rules after it and `route.final` never apply"
    };
    cx.warn(format!(
        "route.rules[{index}] has no `match` and so takes every connection: {after}; write its `to` as `route.final`"
    ));
}

fn takes_every_connection(rule: &Node) -> bool {
    let Value::Object(members) = &rule.value else {
        return false;
    };
    members.iter().any(|member| member.key == "to")
        && members.iter().all(|member| {
            member.key != "match"
                || match &member.value.value {
                    Value::Null => true,
                    Value::Object(conditions) => conditions.is_empty(),
                    _ => false,
                }
        })
}

enum Final {
    Outbound(String),
    /// A refusal with the default method: an outbound, so that what dials by the default
    /// outbound is refused too.
    Block,
    /// Past the process: what reaches it anyway goes out directly, as a plain `direct` outbound,
    /// which `auto_nft` leaves to the kernel just as it does `bypass`.
    Bypass,
    /// Any other target: a last rule.
    Rule,
}

/// What `final` is to the loader; a target that is not an outbound is the rules' to read.
fn final_outbound(cx: &Context, node: &Node) -> Result<Final> {
    match &node.value {
        Value::String(word) if word == "block" => Ok(Final::Block),
        Value::String(word) if word == "bypass" => Ok(Final::Bypass),
        Value::Object(_) => {
            let (choice, _) = single(node.clone(), "to")?;
            match choice.key.as_str() {
                "outbound" => Ok(Final::Outbound(
                    cx.names.of_kind(&choice.value, Kind::Outbound)?,
                )),
                "group" => Ok(Final::Outbound(
                    cx.names.of_kind(&choice.value, Kind::Group)?,
                )),
                _ => Ok(Final::Rule),
            }
        }
        _ => Ok(Final::Rule),
    }
}

fn rules_path(index: usize) -> Vec<Segment> {
    vec![
        Segment::key("route"),
        Segment::key("rules"),
        Segment::Index(index),
    ]
}

/// A name for a generated outbound that no outbound or group has.
fn unique_name(cx: &Context, base: &str) -> String {
    let mut name = base.to_string();
    let mut index = 0;
    while cx.names.kind(&name).is_some() {
        index += 1;
        name = format!("{base}-{index}");
    }
    name
}

fn lower_rule_sets(cx: &Context, mut rule_sets: Map) -> Result<()> {
    for entry in rule_sets.drain() {
        let map = Map::new(entry.value.clone(), &entry.key)?;
        cx.origin(
            format!("rule-set[{}]", entry.key),
            vec![Segment::key("rule_sets"), Segment::key(&entry.key)],
            1,
        );
        let sources: Vec<&str> = SOURCES
            .iter()
            .copied()
            .filter(|key| map.contains(key))
            .collect();
        let source = match sources.as_slice() {
            [source] => *source,
            [] => {
                return Err(Error::at_span(
                    entry.key_span,
                    format!(
                        "rule-set `{}`: expected `remote`, `file` or `inline`",
                        entry.key
                    ),
                ));
            }
            [first, second, ..] => {
                return Err(Error::at_span(
                    entry.key_span,
                    format!(
                        "rule-set `{}`: one source expected, found `{first}` and `{second}`",
                        entry.key
                    ),
                ));
            }
        };
        let offset = entry.key_span.start;
        // The rule-set's value carries its name, which the configuration writes as the key.
        let mut map = map;
        if let Some(tag) = map.take("tag") {
            return Err(Error::at_span(
                tag.key_span,
                "rule_sets: the name is the key, no `tag`",
            ));
        }
        map.push(Member {
            key: "tag".to_string(),
            key_span: entry.key_span,
            value: text(&entry.key, entry.key_span),
        });
        let decoded = cx
            .decoders
            .decode_rule_set(source, &map.into_node(), cx, offset)
            .map_err(|error| located(error, offset))?;
        let kind = if source == "file" { "local" } else { source };
        cx.natives.borrow_mut().push((
            "rule_sets",
            entry.key.clone(),
            ours_api::config::Blocks::of(kind, decoded),
        ));
        cx.rule_set_order.borrow_mut().push(entry.key.clone());
    }
    Ok(())
}

impl Scope for Context {
    fn kind(&self, name: &str) -> Option<&'static str> {
        self.names.kind(name).map(Kind::word)
    }

    fn of_kind(&self, node: &Node, kind: &str) -> ours_codec::Result<String> {
        let kind = if kind == "group" {
            Kind::Group
        } else {
            Kind::Outbound
        };
        self.names.of_kind(node, kind).map_err(config_error)
    }

    fn any(&self, node: &Node, what: &str) -> ours_codec::Result<String> {
        self.names.any(node, what).map_err(config_error)
    }

    fn select(
        &self,
        pattern: &str,
        span: ours_json::Span,
    ) -> ours_codec::Result<(Vec<String>, Option<String>)> {
        self.names.select_soft(pattern, span).map_err(config_error)
    }

    fn has_rule_set(&self, name: &str) -> bool {
        self.rule_sets.contains(name)
    }

    fn warn(&self, warning: String) {
        Context::warn(self, warning);
    }

    fn namespace(&self, name: &str) {
        self.names.add_subscription(name);
    }

    fn unique(&self, section: &str, base: &str) -> String {
        let taken = |name: &str| match section {
            "inbounds" => self.inbound_names.borrow().contains(name),
            _ => self.names.kind(name).is_some(),
        };
        let mut name = base.to_string();
        let mut index = 0;
        while taken(&name) {
            index += 1;
            name = format!("{base}-{index}");
        }
        if section == "inbounds" {
            self.inbound_names.borrow_mut().insert(name.clone());
        }
        name
    }

    fn accepts(&self, entity: &ours_api::config::Entity) -> std::result::Result<(), String> {
        crate::entity::accepts(self, entity)
    }

    fn extension(&self, point: &str, key: &str) -> Option<&'static (dyn std::any::Any + Sync)> {
        self.decoders.extension(point, key)
    }

    fn left_out(&self, point: &str, key: &str) -> Option<&'static str> {
        self.decoders.left_out(point, key)
    }
}

/// A loader's error as the modules' functions report theirs.
fn config_error(error: Error) -> ours_codec::Error {
    ours_codec::Error {
        path: String::new(),
        offset: error.span.map(|span| span.start),
        message: error.message,
    }
}
