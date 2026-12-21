//! The JSON Schema of the native format, for editors through yaml-language-server.
//!
//! The outline follows the loader; the members of leaf blocks come from the field tables the
//! codec's derive macro builds, renamed and left out as the loader does. Values of leaf
//! members are not described: the loader checks them. A part a module names `section.kind` is
//! that kind of the section's entities.

use ours_config::options::{LogOptions, RouteOptions};
use ours_config::schema::{
    any, block, fields_of, list_of, map_of, object, object_or_null, one_of, reference, schema,
    string, with,
};
use ours_json::{Member, Node, Value};

use crate::entity::TOP_LEVEL;

/// The schema as JSON text: the parts the modules of `decoders` describe and the ones the loader
/// still describes itself, each under `$defs`; a section a module describes is its part.
pub fn json_schema(decoders: &ours_api::config::Decoders) -> String {
    let described: Vec<(&str, Value)> = decoders.schemas().collect();
    let kinds = |section: &str| -> Vec<(&str, Value)> {
        described
            .iter()
            .filter_map(|(name, _)| {
                Some((
                    name.strip_prefix(section)?.strip_prefix('.')?,
                    reference(name),
                ))
            })
            .collect()
    };
    let mut parts: Vec<(&str, Value)> = vec![
        ("version", version()),
        ("dial", dial()),
        ("tls", any()),
        ("log", block(fields_of::<LogOptions>(&[]))),
        ("certificate", any()),
        ("network_namespaces", map_of(any())),
        ("http_clients", map_of(http_client())),
        ("transport", object(&[])),
        ("mux.inbound", any()),
        ("mux.outbound", any()),
        ("listener", ours_config::schema::listener_block()),
        ("inbounds", map_of(inbound(&kinds("inbounds")))),
        ("outbounds", outbounds(&kinds("outbounds"))),
        ("endpoints", map_of(endpoint(&kinds("endpoints")))),
        ("groups", map_of(group())),
        ("subscriptions", map_of(subscription(&kinds("outbounds")))),
        ("reload", block(vec!["connections".into()])),
        (
            "runtime",
            block(vec![
                "cpus".into(),
                "cpu_affinity".into(),
                "shards".into(),
                "stream_placement".into(),
                "quic_window_budget".into(),
                "zerocopy".into(),
            ]),
        ),
        // Without the module of the rules, what the kernel reads of the section.
        (
            "route",
            ours_config::schema::route_dial(with(
                fields_of::<RouteOptions>(&["final", "default_domain_resolver"]),
                &[("final", any())],
            )),
        ),
    ];
    for (name, mut part) in described {
        // The blocks only some protocols take are members of their protocol's block.
        if let Some((side, kind)) = name
            .split_once('.')
            .filter(|(side, _)| ["inbounds", "outbounds"].contains(side))
        {
            let mux = if side == "inbounds" {
                "mux.inbound"
            } else {
                "mux.outbound"
            };
            let blocks: Vec<(&str, Value)> = [
                ("tls", reference("tls")),
                ("transport", reference("transport")),
                ("mux", reference(mux)),
            ]
            .into_iter()
            .filter(|(block, _)| decoders.takes(side, kind, block))
            .collect();
            add_properties(&mut part, &blocks);
        }
        parts.retain(|(known, _)| *known != name);
        parts.push((name, part));
    }
    let sections: Vec<(&str, Value)> = std::iter::once("version")
        .chain(TOP_LEVEL.iter().copied())
        .filter(|key| parts.iter().any(|(name, _)| name == key))
        .map(|key| (key, reference(key)))
        .collect();
    let mut root = object(&sections);
    if let Value::Object(members) = &mut root {
        members.insert(
            0,
            Member::new(
                "$schema",
                Value::String("https://json-schema.org/draft/2020-12/schema".into()),
            ),
        );
        members.insert(
            1,
            Member::new("title", Value::String("ours configuration".into())),
        );
        members.push(Member::new(
            "$defs",
            Value::Object(
                parts
                    .into_iter()
                    .map(|(name, part)| Member::new(name, part))
                    .collect(),
            ),
        ));
    }
    ours_json::to_string_pretty(&root)
}

/// The format's version: every one this build reads, older ones being brought to the current.
fn version() -> Value {
    Value::Object(vec![
        Member::new("type", Value::String("integer".into())),
        Member::new(
            "enum",
            Value::Array(
                (1..=crate::version::CURRENT as i64)
                    .map(|version| Node::from(Value::Number(ours_json::Number::from(version))))
                    .collect(),
            ),
        ),
    ])
}

fn dial() -> Value {
    ours_config::schema::dial(&["domain_resolver", "domain_strategy"])
}

fn inbound(kinds: &[(&'static str, Value)]) -> Value {
    let mut properties = kinds.to_vec();
    properties.push(("listener", reference("listener")));
    properties.push(("reload", any()));
    object(&properties)
}

/// The outbounds by name, and `defaults`, which takes the blocks of any of them.
fn outbounds(kinds: &[(&'static str, Value)]) -> Value {
    schema(vec![
        ("type", object_or_null()),
        (
            "properties",
            Value::Object(vec![Member::new("defaults", patch(kinds))]),
        ),
        ("additionalProperties", outbound(kinds)),
    ])
}

/// An entry of `http_clients`: of the dial fields only `detour`; the options of HTTP/2 and
/// HTTP/3 are left out, as requests go over HTTP/1.1.
fn http_client() -> Value {
    with(
        vec![
            "detour".into(),
            "headers".into(),
            "version".into(),
            "disable_version_fallback".into(),
            "engine".into(),
        ],
        &[("tls", reference("tls"))],
    )
}

fn outbound(kinds: &[(&'static str, Value)]) -> Value {
    let mut properties = kinds.to_vec();
    properties.extend([("dial", dial()), ("reload", any())]);
    object(&properties)
}

/// An endpoint takes an outbound's `dial` block.
fn endpoint(kinds: &[(&'static str, Value)]) -> Value {
    outbound(kinds)
}

/// A subscription's patch names no protocol: its `tls`, `transport` and `mux` apply inside the
/// protocol block of each server.
fn patch(kinds: &[(&'static str, Value)]) -> Value {
    let mut patch = outbound(kinds);
    add_properties(
        &mut patch,
        &[
            ("tls", reference("tls")),
            ("transport", reference("transport")),
            ("mux", reference("mux.outbound")),
        ],
    );
    patch
}

/// `properties` added to an object schema `part`.
fn add_properties(part: &mut Value, properties: &[(&str, Value)]) {
    let Value::Object(members) = part else { return };
    let Some(Member {
        value:
            ours_json::Node {
                value: Value::Object(existing),
                ..
            },
        ..
    }) = members.iter_mut().find(|member| member.key == "properties")
    else {
        return;
    };
    for (key, value) in properties {
        existing.retain(|member| member.key != *key);
        existing.push(Member::new(*key, value.clone()));
    }
}

/// Without the module of the groups: what the loader reads of one.
fn group() -> Value {
    let properties = [("members", any()), ("reload", any())];
    object(&properties)
}

/// A subscription; its `patch` has the blocks of an outbound.
fn subscription(kinds: &[(&'static str, Value)]) -> Value {
    object(&[
        (
            "remote",
            one_of(vec![
                string(),
                object(&[
                    ("url", string()),
                    ("update", string()),
                    ("via", string()),
                    ("headers", map_of(string())),
                    ("hwid", string()),
                ]),
            ]),
        ),
        ("file", string()),
        ("group", any()),
        ("import_groups", any()),
        (
            "rename",
            list_of(object(&[("pattern", string()), ("to", any())])),
        ),
        ("include", string()),
        ("exclude", string()),
        ("protocols", list_of(string())),
        ("patch", patch(kinds)),
    ])
}

/// The names the schema allows in the mapping at `path`, a path of keys and list items from
/// the root. `None` where the schema does not describe the mapping's members.
pub(crate) fn names_at(
    decoders: &ours_api::config::Decoders,
    path: &[crate::Segment],
) -> Option<Vec<String>> {
    let root = ours_json::parse(json_schema(decoders).as_bytes())
        .ok()?
        .value;
    let defs = member(&root, "$defs")?;
    let mut node = &root;
    for segment in path {
        node = resolve(defs, node);
        node = match segment {
            crate::Segment::Key(key) => {
                alternatives(defs, node).into_iter().find_map(|object| {
                    member(object, "properties")
                        .and_then(|properties| member(properties, key))
                        .or_else(|| {
                            member(object, "additionalProperties")
                                .filter(|value| matches!(value, Value::Object(_)))
                        })
                })?
            }
            crate::Segment::Index(_) => alternatives(defs, node)
                .into_iter()
                .find_map(|list| member(list, "items"))?,
        };
    }
    let mut names = Vec::new();
    for object in alternatives(defs, resolve(defs, node)) {
        if let Some(Value::Object(properties)) = member(object, "properties") {
            for property in properties {
                if !names.contains(&property.key) {
                    names.push(property.key.clone());
                }
            }
        }
    }
    (!names.is_empty()).then_some(names)
}

fn member<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(members) => members
            .iter()
            .find(|member| member.key == key)
            .map(|member| &member.value.value),
        _ => None,
    }
}

fn resolve<'a>(defs: &'a Value, value: &'a Value) -> &'a Value {
    match member(value, "$ref") {
        Some(Value::String(target)) => target
            .strip_prefix("#/$defs/")
            .and_then(|name| member(defs, name))
            .map_or(value, |found| resolve(defs, found)),
        _ => value,
    }
}

/// The value itself and each of its `anyOf` and `oneOf` choices.
fn alternatives<'a>(defs: &'a Value, value: &'a Value) -> Vec<&'a Value> {
    let mut found = vec![value];
    for key in ["anyOf", "oneOf"] {
        if let Some(Value::Array(choices)) = member(value, key) {
            found.extend(choices.iter().map(|choice| resolve(defs, &choice.value)));
        }
    }
    found
}
