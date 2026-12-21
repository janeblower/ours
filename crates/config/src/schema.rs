//! Building blocks of the configuration's JSON Schema. Each module describes what it decodes and
//! the loader puts the parts together under `$defs`, where a part refers to another by name.
//!
//! The members of a block come from the field table of the type that decodes it. Values of leaf
//! members are not described: decoding checks them.

use ours_codec::{FieldTable, Fields};
use ours_json::{Member, Value};

/// A part of the schema another module or the loader describes, by its name.
pub fn reference(name: &str) -> Value {
    schema(vec![("$ref", Value::String(format!("#/$defs/{name}")))])
}

pub fn fields_of<T: Fields>(without: &[&str]) -> Vec<String> {
    table_names(T::field_table(), without)
}

pub fn table_names(table: &FieldTable, without: &[&str]) -> Vec<String> {
    table
        .names()
        .filter(|name| !without.contains(name))
        .map(str::to_string)
        .collect()
}

/// The members of an inbound's protocol block as the format names them, from the field table of
/// its option type: without the port `listen` carries, the socket options of the `listener`
/// block and the shared blocks.
pub fn listener(table: &FieldTable) -> Vec<String> {
    let options = fields_of::<crate::options::ListenOptions>(&["listen", "detour"]);
    let mut without: Vec<&str> = vec!["listen_port", "transport", "multiplex"];
    without.extend(options.iter().map(String::as_str));
    table_names(table, &without)
}

/// The protocol block of an inbound whose option type is `T`.
pub fn inbound<T: Fields>() -> Value {
    block(listener(T::field_table()))
}

/// The `listener` block of an inbound.
pub fn listener_block() -> Value {
    use crate::options::{FirstRequest, ListenUdp, Listener};
    with(
        fields_of::<Listener>(&["tcp", "udp", "first_request"]),
        &[
            ("tcp", tcp()),
            ("udp", block(fields_of::<ListenUdp>(&[]))),
            ("first_request", block(fields_of::<FirstRequest>(&[]))),
        ],
    )
}

/// A `dial` block: `DialerOptions` without `without`, and without `protect_path`, which the
/// `dial` module refuses.
pub fn dial(without: &[&str]) -> Value {
    use crate::options::{Bind, DialUdp, Interfaces};
    let blocks = ["interfaces", "bind", "udp", "tcp"];
    let mut left: Vec<&str> = without.to_vec();
    left.extend(blocks);
    left.push("protect_path");
    with(
        renamed(fields_of::<crate::options::DialerOptions>(&left), &[]),
        &[
            ("interfaces", block(fields_of::<Interfaces>(&[]))),
            ("bind", block(fields_of::<Bind>(&[]))),
            ("udp", block(fields_of::<DialUdp>(&[]))),
            ("tcp", tcp()),
        ],
    )
}

/// `part`, the `route` section, with its dial defaults as the block `route.dial`.
pub fn route_dial(mut part: Value) -> Value {
    use crate::options::{Interfaces, RouteDial, RouteTcp};
    let dial = with(
        fields_of::<RouteDial>(&["interfaces", "tcp"]),
        &[
            ("interfaces", block(fields_of::<Interfaces>(&[]))),
            ("tcp", block(fields_of::<RouteTcp>(&[]))),
        ],
    );
    if let Value::Object(members) = &mut part
        && let Some(Member {
            value:
                ours_json::Node {
                    value: Value::Object(properties),
                    ..
                },
            ..
        }) = members.iter_mut().find(|member| member.key == "properties")
    {
        properties.retain(|member| member.key != "dial");
        properties.push(Member::new("dial", dial));
    }
    part
}

/// The shared `tcp` block: `fast_open`, `multi_path`, `keep_alive: false | {idle, interval}`.
pub fn tcp() -> Value {
    use crate::options::{KeepAlive, Tcp};
    let keep_alive = one_of(vec![
        schema(vec![("const", Value::Bool(false))]),
        block(fields_of::<KeepAlive>(&[])),
    ]);
    with(
        fields_of::<Tcp>(&["keep_alive"]),
        &[("keep_alive", keep_alive)],
    )
}

/// The protocol block of an outbound whose option type is `T`: without what the `dial` block
/// and the blocks beside the protocol's carry.
pub fn outbound<T: Fields>() -> Value {
    let dialer = fields_of::<crate::options::DialerOptions>(&[]);
    let mut without: Vec<&str> = vec!["server_port", "transport", "multiplex"];
    without.extend(dialer.iter().map(String::as_str));
    let names = table_names(T::field_table(), &without);
    let blocks = if names.iter().any(|name| name == "udp_over_tcp") {
        vec![(
            "udp_over_tcp",
            block(fields_of::<crate::options::UDPOverTCPOptions>(&["enabled"])),
        )]
    } else {
        Vec::new()
    };
    with(names, &blocks)
}

/// `part` with the shared `quic` block of the protocols over QUIC.
pub fn quic(part: Value) -> Value {
    let fields = crate::QUIC.iter().map(|(key, _)| key.to_string()).collect();
    replaced(part, &[], "quic", block(fields))
}

/// `part` with the flat members `fields` names (block's name, type's name) replaced by `block`,
/// as `config::ungroup` reads it; `shorthand` lets a string stand for the block.
pub fn grouped(mut part: Value, block: &str, fields: &[(&str, &str)], shorthand: bool) -> Value {
    let inner = with(fields.iter().map(|(key, _)| key.to_string()).collect(), &[]);
    let value = if shorthand {
        one_of(vec![string(), inner])
    } else {
        inner
    };
    if let Value::Object(members) = &mut part
        && let Some(Member {
            value:
                ours_json::Node {
                    value: Value::Object(properties),
                    ..
                },
            ..
        }) = members.iter_mut().find(|member| member.key == "properties")
    {
        properties.retain(|member| {
            member.key != block && !fields.iter().any(|(_, name)| *name == member.key)
        });
        properties.push(Member::new(block, value));
    }
    part
}

/// `part` without the members `remove`: fields its option type carries that the build refuses.
pub fn without(mut part: Value, remove: &[&str]) -> Value {
    if let Value::Object(members) = &mut part
        && let Some(Member {
            value:
                ours_json::Node {
                    value: Value::Object(properties),
                    ..
                },
            ..
        }) = members.iter_mut().find(|member| member.key == "properties")
    {
        properties.retain(|member| !remove.contains(&member.key.as_str()));
    }
    part
}

/// `part` with the members `remove` replaced by `key: value`.
pub fn replaced(mut part: Value, remove: &[&str], key: &str, value: Value) -> Value {
    if let Value::Object(members) = &mut part
        && let Some(Member {
            value:
                ours_json::Node {
                    value: Value::Object(properties),
                    ..
                },
            ..
        }) = members.iter_mut().find(|member| member.key == "properties")
    {
        properties.retain(|member| !remove.contains(&member.key.as_str()) && member.key != key);
        properties.push(Member::new(key, value));
    }
    part
}

/// `part` with sing-box's two cache flags as `cache: false | {optimistic: false}`, as
/// `config::cache` reads them.
pub fn cache(part: Value) -> Value {
    let value = one_of(vec![
        schema(vec![("const", Value::Bool(false))]),
        schema(vec![("const", Value::Bool(true))]),
        object(&[("optimistic", any())]),
    ]);
    replaced(
        part,
        &["disable_cache", "disable_optimistic_cache"],
        "cache",
        value,
    )
}

/// `part` with `key` a mapping of one kind, as `config::unkind` reads it.
pub fn kinded(mut part: Value, key: &str, kinds: &[(&str, Value)]) -> Value {
    if let Value::Object(members) = &mut part
        && let Some(Member {
            value:
                ours_json::Node {
                    value: Value::Object(properties),
                    ..
                },
            ..
        }) = members.iter_mut().find(|member| member.key == "properties")
    {
        properties.retain(|member| member.key != key);
        properties.push(Member::new(key, object(kinds)));
    }
    part
}

pub fn renamed(mut names: Vec<String>, renames: &[(&str, &str)]) -> Vec<String> {
    for name in &mut names {
        if let Some((_, to)) = renames.iter().find(|(from, _)| from == name) {
            *name = to.to_string();
        }
    }
    names.sort();
    names.dedup();
    names
}

pub fn any() -> Value {
    Value::Object(Vec::new())
}

pub fn schema(members: Vec<(&str, Value)>) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(key, value)| Member::new(key, value))
            .collect(),
    )
}

pub fn string() -> Value {
    schema(vec![("type", Value::String("string".into()))])
}

pub fn strings(values: &[&str]) -> Value {
    schema(vec![(
        "enum",
        Value::Array(
            values
                .iter()
                .map(|value| Value::String(value.to_string()).into())
                .collect(),
        ),
    )])
}

pub fn object_or_null() -> Value {
    Value::Array(vec![
        Value::String("object".into()).into(),
        Value::String("null".into()).into(),
    ])
}

/// A mapping with these members and no others; empty (`key:` alone) is allowed.
pub fn object(properties: &[(&str, Value)]) -> Value {
    let properties = properties
        .iter()
        .map(|(key, value)| Member::new(*key, value.clone()))
        .collect();
    schema(vec![
        ("type", object_or_null()),
        ("properties", Value::Object(properties)),
        ("additionalProperties", Value::Bool(false)),
    ])
}

pub fn block(names: Vec<String>) -> Value {
    with(names, &[])
}

/// A block of leaf members with these blocks beside them.
pub fn with(names: Vec<String>, blocks: &[(&str, Value)]) -> Value {
    let mut properties: Vec<(String, Value)> =
        names.into_iter().map(|name| (name, any())).collect();
    for (key, value) in blocks {
        properties.retain(|(name, _)| name != key);
        properties.push((key.to_string(), value.clone()));
    }
    let borrowed: Vec<(&str, Value)> = properties
        .iter()
        .map(|(key, value)| (key.as_str(), value.clone()))
        .collect();
    object(&borrowed)
}

pub fn map_of(value: Value) -> Value {
    schema(vec![
        ("type", object_or_null()),
        ("additionalProperties", value),
    ])
}

pub fn list_of(value: Value) -> Value {
    schema(vec![
        ("type", Value::String("array".into())),
        ("items", value),
    ])
}

pub fn one_of(choices: Vec<Value>) -> Value {
    schema(vec![(
        "anyOf",
        Value::Array(choices.into_iter().map(Into::into).collect()),
    )])
}

/// Conditions the rule types carry from sing-box that the router refuses on this platform or does
/// not implement: a rule that names one fails to load.
const REFUSED_CONDITIONS: &[&str] = &[
    "clash_mode",
    "network_is_expensive",
    "network_is_constrained",
    "wifi_ssid",
    "wifi_bssid",
    "interface_address",
    "network_interface_address",
    "default_interface_address",
    "preferred_by",
    "package_name",
    "package_name_regex",
];

/// A `match`: the fields of a rule and the conditions modules add, or `any`/`all`/`not` of more.
pub fn condition(mut fields: Vec<String>, added: &[(&str, Value)]) -> Value {
    fields.retain(|name| !REFUSED_CONDITIONS.contains(&name.as_str()));
    fields.extend(["geoip", "geosite"].map(String::from));
    let mut blocks = added.to_vec();
    blocks.retain(|(name, _)| !REFUSED_CONDITIONS.contains(name));
    blocks.extend([
        ("any", list_of(any())),
        ("all", list_of(any())),
        ("not", any()),
    ]);
    with(fields, &blocks)
}

/// A rule: what it matches, and what it does or where it sends.
pub fn rule(conditions: Value, actions: Value, targets: Value) -> Value {
    object(&[("match", conditions), ("do", actions), ("to", targets)])
}

/// The conditions the modules of a build add where `place` is, with the schema of each value.
pub fn conditions(
    decoders: &ours_api::config::Decoders,
    place: ours_api::rules::Place,
) -> Vec<(&'static str, Value)> {
    decoders
        .extensions("conditions")
        .filter_map(|(key, value)| {
            (value as &dyn std::any::Any)
                .downcast_ref::<ours_api::rules::Entry>()
                .map(|entry| (key, entry))
        })
        .filter(|(_, entry)| entry.applies.contains(&place))
        .map(|(key, entry)| (key, (entry.schema)()))
        .collect()
}
