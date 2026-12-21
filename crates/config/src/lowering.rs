//! Native member names lowered to the ones the option types have.

use ours_codec::Result;
use ours_json::{Member, Node, Value};

use crate::{address, error};

/// Splits `key: host:port` into `key` and `port_key` as the option types have them; a listener
/// without a host keeps the port alone.
pub fn split_address(
    members: &mut Vec<Member>,
    key: &str,
    port_key: &str,
    keep_empty_host: bool,
) -> Result<()> {
    let Some(index) = members.iter().position(|member| member.key == key) else {
        return Ok(());
    };
    if let Some(port) = members.iter().find(|member| member.key == port_key) {
        return Err(error(
            port.key_span,
            format!("`{port_key}` belongs in `{key}: host:port`"),
        ));
    }
    let (host, port) = address(&members[index].value, key)?;
    let (key_span, span) = (members[index].key_span, members[index].value.span);
    let mut at = index;
    if host.is_empty() && !keep_empty_host {
        members.remove(index);
    } else {
        members[index].value = Node {
            value: Value::String(host),
            span,
        };
        at += 1;
    }
    if let Some(port) = port {
        let value = Node {
            value: Value::Number(ours_json::Number::from(u64::from(port))),
            span,
        };
        members.insert(
            at,
            Member {
                key: port_key.to_string(),
                key_span,
                value,
            },
        );
    }
    Ok(())
}

/// Refuses the flat names of the members of `block` written beside it: `fields` pairs the
/// block's names with sing-box's.
pub fn nested(members: &[Member], block: &str, fields: &[(&str, &str)]) -> Result<()> {
    if let Some((member, (key, _))) = members
        .iter()
        .filter(|member| member.key != block)
        .find_map(|member| Some((member, fields.iter().find(|(_, name)| *name == member.key)?)))
    {
        return Err(error(
            member.key_span,
            format!("`{}` is `{block}.{key}`", member.key),
        ));
    }
    Ok(())
}

/// The `interfaces` block of a rule's route options as sing-box's members.
pub const INTERFACES: &[(&str, &str)] = &[
    ("strategy", "network_strategy"),
    ("type", "network_type"),
    ("fallback", "fallback_network_type"),
];

/// The shared `quic` block of the protocols over QUIC, the same for each; its members keep
/// sing-box's names.
pub const QUIC: &[(&str, &str)] = &[
    ("idle_timeout", "idle_timeout"),
    ("keep_alive_period", "keep_alive_period"),
    ("stream_receive_window", "stream_receive_window"),
    ("connection_receive_window", "connection_receive_window"),
    ("max_concurrent_streams", "max_concurrent_streams"),
    ("initial_packet_size", "initial_packet_size"),
    ("disable_path_mtu_discovery", "disable_path_mtu_discovery"),
];

/// A DNS lookup's use of the cache: `cache: false` skips it, `cache: {optimistic: false}` only
/// its stale answers; sing-box's `disable_cache` and `disable_optimistic_cache`.
pub fn cache(members: &mut [Member]) -> Result<()> {
    for (name, instead) in [
        ("disable_cache", "cache: false"),
        ("disable_optimistic_cache", "cache: {optimistic: false}"),
    ] {
        if let Some(member) = members.iter().find(|member| member.key == name) {
            return Err(error(member.key_span, format!("`{name}` is `{instead}`")));
        }
    }
    let Some(member) = members.iter_mut().find(|member| member.key == "cache") else {
        return Ok(());
    };
    let (key, on) = match &member.value.value {
        Value::Bool(on) => ("disable_cache", !on),
        Value::Object(fields) => match fields.as_slice() {
            [] => ("disable_cache", false),
            [field] if field.key == "optimistic" => match field.value.value {
                Value::Bool(on) => ("disable_optimistic_cache", !on),
                _ => {
                    return Err(error(
                        field.value.span,
                        "cache.optimistic: `true` or `false`",
                    ));
                }
            },
            [field, ..] => {
                return Err(error(
                    field.key_span,
                    ours_codec::suggest::unknown_field("cache", &field.key, &["optimistic"]),
                ));
            }
        },
        _ => {
            return Err(error(
                member.value.span,
                "cache: `false`, or `{optimistic: false}`",
            ));
        }
    };
    member.key = key.to_string();
    member.value.value = Value::Bool(on);
    Ok(())
}

/// `override: host:port`, or `":port"` for the port alone, as sing-box's `override_address` and
/// `override_port`.
pub fn override_address(members: &mut Vec<Member>) -> Result<()> {
    if let Some(member) = members
        .iter()
        .find(|member| member.key == "override_address")
    {
        return Err(error(
            member.key_span,
            "`override_address` is `override: host:port`",
        ));
    }
    if let Some(member) = members.iter().find(|member| member.key == "override_port") {
        return Err(error(
            member.key_span,
            "`override_port` is `override: host:port`, or `override: \":port\"`",
        ));
    }
    split_address(members, "override", "override_port", false)?;
    if let Some(member) = members.iter_mut().find(|member| member.key == "override") {
        member.key = "override_address".to_string();
    }
    Ok(())
}

/// Refuses sing-box's flat names of members the native configuration writes elsewhere: each
/// with the native spelling, as `` `name` is `block.member` ``.
pub fn flat(members: &[Member], names: &[(&str, &str)]) -> Result<()> {
    for member in members {
        if let Some((_, instead)) = names.iter().find(|(name, _)| member.key == *name) {
            return Err(error(
                member.key_span,
                format!("`{}` is {instead}", member.key),
            ));
        }
    }
    Ok(())
}

/// Refuses members that belong to another block of the entity.
pub fn refuse(members: &[Member], foreign: &[(&str, &str)]) -> Result<()> {
    for member in members {
        if let Some((_, block)) = foreign.iter().find(|(name, _)| member.key == *name) {
            return Err(error(
                member.key_span,
                format!("`{}` belongs in the `{block}` block", member.key),
            ));
        }
    }
    Ok(())
}
