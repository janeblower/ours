//! Native member names lowered to the ones the option types have.

use ours_codec::Result;
use ours_json::{Member, Node, Value};

use crate::{address, error, kind_of, members};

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

/// Native member names as the option types have them; the option type's own name is refused, so
/// each member has one spelling.
pub fn rename(members: &mut [Member], renames: &[(&str, &str)]) -> Result<()> {
    for member in members {
        if let Some((native, _)) = renames.iter().find(|(_, to)| member.key == *to) {
            return Err(error(
                member.key_span,
                format!("`{}` is `{native}` here", member.key),
            ));
        }
        if let Some((_, to)) = renames.iter().find(|(native, _)| member.key == *native) {
            member.key = to.to_string();
        }
    }
    Ok(())
}

/// A member that sing-box turns on with `enabled`: present is on.
pub fn enable(members: &mut [Member], key: &str) -> Result<()> {
    let Some(member) = members.iter_mut().find(|member| member.key == key) else {
        return Ok(());
    };
    let span = member.value.span;
    let mut fields = self::members(&member.value, key)?;
    if let Some(field) = fields.iter().find(|field| field.key == "enabled") {
        return Err(error(
            field.key_span,
            format!("{key}: no `enabled` here: the block's presence turns it on"),
        ));
    }
    fields.insert(0, Member::new("enabled", Value::Bool(true)));
    member.value = Node {
        value: Value::Object(fields),
        span,
    };
    Ok(())
}

/// `block: {field: …}` of a protocol block as the flat members its option type has: `fields`
/// pairs the block's names with the type's, and `shorthand` is the type's name a value written
/// in place of the block is. The type's names written beside the block are refused.
pub fn ungroup(
    members: &mut Vec<Member>,
    block: &str,
    fields: &[(&str, &str)],
    shorthand: Option<&str>,
) -> Result<()> {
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
    let Some(index) = members.iter().position(|member| member.key == block) else {
        return Ok(());
    };
    let member = members.remove(index);
    let written = match (&member.value.value, shorthand) {
        (Value::Object(_) | Value::Null, _) => self::members(&member.value, block)?,
        (_, Some(name)) => {
            members.insert(
                index,
                Member {
                    key: name.to_string(),
                    ..member
                },
            );
            return Ok(());
        }
        (other, None) => {
            return Err(error(
                member.value.span,
                format!("{block}: expected a mapping, not {}", kind_of(other)),
            ));
        }
    };
    for (offset, field) in written.into_iter().enumerate() {
        let Some((_, name)) = fields.iter().find(|(key, _)| *key == field.key) else {
            let expected: Vec<&str> = fields.iter().map(|(key, _)| *key).collect();
            return Err(error(
                field.key_span,
                ours_codec::suggest::unknown_field(block, &field.key, &expected),
            ));
        };
        members.insert(
            index + offset,
            Member {
                key: name.to_string(),
                ..field
            },
        );
    }
    Ok(())
}

/// The choice of interface by network type: the strategy, the types and the types to fall back
/// to. `fallback_delay` stays beside it: it also delays the second address family.
pub const INTERFACES: &[(&str, &str)] = &[
    ("strategy", "network_strategy"),
    ("type", "network_type"),
    ("fallback", "fallback_network_type"),
];

/// The source addresses a dialer binds to, and whether the port waits for `connect`.
pub const DIAL_BIND: &[(&str, &str)] = &[
    ("inet4", "inet4_bind_address"),
    ("inet6", "inet6_bind_address"),
    ("no_port", "bind_address_no_port"),
];

/// The shared `tcp` block, the same on both sides; `keep_alive` is `false` or `{idle, interval}`.
pub const TCP: &[(&str, &str)] = &[
    ("fast_open", "tcp_fast_open"),
    ("multi_path", "tcp_multi_path"),
    ("congestion", "tcp_congestion"),
];

/// TCP keep-alive inside `tcp`: `keep_alive: false`, or `keep_alive: {idle, interval}`.
pub const KEEP_ALIVE: &[(&str, &str)] = &[
    ("idle", "tcp_keep_alive"),
    ("interval", "tcp_keep_alive_interval"),
];

/// The shared `udp` block of a dialer.
pub const DIAL_UDP: &[(&str, &str)] = &[("fragment", "udp_fragment")];

/// The shared `udp` block of a listener.
pub const LISTEN_UDP: &[(&str, &str)] = &[("timeout", "udp_timeout"), ("fragment", "udp_fragment")];

/// The `first_request` block of a listener: what an accepted connection is allowed before its first
/// request.
pub const LISTEN_FIRST_REQUEST: &[(&str, &str)] = &[
    ("timeout", "handshake_timeout"),
    ("limit", "max_handshakes"),
];

/// `route.dial`: what the sockets the core opens dial with unless their own `dial` says otherwise.
pub const ROUTE_DIAL: &[(&str, &str)] = &[
    ("interface", "default_interface"),
    ("fwmark", "default_mark"),
    ("fallback_delay", "default_fallback_delay"),
];

/// `route.dial.interfaces`.
pub const ROUTE_INTERFACES: &[(&str, &str)] = &[
    ("strategy", "default_network_strategy"),
    ("type", "default_network_type"),
    ("fallback", "default_fallback_network_type"),
];

/// `route.dial.tcp`.
pub const ROUTE_TCP: &[(&str, &str)] = &[("congestion", "default_tcp_congestion")];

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

/// `key: {<kind>: {…}}`, the kind written as the key as everywhere else, as the option type's
/// `key: {type: <kind>, …}`.
pub fn unkind(members: &mut [Member], key: &str) -> Result<()> {
    let Some(member) = members.iter_mut().find(|member| member.key == key) else {
        return Ok(());
    };
    let span = member.value.span;
    let written = self::members(&member.value, key)?;
    if let Some(field) = written.iter().find(|field| field.key == "type") {
        return Err(error(
            field.key_span,
            format!("{key}: the kind is the key, no `type`"),
        ));
    }
    let [kind] = written.try_into().map_err(|_| {
        error(
            span,
            format!("{key}: one kind expected, as `{key}: {{<kind>: …}}`"),
        )
    })?;
    let mut fields = self::members(&kind.value, &kind.key)?;
    if let Some(field) = fields.iter().find(|field| field.key == "type") {
        return Err(error(
            field.key_span,
            format!("{key}: the kind is the key, no `type`"),
        ));
    }
    fields.insert(
        0,
        Member {
            key: "type".to_string(),
            key_span: kind.key_span,
            value: Node {
                value: Value::String(kind.key.clone()),
                span: kind.key_span,
            },
        },
    );
    member.value = Node {
        value: Value::Object(fields),
        span,
    };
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
