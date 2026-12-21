//! The `tun` block as the native configuration writes it: sing-box's fields, with the UDP NAT
//! fields in a `nat` block as the `tproxy` inbound has them.

use crate::options::TunInboundOptions;
use ours_api::config::Decoded;
use ours_codec::{Error, Result};
use ours_config as config;
use ours_json::{Member, Span, Value};

const NAT: &[&str] = &["mapping", "filtering", "max_flows"];

/// Fields sing-box removed, and what to use instead.
const REMOVED: &[(&str, &str)] = &[
    ("inet4_address", "use `address`"),
    ("inet6_address", "use `address`"),
    ("inet4_route_address", "use `route_address`"),
    ("inet6_route_address", "use `route_address`"),
    ("inet4_route_exclude_address", "use `route_exclude_address`"),
    ("inet6_route_exclude_address", "use `route_exclude_address`"),
    ("gso", "GSO is not supported"),
    (
        "endpoint_independent_nat",
        "it has no effect; UDP NAT is the `nat` block",
    ),
    ("udp_nat", "UDP NAT is the `nat` block"),
];

/// Fields of other platforms.
const ELSEWHERE: &[(&str, &str)] = &[
    ("include_android_user", "Android"),
    ("include_package", "Android"),
    ("exclude_package", "Android"),
    ("platform", "mobile and desktop client applications"),
];

fn error(span: Span, message: impl Into<String>) -> Error {
    Error {
        path: String::new(),
        offset: Some(span.start),
        message: message.into(),
    }
}

pub fn decode(node: &ours_json::Node) -> Result<Decoded> {
    use ours_codec::Fields;
    const ONLY: &str = "listener: only `udp.timeout` applies to a tun inbound";
    let mut members = config::members(node, "tun")?;
    // The loader puts the entity's `listener` block here; of it the tun takes its own members.
    let listener = config::take(&mut members, "listener");
    let socket = ours_config::options::ListenOptions::field_table();
    for member in &members {
        if socket.names().any(|name| name == member.key) {
            return Err(error(member.key_span, ONLY));
        }
        if let Some((_, instead)) = REMOVED.iter().find(|(key, _)| member.key == *key) {
            return Err(error(
                member.key_span,
                format!("`{}` is removed: {instead}", member.key),
            ));
        }
        if let Some((_, platform)) = ELSEWHERE.iter().find(|(key, _)| member.key == *key) {
            return Err(error(
                member.key_span,
                format!("`{}` is for {platform} only", member.key),
            ));
        }
        if ["udp_mapping", "udp_filtering", "udp_nat_max"].contains(&member.key.as_str()) {
            return Err(error(
                member.key_span,
                format!("`{}` belongs in the `nat` block", member.key),
            ));
        }
    }
    if let Some(listener) = listener {
        for field in config::members(&listener.value, "listener")? {
            match field.key.as_str() {
                "netns" => members.push(field),
                "udp" => {
                    for udp in config::members(&field.value, "udp")? {
                        if udp.key != "timeout" {
                            return Err(error(udp.key_span, ONLY));
                        }
                        members.push(Member {
                            key: "udp_timeout".to_string(),
                            ..udp
                        });
                    }
                }
                _ => return Err(error(field.key_span, ONLY)),
            }
        }
    }
    if let Some(nat) = config::take(&mut members, "nat") {
        let mut fields = config::members(&nat.value, "nat")?;
        for (from, to) in [
            ("mapping", "udp_mapping"),
            ("filtering", "udp_filtering"),
            ("max_flows", "udp_nat_max"),
        ] {
            if let Some(field) = config::take(&mut fields, from) {
                members.push(Member {
                    key: to.to_string(),
                    ..field
                });
            }
        }
        config::finish(&fields, "nat", NAT)?;
    }
    config::decode_members::<TunInboundOptions>(members, node.span)
}

/// The block in the schema, as [`decode`] reads it.
pub fn schema(_: &ours_api::config::Decoders) -> Value {
    use ours_config::schema::{block, fields_of, with};
    let names = fields_of::<TunInboundOptions>(&[
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "netns",
        "route_address_set",
        "route_exclude_address_set",
    ]);
    with(
        names,
        &[(
            "nat",
            block(NAT.iter().map(|name| name.to_string()).collect()),
        )],
    )
}

fn field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(members) => members
            .iter()
            .find(|member| member.key == key)
            .map(|member| &member.value.value),
        _ => None,
    }
}

/// What `auto_redirect` asks of the rest: one inbound has it, `auto_nft` does not run beside
/// it, and no outbound marks its sockets, as the mark is the one its rules let by.
pub fn check(
    view: &dyn ours_api::config::View,
) -> std::result::Result<(), ours_api::config::Located> {
    let entities = view.entities();
    let redirecting: Vec<Option<Span>> = entities
        .iter()
        .filter(|seen| seen.section == "inbounds")
        .filter(|seen| {
            seen.blocks
                .canonical_of("tun")
                .and_then(|tun| field(tun, "auto_redirect"))
                == Some(&Value::Bool(true))
        })
        .map(|seen| {
            view.written("inbounds", seen.name, &["tun", "auto_redirect"])
                .map(|(key, _)| key)
        })
        .collect();
    let Some(&first) = redirecting.first() else {
        return Ok(());
    };
    let found = |message: String, span: Option<Span>, first: Option<Span>| {
        Err(ours_api::config::Located {
            message,
            span,
            first,
        })
    };
    if let Some(&second) = redirecting.get(1) {
        return found(
            "auto_redirect: only one tun inbound may have it".to_string(),
            second,
            first,
        );
    }
    for seen in entities.iter().filter(|seen| seen.section == "inbounds") {
        if seen
            .blocks
            .canonical_of("tproxy")
            .and_then(|tproxy| field(tproxy, "auto_nft"))
            .is_some()
        {
            let at = view
                .written("inbounds", seen.name, &["tproxy", "auto_nft"])
                .map(|(key, _)| key);
            return found(
                "auto_nft and a tun inbound's auto_redirect cannot both run".to_string(),
                at,
                first,
            );
        }
    }
    for seen in entities.iter().filter(|seen| seen.section == "outbounds") {
        let mark = seen
            .blocks
            .canonical_of("dial")
            .and_then(|dial| field(dial, "fwmark"));
        if mark.is_some_and(|mark| {
            !matches!(mark, Value::Null)
                && *mark != Value::Number(0u64.into())
                && *mark != Value::String(String::new())
        }) {
            let at = view
                .written("outbounds", seen.name, &["dial", "fwmark"])
                .map(|(_, value)| value);
            return found(
                format!(
                    "outbound `{}`: dial.fwmark conflicts with auto_redirect, which marks every socket",
                    seen.name
                ),
                at,
                first,
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(text: &str) -> String {
        match decode(&ours_json::parse(text.as_bytes()).unwrap()) {
            Ok(_) => String::new(),
            Err(error) => error.message,
        }
    }

    #[test]
    fn the_udp_nat_fields_are_a_block_and_removed_fields_say_what_replaced_them() {
        assert_eq!(
            message(
                r#"{"address": ["172.19.0.1/30"], "nat": {"mapping": "endpoint_independent", "max_flows": 10}}"#
            ),
            ""
        );
        assert!(message(r#"{"nat": {"size": 1}}"#).contains("unknown field `size`"));
        assert_eq!(
            message(r#"{"udp_nat_max": 1}"#),
            "`udp_nat_max` belongs in the `nat` block"
        );
        assert_eq!(
            message(r#"{"inet4_address": ["172.19.0.1/30"]}"#),
            "`inet4_address` is removed: use `address`"
        );
        assert_eq!(
            message(r#"{"include_package": ["a"]}"#),
            "`include_package` is for Android only"
        );
        assert_eq!(
            message(r#"{"listener": {"interface": "eth0"}}"#),
            "listener: only `udp.timeout` applies to a tun inbound"
        );
        assert_eq!(
            message(
                r#"{"listener": {"udp": {"timeout": "1m"}}, "auto_redirect_input_mark": "0x10"}"#
            ),
            ""
        );
    }
}
