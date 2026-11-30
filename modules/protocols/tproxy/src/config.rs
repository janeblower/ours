//! The `tproxy` block as the native configuration writes it: `nat` and `auto_nft` are blocks
//! of their own, and `auto_nft` gets every default written out.

use crate::options::TProxyInboundOptions;
use ours_api::config::Decoded;
use ours_codec::{Error, Result};
use ours_config as config;
use ours_json::{Member, Node, Number, Span, Value};

const AUTO_NFT: &[&str] = &[
    "interfaces",
    "capture",
    "router",
    "dns",
    "exclude",
    "fakeip_for_direct",
    "mark",
    "route_table",
];

/// The capture bit and the mask of the bits `auto_nft` owns: the other bit is the proxy's own
/// sockets'.
const MARK: (u32, u32) = (0x100_0000, 0x300_0000);
const ROUTE_TABLE: u32 = 100;

fn error(span: Span, message: impl Into<String>) -> Error {
    Error {
        path: String::new(),
        offset: Some(span.start),
        message: message.into(),
    }
}

fn take(members: &mut Vec<Member>, key: &str) -> Option<Member> {
    let index = members.iter().position(|member| member.key == key)?;
    Some(members.remove(index))
}

fn finish(members: &[Member], what: &str, allowed: &[&str]) -> Result<()> {
    match members.first() {
        Some(member) => Err(error(
            member.key_span,
            ours_codec::suggest::unknown_field(what, &member.key, allowed),
        )),
        None => Ok(()),
    }
}

fn number(value: u32, span: Span) -> Node {
    Node {
        value: Value::Number(Number::from(u64::from(value))),
        span,
    }
}

pub fn decode(node: &Node) -> Result<Decoded> {
    let mut members = config::listener_members(node, "tproxy")?;
    if let Some(member) = members.iter().find(|member| member.key == "udp_nat") {
        return Err(error(member.key_span, "`udp_nat` is `nat`"));
    }
    if let Some(nat) = take(&mut members, "nat") {
        let mut fields = config::members(&nat.value, "nat")?;
        for (from, to) in [
            ("mapping", "udp_mapping"),
            ("filtering", "udp_filtering"),
            ("max_flows", "udp_nat_max"),
        ] {
            if let Some(field) = take(&mut fields, from) {
                members.push(Member {
                    key: to.to_string(),
                    ..field
                });
            }
        }
        finish(&fields, "nat", &["mapping", "filtering", "max_flows"])?;
    }
    if let Some(auto) = take(&mut members, "auto_nft") {
        members.push(auto_nft(auto)?);
    }
    config::decode_members::<TProxyInboundOptions>(members, node.span)
}

/// The block in the schema, as [`decode`] reads it.
pub fn schema(_: &ours_api::config::Decoders) -> Value {
    use ours_codec::Fields;
    use ours_config::schema::{block, listener, with};
    let mut names = listener(TProxyInboundOptions::field_table());
    names.retain(|name| !["udp_mapping", "udp_filtering", "udp_nat_max"].contains(&name.as_str()));
    let names_of = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
    with(
        names,
        &[
            (
                "nat",
                block(names_of(&["mapping", "filtering", "max_flows"])),
            ),
            ("auto_nft", block(names_of(AUTO_NFT))),
        ],
    )
}

/// `0x1000000/0x3000000`: the value and the mask.
fn mark(node: &Node) -> Result<(u32, u32)> {
    let Value::String(written) = &node.value else {
        return Err(error(node.span, "auto_nft.mark: expected `value/mask`"));
    };
    let parse = |part: &str| match part
        .trim()
        .strip_prefix("0x")
        .or_else(|| part.trim().strip_prefix("0X"))
    {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => part.trim().parse().ok(),
    };
    let parsed = written
        .split_once('/')
        .and_then(|(value, mask)| Some((parse(value)?, parse(mask)?)));
    let Some((value, mask)) = parsed else {
        return Err(error(
            node.span,
            format!("auto_nft.mark: `{written}` is not `value/mask`"),
        ));
    };
    if value == 0 || value & !mask != 0 {
        return Err(error(
            node.span,
            "auto_nft.mark: the value is a nonzero part of the mask",
        ));
    }
    if mask & !value == 0 {
        return Err(error(
            node.span,
            "auto_nft.mark: the mask needs a bit outside the value, for the proxy's own sockets",
        ));
    }
    Ok((value, mask))
}

fn auto_nft(entry: Member) -> Result<Member> {
    let span = entry.value.span;
    let mut fields = config::members(&entry.value, "auto_nft")?;
    let mut members = Vec::new();
    let interfaces = take(&mut fields, "interfaces")
        .ok_or_else(|| error(entry.key_span, "auto_nft: `interfaces` is required"))?;
    let names: Vec<&Node> = match &interfaces.value.value {
        Value::Array(items) => items.iter().collect(),
        _ => vec![&interfaces.value],
    };
    if names.is_empty() {
        return Err(error(
            interfaces.value.span,
            "auto_nft.interfaces: name at least one interface",
        ));
    }
    for name in names {
        let Value::String(text) = &name.value else {
            return Err(error(name.span, "auto_nft.interfaces: expected a string"));
        };
        if text.is_empty() || text.len() > 15 || text.contains(['/', ' ']) {
            return Err(error(
                name.span,
                format!("auto_nft.interfaces: `{text}` is not an interface name"),
            ));
        }
    }
    members.push(interfaces);
    match take(&mut fields, "capture") {
        Some(capture) => match &capture.value.value {
            Value::String(mode) if mode == "rules" || mode == "all" => members.push(capture),
            _ => {
                return Err(error(
                    capture.value.span,
                    "auto_nft.capture: `rules` or `all`",
                ));
            }
        },
        None => members.push(Member::new("capture", Value::String("rules".to_string()))),
    }
    for flag in ["router", "dns", "fakeip_for_direct"] {
        members
            .push(take(&mut fields, flag).unwrap_or_else(|| Member::new(flag, Value::Bool(false))));
    }
    if let Some(exclude) = take(&mut fields, "exclude") {
        members.push(exclude);
    }
    let (value, mask) = match take(&mut fields, "mark") {
        Some(written) => mark(&written.value)?,
        None => MARK,
    };
    members.push(Member::new("mark", number(value, span)));
    members.push(Member::new("mark_mask", number(mask, span)));
    match take(&mut fields, "route_table") {
        Some(table) => {
            let reserved = matches!(&table.value.value, Value::Number(number) if ["0", "253", "254", "255"].contains(&number.as_str()));
            if reserved {
                return Err(error(
                    table.value.span,
                    "auto_nft.route_table: 0, 253, 254 and 255 are the kernel's",
                ));
            }
            members.push(table);
        }
        None => members.push(Member::new("route_table", number(ROUTE_TABLE, span))),
    }
    finish(&fields, "auto_nft", AUTO_NFT)?;
    Ok(Member {
        value: Node {
            value: Value::Object(members),
            span,
        },
        ..entry
    })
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

fn unsigned(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_str().parse().ok(),
        Value::String(text) => match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            Some(hex) => u64::from_str_radix(hex, 16).ok(),
            None => text.parse().ok(),
        },
        _ => None,
    }
}

fn is_loopback(host: &str) -> bool {
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|address| address.is_loopback())
        || host == "localhost"
}

fn is_wildcard(host: &str) -> bool {
    host.is_empty()
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_unspecified())
}

/// What `auto_nft` asks of the other parts: one inbound has it, DNS listens where its redirect
/// lands, and no outbound marks its sockets with the bits it owns.
pub fn check(
    view: &dyn ours_api::config::View,
) -> std::result::Result<(), ours_api::config::Located> {
    let entities = view.entities();
    let blocks: Vec<(&Value, Option<Span>)> = entities
        .iter()
        .filter(|seen| seen.section == "inbounds")
        .filter_map(|seen| {
            let block = field(seen.blocks.canonical_of("tproxy")?, "auto_nft")?;
            Some((
                block,
                view.written("inbounds", seen.name, &["tproxy", "auto_nft"])
                    .map(|(key, _)| key),
            ))
        })
        .collect();
    let Some(&(block, span)) = blocks.first() else {
        return Ok(());
    };
    let found = |message: String, at: Option<Span>, first: Option<Span>| {
        Err(ours_api::config::Located {
            message,
            span: at,
            first,
        })
    };
    if let Some(&(_, second)) = blocks.get(1) {
        return found(
            "auto_nft: only one tproxy inbound may have it".to_string(),
            second,
            span,
        );
    }
    let flag = |key: &str| matches!(field(block, key), Some(Value::Bool(true)));
    if flag("dns") {
        // The listeners of `dns.listen`, which the DNS module supplies as `direct` inbounds.
        let hosts: Vec<&str> = entities
            .iter()
            .filter(|seen| seen.section == "inbounds" && seen.supplied == Some("dns"))
            .map(|seen| {
                match seen
                    .blocks
                    .canonical_of("direct")
                    .and_then(|direct| field(direct, "listen"))
                {
                    Some(Value::String(host)) => host.as_str(),
                    _ => "",
                }
            })
            .collect();
        if !hosts
            .iter()
            .any(|host| is_wildcard(host) || !is_loopback(host))
        {
            return found("auto_nft.dns: dns.listen needs an address the redirect from the interfaces reaches: a wildcard or an interface's".to_string(), span, None);
        }
        if flag("router")
            && !hosts
                .iter()
                .any(|host| is_wildcard(host) || is_loopback(host))
        {
            return found("auto_nft.dns: with router, dns.listen needs a wildcard or loopback address for the router's own queries".to_string(), span, None);
        }
    }
    let mask = field(block, "mark_mask").and_then(unsigned).unwrap_or(0);
    for seen in entities.iter().filter(|seen| seen.section == "outbounds") {
        let mark = seen
            .blocks
            .canonical_of("dial")
            .and_then(|dial| field(dial, "routing_mark"))
            .and_then(unsigned);
        if mark.is_some_and(|value| value & mask != 0) {
            let at = view
                .written("outbounds", seen.name, &["dial", "fwmark"])
                .map(|(_, value)| value);
            return found(
                format!(
                    "outbound `{}`: dial.fwmark overlaps the auto_nft.mark mask {mask:#x}",
                    seen.name
                ),
                at,
                span,
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(value: &str) -> Node {
        Node {
            value: Value::String(value.into()),
            span: Span::new(0, 0),
        }
    }

    #[test]
    fn a_mark_is_a_value_under_its_mask() {
        assert_eq!(
            mark(&node("0x1000000/0x3000000")).unwrap(),
            (0x100_0000, 0x300_0000)
        );
        assert_eq!(mark(&node("16/48")).unwrap(), (16, 48));
        assert!(
            mark(&node("0x1000000/0x1000000"))
                .unwrap_err()
                .message
                .contains("own sockets")
        );
        assert!(
            mark(&node("0x4/0x3"))
                .unwrap_err()
                .message
                .contains("part of the mask")
        );
        assert!(mark(&node("0x1000000")).is_err());
    }
}
