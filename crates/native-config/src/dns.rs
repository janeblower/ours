//! The `dns` section: what the loader does around what its module reads — where each upstream
//! and rule was written, and the resolvers the rules give to outbounds.

use ours_api::config::Decoded;
use ours_json::{Member, Node, Value};

use crate::Result;
use crate::entity::{Context, located};
use crate::tree::{self, Segment};

/// Has the module read the `dns` section; gives the resolver of the outbounds that have none of
/// their own. Each outbound's own resolver becomes its `domain_resolver` block.
pub fn dns(cx: &Context, node: Option<Node>) -> Result<Option<Node>> {
    let Some(node) = node else { return Ok(None) };
    if let Some(Value::Object(upstreams)) =
        field(&node, "upstreams").map(|member| &member.value.value)
    {
        for upstream in upstreams
            .iter()
            .filter(|upstream| upstream.key.contains(tree::SUBSCRIPTION_SEPARATOR))
        {
            tree::check_name(&upstream.key, upstream.key_span)?;
        }
    }
    let offset = node.span.start;
    let decoded = cx
        .decoders
        .decode_section("dns", &node, cx, offset)
        .map_err(|error| located(error, offset))?;
    origins(cx, &node, &decoded);
    let mut default_resolver = None;
    for given in &decoded.gives {
        match given.name.as_str() {
            // The route section takes it as a member, read with the rest of the section.
            "" => default_resolver = Some(Node::new(given.decoded.canonical.clone())),
            name => cx.add_block(given.section, name, given.block, given.decoded.clone()),
        }
    }
    cx.sections.borrow_mut().insert("dns", decoded);
    Ok(default_resolver)
}

fn field<'a>(node: &'a Node, key: &str) -> Option<&'a Member> {
    match &node.value {
        Value::Object(members) => members.iter().find(|member| member.key == key),
        _ => None,
    }
}

/// Where each DNS server and rule was written: a server is its upstream, or the fakeip pool; a
/// rule keeps the position of the first item it was written as.
fn origins(cx: &Context, written: &Node, decoded: &Decoded) {
    let upstreams: Vec<&str> = match field(written, "upstreams").map(|member| &member.value.value) {
        Some(Value::Object(members)) => members.iter().map(|member| member.key.as_str()).collect(),
        _ => Vec::new(),
    };
    for server in decoded
        .parts
        .iter()
        .filter(|part| part.kind == ours_api::ComponentKind::DnsServer)
    {
        let tag = server.name.as_str();
        let path = if upstreams.contains(&tag) {
            vec![
                Segment::key("dns"),
                Segment::key("upstreams"),
                Segment::key(tag),
            ]
        } else {
            vec![Segment::key("dns"), Segment::key("fakeip")]
        };
        cx.origin(format!("dns-server[{tag}]"), path, 1);
    }
    let source: &[Node] = match field(written, "rules").map(|member| &member.value.value) {
        Some(Value::Array(items)) => items,
        _ => &[],
    };
    let starts: Vec<usize> = decoded
        .written
        .iter()
        .map(|rule| {
            source
                .iter()
                .position(|item| item.span == *rule)
                .unwrap_or(0)
        })
        .collect();
    for (index, start) in starts.iter().enumerate() {
        let end = starts.get(index + 1).copied().unwrap_or(source.len());
        let path = vec![
            Segment::key("dns"),
            Segment::key("rules"),
            Segment::Index(*start),
        ];
        cx.origin(
            format!("dns.rules[{index}]"),
            path,
            end.saturating_sub(*start).max(1),
        );
    }
    if field(written, "final").is_some() {
        cx.origin(
            "dns.final".to_string(),
            vec![Segment::key("dns"), Segment::key("final")],
            1,
        );
    }
}
