use std::sync::OnceLock;

use ours_codec::{Cx, FieldTable, Fields, Result};
use ours_json::{Node, Value};

use super::{DNSEvaluateActionOptions, DNSRouteActionOptions, DNSRuleAction};

pub const DNS_RULE_ACTION_NESTED_UNSUPPORTED_MESSAGE: &str =
    "DNS rule action is not supported in nested rules";

fn dns_rule_action_keys() -> &'static [&'static str] {
    static KEYS: OnceLock<Vec<&'static str>> = OnceLock::new();
    KEYS.get_or_init(|| {
        json_field_names(&[
            DNSRuleAction::field_table(),
            DNSRouteActionOptions::field_table(),
            DNSEvaluateActionOptions::field_table(),
        ])
    })
}

pub(crate) fn reject_nested_dns_rule_action(node: &Node, depth: usize, cx: &Cx) -> Result<()> {
    reject_nested_rule_action(
        node,
        depth,
        dns_rule_action_keys(),
        DNS_RULE_ACTION_NESTED_UNSUPPORTED_MESSAGE,
        cx,
    )
}

pub fn json_field_names(tables: &[&'static FieldTable]) -> Vec<&'static str> {
    let mut names: Vec<&'static str> = tables.iter().flat_map(|table| table.names()).collect();
    names.sort_unstable();
    names.dedup();
    names
}

// Keys are matched by exact name here, unlike in the decoding that follows.
pub fn reject_nested_rule_action(
    node: &Node,
    depth: usize,
    keys: &[&str],
    message: &str,
    cx: &Cx,
) -> Result<()> {
    if depth == 0 {
        return Ok(());
    }
    let Value::Object(members) = &node.value else {
        return Err(cx.type_error(node, "object"));
    };
    if members
        .iter()
        .any(|member| keys.contains(&member.key.as_str()))
    {
        return Err(cx.error(node, message));
    }
    Ok(())
}

/// Decodes a logical rule's own fields as a plain struct, its `rules` one level deeper: Go
/// carries the nesting depth in the context of that call.
pub fn decode_logical_fields<T: Fields, R: Default>(
    target: &mut T,
    node: &Node,
    cx: &mut Cx,
    rules: fn(&mut T) -> &mut Vec<R>,
    decode_rule: impl Fn(&mut R, &Node, &mut Cx) -> Result<()>,
) -> Result<()> {
    let members = match &node.value {
        Value::Null => return Ok(()),
        Value::Object(members) => members,
        _ => return Err(cx.type_error(node, "struct")),
    };
    let table = T::field_table();
    for member in members {
        let Some(entry) = table.lookup_in(&member.key, cx) else {
            if cx.disallow_unknown {
                return Err(cx.unknown_field(member, &table.names().collect::<Vec<_>>()));
            }
            continue;
        };
        cx.with_key(&member.key, |cx| {
            if entry.name != "rules" {
                return target.decode_field(&entry.path, &member.value, cx);
            }
            let list = rules(target);
            match &member.value.value {
                Value::Null => {
                    list.clear();
                    Ok(())
                }
                Value::Array(items) => decode_nested(list, items, cx, &decode_rule),
                _ => Err(cx.type_error(&member.value, "slice")),
            }
        })?;
    }
    Ok(())
}

fn decode_nested<R: Default>(
    list: &mut Vec<R>,
    items: &[Node],
    cx: &mut Cx,
    decode_rule: &impl Fn(&mut R, &Node, &mut Cx) -> Result<()>,
) -> Result<()> {
    for (index, item) in items.iter().enumerate() {
        if index == list.len() {
            list.push(R::default());
        }
        cx.with_index(index, |cx| decode_rule(&mut list[index], item, cx))?;
    }
    list.truncate(items.len());
    Ok(())
}
