use std::sync::OnceLock;

use ours_codec::{Cx, Fields, Result};
use ours_dns_types::options::{json_field_names, reject_nested_rule_action};
use ours_json::Node;

use super::{RouteActionOptions, RuleAction};

pub const ROUTE_RULE_ACTION_NESTED_UNSUPPORTED_MESSAGE: &str =
    "rule action is not supported in nested rules";

fn route_rule_action_keys() -> &'static [&'static str] {
    static KEYS: OnceLock<Vec<&'static str>> = OnceLock::new();
    KEYS.get_or_init(|| {
        json_field_names(&[RuleAction::field_table(), RouteActionOptions::field_table()])
    })
}

pub(crate) fn reject_nested_route_rule_action(node: &Node, depth: usize, cx: &Cx) -> Result<()> {
    reject_nested_rule_action(
        node,
        depth,
        route_rule_action_keys(),
        ROUTE_RULE_ACTION_NESTED_UNSUPPORTED_MESSAGE,
        cx,
    )
}
