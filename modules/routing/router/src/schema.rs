//! The route rules and rule-sets as they are written, for the configuration's schema.

use ours_config::options::RouteOptions;
use ours_config::schema::{
    block, condition, conditions, fields_of, list_of, map_of, object, one_of, rule, sorted, string,
    strings, with,
};
use ours_json::Value;

use crate::options::{
    DefaultHeadlessRule, RawDefaultRule, RawRouteOptionsActionOptions, RemoteRuleSet,
    RouteActionResolve, RouteActionSniff,
};

/// The `rule_sets` section: rule-sets by name.
pub fn rule_sets(_: &ours_api::config::Decoders) -> Value {
    map_of(rule_set())
}

/// A rule-set: one source; what only that source has is inside its block.
fn rule_set() -> Value {
    let mut remote = fields_of::<RemoteRuleSet>(&["update_interval", "download_detour"]);
    remote.extend(["update", "via", "format", "category"].map(String::from));
    let file = block(vec!["path".into(), "format".into(), "category".into()]);
    object(&[
        ("remote", one_of(vec![string(), block(remote)])),
        ("file", one_of(vec![string(), file])),
        (
            "inline",
            list_of(condition(
                fields_of::<DefaultHeadlessRule>(&["invert"]),
                &[],
            )),
        ),
    ])
}

/// A rule's `options`, as `syntax::route_options` reads them.
fn route_options() -> Value {
    let names = |names: &[&str]| block(names.iter().map(|name| name.to_string()).collect());
    let mut flat =
        fields_of::<RawRouteOptionsActionOptions>(&["override_address", "override_port"]);
    flat.push("override".into());
    with(
        flat,
        &[
            ("interfaces", names(&["strategy", "type", "fallback"])),
            (
                "udp",
                names(&["timeout", "connect", "disable_domain_unmapping"]),
            ),
            (
                "tls",
                object(&[
                    ("fragment", names(&["packet", "record", "fallback_delay"])),
                    ("spoof", names(&["sni", "method"])),
                ]),
            ),
        ],
    )
}

fn route_target() -> Value {
    one_of(vec![
        strings(&["block", "hijack-dns", "bypass"]),
        object(&[
            ("outbound", string()),
            ("group", string()),
            ("block", strings(&["default", "drop", "reply"])),
        ]),
    ])
}

/// The `route` section.
pub fn route(decoders: &ours_api::config::Decoders) -> Value {
    let actions = one_of(vec![
        strings(&["sniff", "resolve"]),
        object(&[
            (
                "sniff",
                // `protocols` is written for the type's `sniffer` (`syntax.rs`).
                block(sorted(
                    fields_of::<RouteActionSniff>(&["sniffer"])
                        .into_iter()
                        .chain(["protocols".to_string()])
                        .collect(),
                )),
            ),
            (
                "resolve",
                ours_config::schema::cache(block(fields_of::<RouteActionResolve>(&["server"]))),
            ),
            ("options", route_options()),
        ]),
    ]);
    let matched = condition(
        fields_of::<RawDefaultRule>(&["invert", "extensions", "rule_set_ipcidr_match_source"]),
        &conditions(decoders, ours_api::rules::Place::Route),
    );
    let rest = fields_of::<RouteOptions>(&[
        "rules",
        "rule_set",
        "final",
        "default_domain_resolver",
        "geoip",
        "geosite",
    ]);
    let part = with(
        rest,
        &[
            ("rules", list_of(rule(matched, actions, route_target()))),
            ("final", route_target()),
        ],
    );
    ours_config::schema::route_dial(part)
}
