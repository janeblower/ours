//! Reload plans for typical configuration edits.

use crate::common;

use ours_kernel::PlanBetween;
use std::collections::BTreeSet;

use ComponentKind::*;
use ours_api::{Change, ComponentId, ComponentKind, Plan};
use ours_kernel::Graph;

const BASE: &str = r#"{
  "log": {"level": "info"},
  "inbounds": [
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1080},
    {"type": "vless", "tag": "vless-in", "listen": "::", "listen_port": 443,
     "users": [{"name": "a", "uuid": "bf000d23-0752-40b4-affe-68f7707a9661"}]}
  ],
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "vless", "tag": "proxy", "server": "a.example", "server_port": 443,
     "uuid": "bf000d23-0752-40b4-affe-68f7707a9661", "detour": "direct"},
    {"type": "selector", "tag": "select", "outbounds": ["proxy", "direct"]}
  ],
  "dns": {
    "servers": [
      {"type": "local", "tag": "local"},
      {"type": "tls", "tag": "remote", "server": "1.1.1.1", "dial": {"detour": "proxy"}}
    ],
    "final": "remote"
  },
  "route": {
    "final": "select",
    "rules": [{"rule_set": "geo", "outbound": "direct"}],
    "rule_set": [{"type": "local", "tag": "geo", "path": "geo.srs"}]
  }
}"#;

fn graph(text: &str) -> Graph {
    Graph::build(&common::options(text))
}

fn edit(anchor: &str, replacement: &str) -> String {
    assert_eq!(BASE.matches(anchor).count(), 1, "{anchor} must occur once");
    BASE.replace(anchor, replacement)
}

fn plan(text: &str) -> Plan {
    Plan::between(&graph(BASE), &graph(text))
}

fn id(kind: ComponentKind, tag: &str) -> ComponentId {
    ComponentId::new(kind, tag)
}

fn ids(items: &[(ComponentKind, &str)]) -> BTreeSet<ComponentId> {
    items.iter().map(|&(kind, tag)| id(kind, tag)).collect()
}

#[test]
fn module_defined_section_parts_appear_in_the_reload_plan() {
    use ours_api::config::{Config, Decoded};
    use ours_config::options::LogOptions;

    let original = Config::default();
    let mut next = original.clone();
    next.sections.insert(
        "example",
        Decoded::new(LogOptions::default()).whole(Other("example")),
    );

    let plan = Plan::between(&Graph::build(&original), &Graph::build(&next));
    assert_eq!(plan.change(&id(Other("example"), "")), Some(&Change::Added));
}

#[test]
fn same_options_written_differently_change_nothing() {
    let plan = plan(&edit(
        "\"log\": {\"level\": \"info\"}",
        "\"log\": {\"LEVEL\": \"info\" /* same */}",
    ));
    assert!(plan.is_empty(), "{plan:?}");
    assert_eq!(plan.unchanged.len(), graph(BASE).components().count());
}

#[test]
fn an_outbound_change_reaches_everything_through_it() {
    let plan = plan(&edit(
        "\"server\": \"a.example\"",
        "\"server\": \"b.example\"",
    ));
    assert_eq!(plan.change(&id(Outbound, "proxy")), Some(&Change::Updated));
    let through_proxy = Change::DependencyChanged(ids(&[(Outbound, "proxy")]));
    assert_eq!(plan.change(&id(Outbound, "select")), Some(&through_proxy));
    assert_eq!(plan.change(&id(DnsServer, "remote")), Some(&through_proxy));
    assert_eq!(
        plan.change(&ComponentId::singleton(Route)),
        Some(&through_proxy)
    );
    assert_eq!(
        plan.change(&ComponentId::singleton(Dns)),
        Some(&through_proxy)
    );
    let kept = [
        id(Outbound, "direct"),
        id(Inbound, "mixed-in"),
        id(Inbound, "vless-in"),
        id(DnsServer, "local"),
        id(RuleSet, "geo"),
    ];
    for component in kept {
        assert!(
            plan.unchanged.contains(&component),
            "{component} should be kept"
        );
    }
}

#[test]
fn a_new_rule_only_rebuilds_the_router() {
    let plan = plan(&edit(
        "\"rules\": [",
        "\"rules\": [{\"domain\": \"x.example\", \"outbound\": \"proxy\"}, ",
    ));
    assert_eq!(plan.changes.len(), 1, "{plan:?}");
    assert_eq!(
        plan.change(&ComponentId::singleton(Route)),
        Some(&Change::Updated)
    );
}

/// What a module's decoder leaves out of the cold form of its block is applied in place: the
/// reload does not rebuild the entity, so its sockets and its TLS settings stay as they are.
#[test]
fn what_a_block_leaves_out_of_its_cold_form_rebuilds_nothing() {
    let with = |users: &str, encrypted: bool| {
        let canonical = ours_json::parse(
            format!(r#"{{"users": "{users}", "encrypted": {encrypted}}}"#).as_bytes(),
        )
        .unwrap()
        .value;
        let cold = ours_json::parse(format!(r#"{{"encrypted": {encrypted}}}"#).as_bytes())
            .unwrap()
            .value;
        let decoded = ours_api::config::Decoded {
            value: std::sync::Arc::new(()),
            canonical,
            references: Vec::new(),
            cold: Some(cold),
            written: Vec::new(),
            gives: Vec::new(),
            parts: Vec::new(),
            defaults: Vec::new(),
        };
        let mut config = common::options(BASE);
        config
            .inbounds
            .iter_mut()
            .find(|(name, _)| name == "vless-in")
            .unwrap()
            .1 = ours_api::config::Blocks::of("vless", decoded);
        Graph::build(&config)
    };
    let plan = Plan::between(&with("a", false), &with("a, b", false));
    assert!(plan.is_empty(), "{plan:?}");
    assert!(plan.unchanged.contains(&id(Inbound, "vless-in")));
    assert_eq!(
        Plan::between(&with("a", false), &with("a", true)).change(&id(Inbound, "vless-in")),
        Some(&Change::Updated)
    );
}

#[test]
fn a_renamed_tag_is_a_new_component_and_moves_references() {
    let renamed = edit("\"tag\": \"direct\"", "\"tag\": \"direct2\"")
        .replace("\"detour\": \"direct\"", "\"detour\": \"direct2\"");
    let plan = plan(&renamed);
    assert_eq!(plan.change(&id(Outbound, "direct")), Some(&Change::Removed));
    assert_eq!(plan.change(&id(Outbound, "direct2")), Some(&Change::Added));
    assert_eq!(plan.change(&id(Outbound, "proxy")), Some(&Change::Updated));
    // The selector still names "direct", which is gone: its references moved.
    assert!(matches!(
        plan.change(&id(Outbound, "select")),
        Some(Change::DependencyChanged(_))
    ));
    assert!(
        graph(&renamed)
            .get(&id(Outbound, "select"))
            .unwrap()
            .unresolved
            .iter()
            .any(|r| r.tag == "direct")
    );
}

#[test]
fn defaults_are_dependencies() {
    let before = graph(
        r#"{"outbounds": [{"type": "direct"}, {"type": "block", "tag": "b"}], "dns": {"servers": [{"type": "local"}]}}"#,
    );
    assert_eq!(
        before
            .get(&ComponentId::singleton(Route))
            .unwrap()
            .dependencies,
        ids(&[(Outbound, "0")])
    );
    assert_eq!(
        before
            .get(&ComponentId::singleton(Dns))
            .unwrap()
            .dependencies,
        ids(&[(DnsServer, "0")])
    );
    let after = graph(
        r#"{"outbounds": [{"type": "block", "tag": "b"}, {"type": "direct"}], "dns": {"servers": [{"type": "local"}]}}"#,
    );
    let plan = Plan::between(&before, &after);
    assert_eq!(plan.change(&id(Outbound, "0")), Some(&Change::Removed));
    assert_eq!(plan.change(&id(Outbound, "1")), Some(&Change::Added));
    assert!(plan.unchanged.contains(&id(Outbound, "b")));
    assert_eq!(
        plan.change(&ComponentId::singleton(Route)),
        Some(&Change::DependencyChanged(ids(&[
            (Outbound, "0"),
            (Outbound, "b")
        ])))
    );
}

#[test]
fn a_rule_set_with_several_tags_is_several_components() {
    let graph = graph(
        r#"{"route": {"rule_set": [{"type": "local", "tag": ["a", "b"], "path": "{tag}.srs"}], "rules": [{"rule_set": "b", "outbound": "x"}]}}"#,
    );
    assert!(graph.contains(&id(RuleSet, "a")));
    assert!(graph.contains(&id(RuleSet, "b")));
    let route = graph.get(&ComponentId::singleton(Route)).unwrap();
    assert_eq!(route.dependencies, ids(&[(RuleSet, "b")]));
    assert_eq!(route.unresolved.len(), 1);
}

#[test]
fn a_reload_policy_rebuilds_nothing() {
    let plan = plan(
        &edit(
            r#"{"type": "direct", "tag": "direct"}"#,
            r#"{"type": "direct", "tag": "direct", "reload": "keep"}"#,
        )
        .replace(
            r#""tag": "mixed-in","#,
            r#""tag": "mixed-in", "reload": "close","#,
        )
        .replace(
            r#""log": {"#,
            r#""reload": {"connections": "keep"}, "log": {"#,
        ),
    );
    assert!(plan.is_empty(), "{plan:?}");
}

#[test]
fn lease_files_rebuild_only_a_server_answering_from_them() {
    let neighbours = edit(
        r#"{"type": "local", "tag": "local"}"#,
        r#"{"type": "local", "tag": "local", "neighbor_domain": [".lan"]}"#,
    );
    let leases = |text: &str, path: &str| {
        text.replace(
            r#""final": "select","#,
            &format!(r#""final": "select", "dhcp_lease_files": ["{path}"],"#),
        )
    };
    let base = Plan::between(&graph(&leases(BASE, "/a")), &graph(&leases(BASE, "/b")));
    assert_eq!(base.change(&id(DnsServer, "local")), None);
    let plan = Plan::between(
        &graph(&leases(&neighbours, "/a")),
        &graph(&leases(&neighbours, "/b")),
    );
    assert_eq!(plan.change(&id(DnsServer, "local")), Some(&Change::Updated));
    assert!(
        Plan::between(
            &graph(&leases(&neighbours, "/a")),
            &graph(&leases(&neighbours, "/a"))
        )
        .is_empty()
    );
}

/// A block a module decoded is part of its entity: a change in it rebuilds the entity, the same
/// value written again does not.
#[test]
fn a_decoded_block_counts_in_the_plan() {
    let with = |path: &str| {
        let mut config = common::options(BASE);
        let canonical = ours_json::parse(format!(r#"{{"ws": {{"path": "{path}"}}}}"#).as_bytes())
            .unwrap()
            .value;
        config.outbounds[1].1.insert(
            "transport",
            ours_api::config::Decoded {
                value: std::sync::Arc::new(()),
                canonical,
                references: Vec::new(),
                cold: None,
                written: Vec::new(),
                gives: Vec::new(),
                parts: Vec::new(),
                defaults: Vec::new(),
            },
        );
        Graph::build(&config)
    };
    let proxy = ComponentId::new(Outbound, "proxy");
    assert!(Plan::between(&with("/a"), &with("/a")).changes.is_empty());
    assert!(
        Plan::between(&with("/a"), &with("/b"))
            .changes
            .contains_key(&proxy)
    );
    assert!(
        Plan::between(&graph(BASE), &with("/a"))
            .changes
            .contains_key(&proxy)
    );
}

/// A `detour` in a decoded `dial` block is an edge of the graph, as the one in sing-box options is.
#[test]
fn a_detour_in_a_dial_block_is_a_dependency() {
    let dial = ours_mod_dial::block::decode(&ours_json::parse(br#"{"detour": "direct"}"#).unwrap())
        .unwrap();
    let mut config = common::options(BASE.replace(r#", "detour": "direct"}"#, "}"));
    config.outbounds[1].1.insert("dial", dial);
    let graph = Graph::build(&config);
    let proxy = graph
        .components()
        .find(|component| component.id == ComponentId::new(Outbound, "proxy"))
        .unwrap();
    assert!(
        proxy
            .dependencies
            .contains(&ComponentId::new(Outbound, "direct")),
        "{:?}",
        proxy.dependencies
    );
}
