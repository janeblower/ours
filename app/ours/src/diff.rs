//! `check --diff`: what a reload from another configuration would change.
//!
//! Both configurations are parsed and turned into graphs, and the plan between them is what
//! `Instance::reload` would carry out: the components it rebuilds, keeps or drops. Nothing is
//! opened and nothing is asked of the running process — the answer describes a reload, it does
//! not make one.

use ours_api::component::{ComponentId, ComponentKind};
use ours_api::config::Config;
use ours_api::{Change, Plan};
use ours_kernel::Graph;
use ours_kernel::PlanBetween;
use std::collections::{BTreeMap, BTreeSet};

/// Prints the plan from `running` to `next`.
pub fn print(running: &Config, next: &Config) {
    print!(
        "{}",
        describe(&Plan::between(&Graph::build(running), &Graph::build(next)))
    );
    print!("{}", group_choices(running, next));
}

fn group_choices(running: &Config, next: &Config) -> String {
    fn choices(options: &Config) -> BTreeMap<String, String> {
        options
            .outbounds
            .iter()
            .enumerate()
            .filter_map(|(index, (name, blocks))| {
                let members = |outbounds: &[String]| outbounds.join(", ");
                #[cfg(not(feature = "group"))]
                let choice: String = return None;
                #[cfg(feature = "group")]
                let choice = {
                    use ours_mod_group::options::{GroupOptions, Rank};
                    let group = blocks.get::<GroupOptions>("group")?;
                    match &group.rank {
                        Rank::Manual(manual) => {
                            let choice = if manual.default.is_empty() {
                                group
                                    .outbounds
                                    .first()
                                    .map(String::as_str)
                                    .unwrap_or("unavailable")
                            } else {
                                &manual.default
                            };
                            format!("TCP/UDP {choice}; members [{}]", members(&group.outbounds))
                        }
                        rank => format!(
                            "TCP/UDP chosen by {}; members [{}]",
                            rank.name(),
                            members(&group.outbounds)
                        ),
                    }
                };
                let tag = ours_kernel::graph::effective_tag(name, index);
                Some((tag, choice))
            })
            .collect()
    }
    let (old, new) = (choices(running), choices(next));
    let plan = Plan::between(&Graph::build(running), &Graph::build(next));
    let tags: BTreeSet<_> = old.keys().chain(new.keys()).collect();
    let mut text = String::new();
    for tag in tags {
        if old.get(tag) != new.get(tag)
            || plan
                .change(&ComponentId::new(ComponentKind::Outbound, tag.as_str()))
                .is_some()
        {
            text.push_str(&format!(
                "  selection [{tag}]: {} -> {}\n",
                old.get(tag).map_or("absent", String::as_str),
                new.get(tag).map_or("absent", String::as_str)
            ));
        }
    }
    if !text.is_empty() {
        text.push_str("  configured choices; running cache/manual selections and probe results are not queried\n");
    }
    text
}

fn describe(plan: &Plan) -> String {
    if plan.is_empty() {
        return "no components change\n".to_string();
    }
    let mut text = String::new();
    for (id, change) in &plan.changes {
        text.push_str(&line(id, change));
        text.push('\n');
    }
    let built = plan
        .changes
        .values()
        .filter(|change| !matches!(change, Change::Removed))
        .count();
    let dropped = plan
        .changes
        .values()
        .filter(|change| matches!(change, Change::Removed))
        .count();
    text.push_str(&format!(
        "\n{built} to build or rebuild, {dropped} to drop, {} kept\n",
        plan.unchanged.len()
    ));
    text
}

fn line(id: &ComponentId, change: &Change) -> String {
    match change {
        Change::Added => format!("  add      {id}"),
        Change::Removed => format!("  remove   {id}"),
        Change::Updated => format!("  rebuild  {id}  (its own options changed)"),
        Change::DependencyChanged(causes) => {
            let causes: Vec<String> = causes.iter().map(ToString::to_string).collect();
            format!("  rebuild  {id}  (through {})", causes.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A configuration loaded with the modules' decoders, so that each entity has the blocks its
    /// module decoded.
    fn options(text: &str) -> Config {
        ours_native_config::load(text, &crate::modules::get().decoders())
            .unwrap_or_else(|error| panic!("{}\n{text}", error.located(text.as_bytes())))
    }

    fn diff(running: &str, next: &str) -> String {
        describe(&Plan::between(
            &Graph::build(&options(running)),
            &Graph::build(&options(next)),
        ))
    }

    const BASE: &str = r#"{"inbounds": {"in": {"vless": {"listen": "[::]:443",
        "users": [{"name": "a", "uuid": "bf000d23-0752-40b4-affe-68f7707a9661"}]}}},
        "outbounds": {"direct": {"direct": null}}, "route": {"final": {"outbound": "direct"}}}"#;

    #[test]
    fn equal_options_written_differently_change_nothing() {
        let same = BASE.replace(
            r#""final": {"outbound": "direct"}"#,
            "\"final\"  :  {\"outbound\" :  \"direct\"}  # same\n",
        );
        assert_eq!(diff(BASE, &same), "no components change\n");
    }

    #[test]
    fn diff_shows_configured_selection_and_members_without_claiming_runtime_state() {
        let old = options(
            r#"{"outbounds": {"A": {"direct": null}, "B": {"direct": null}}, "groups": {"group": {"members": ["A", "B"], "rank": {"manual": {"default": "A"}}}}, "route": {"final": {"group": "group"}}}"#,
        );
        let new = options(
            r#"{"outbounds": {"A": {"direct": null}, "B": {"direct": null}}, "groups": {"group": {"members": ["B"], "rank": {"manual": {"default": "B"}}}}, "route": {"final": {"group": "group"}}}"#,
        );
        let text = group_choices(&old, &new);
        assert!(
            text.contains("selection [group]: TCP/UDP A; members [A, B] -> TCP/UDP B; members [B]"),
            "{text}"
        );
        assert!(
            text.contains("running cache/manual selections and probe results are not queried"),
            "{text}"
        );
        assert!(group_choices(&old, &old).is_empty());
    }

    #[test]
    fn a_new_outbound_is_added_and_the_route_rebuilt() {
        let next = BASE.replace(
            r#""direct": {"direct": null}"#,
            r#""direct": {"direct": null}, "second": {"direct": null}"#,
        );
        assert_eq!(
            diff(BASE, &next),
            "  add      outbound[second]\n\n1 to build or rebuild, 0 to drop, 4 kept\n"
        );
    }

    #[test]
    fn a_dropped_inbound_is_removed() {
        let next = r#"{"outbounds": {"direct": {"direct": null}}, "route": {"final": {"outbound": "direct"}}}"#;
        assert_eq!(
            diff(BASE, next),
            "  remove   inbound[in]\n\n0 to build or rebuild, 1 to drop, 3 kept\n"
        );
    }

    #[test]
    fn a_new_user_is_applied_in_place_so_nothing_is_rebuilt() {
        let next = BASE.replace(
            r#""uuid": "bf000d23-0752-40b4-affe-68f7707a9661"}"#,
            r#""uuid": "bf000d23-0752-40b4-affe-68f7707a9661"}, {"name": "b", "uuid": "6f1e5c2e-9a6e-4d1f-9a1b-1c2d3e4f5a6b"}"#,
        );
        assert_eq!(diff(BASE, &next), "no components change\n");
    }
}
