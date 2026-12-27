//! Where the rules of the last revisions are written: a trace and a log line name a rule by its
//! place among those that run, which `dns.listen` and `do: options` keep from being the place in
//! the YAML, and an edit moves both.
use crate::Running;
use ours_json::{Node, Span, Value};
use ours_tracker::observe::Monitor;
use std::collections::VecDeque;
use std::time::SystemTime;

/// The rules of this many revisions are remembered.
const KEPT: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Written {
    /// An item of `route.rules`.
    At(usize),
    /// Added for `dns.listen`.
    Listener,
    /// `route.final`, when it is not an outbound.
    Final,
}

struct Rules {
    revision: u64,
    since: SystemTime,
    written: Vec<Written>,
}

#[derive(Default)]
pub(crate) struct Positions(VecDeque<Rules>);

impl Positions {
    /// `revision` runs now, loaded from `running`; `None` when its text is the last one's.
    pub(crate) fn switched(&mut self, revision: u64, running: Option<&Running>, monitor: &Monitor) {
        let written = match (running, self.0.back()) {
            (Some(running), _) => written(running),
            (None, Some(last)) => last.written.clone(),
            (None, None) => return,
        };
        if self.0.len() == KEPT {
            self.0.pop_front();
        }
        self.0.push_back(Rules {
            revision,
            since: monitor.set_revision(revision),
            written,
        });
    }

    /// The place in the YAML of rule `index` of `revision`, `null` for one it does not write;
    /// `None` when that is not known.
    pub(crate) fn of(&self, revision: u64, index: usize) -> Option<Value> {
        let rules = self.0.iter().find(|rules| rules.revision == revision)?;
        rules.place(index)
    }

    /// The same for the rule that ran at `time`.
    pub(crate) fn at(&self, time: SystemTime, index: usize) -> Option<Value> {
        let rules = self.0.iter().rev().find(|rules| rules.since <= time)?;
        rules.place(index)
    }
}

impl Rules {
    fn place(&self, index: usize) -> Option<Value> {
        match self.written.get(index)? {
            Written::At(place) => Some(Value::Number((*place as u64).into())),
            Written::Listener => Some(Value::Null),
            Written::Final => None,
        }
    }
}

fn written(running: &Running) -> Vec<Written> {
    let sections = &running.options.sections;
    let Some((_, rules)) = sections.entries().find(|(key, _)| *key == "route.rules") else {
        return Vec::new();
    };
    let Ok(document) = ours_yaml::parse(&running.source) else {
        return Vec::new();
    };
    let route = member(&document, "route");
    let items = match route.and_then(|route| member(route, "rules")) {
        Some(Node {
            value: Value::Array(items),
            ..
        }) => items.as_slice(),
        _ => &[],
    };
    let last = route.and_then(|route| member(route, "final"));
    let place = |rule: &Span| match items.iter().position(|item| item.span == *rule) {
        Some(index) => Written::At(index),
        None if last.is_some_and(|last| last.span == *rule) => Written::Final,
        None => Written::Listener,
    };
    rules.written.iter().map(place).collect()
}

fn member<'a>(node: &'a Node, key: &str) -> Option<&'a Node> {
    let Value::Object(members) = &node.value else {
        return None;
    };
    members
        .iter()
        .find(|member| member.key == key)
        .map(|member| &member.value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A configuration as the router decodes one: each rule keeps the place of its first item.
    fn running(source: &str, rules: &[&str]) -> Running {
        let span = |text: &str| {
            fn find(node: &Node, source: &str, text: &str) -> Option<Span> {
                if source[node.span.start..node.span.end].trim_end() == text {
                    return Some(node.span);
                }
                match &node.value {
                    Value::Array(items) => items.iter().find_map(|n| find(n, source, text)),
                    Value::Object(members) => {
                        members.iter().find_map(|m| find(&m.value, source, text))
                    }
                    _ => None,
                }
            }
            find(&ours_yaml::parse(source).unwrap(), source, text)
                .unwrap_or_else(|| panic!("no `{text}`"))
        };
        let mut options = ours_api::config::Config::default();
        options.sections.insert(
            "route.rules",
            ours_api::config::Decoded {
                written: rules.iter().map(|rule| span(rule)).collect(),
                ..ours_api::config::Decoded::new(ours_config::options::StubOptions::default())
            },
        );
        Running {
            options,
            source: source.to_string(),
        }
    }

    #[test]
    fn a_rule_is_placed_by_the_revision_that_ran_it() {
        let monitor = Monitor::default();
        let mut positions = Positions::default();
        let listening = "dns: {listen: \":53\"}\nroute:\n  rules: [{do: a}, {to: b}, {to: c}]\n  final: hijack-dns\n";
        let first = running(
            listening,
            &[
                "\":53\"",
                "\":53\"",
                "\":53\"",
                "{do: a}",
                "{to: c}",
                "hijack-dns",
            ],
        );
        positions.switched(1, Some(&first), &monitor);
        let place = |positions: &Positions, revision, index| {
            positions
                .of(revision, index)
                .map(|value| ours_json::to_string_pretty(&value).trim().to_string())
        };
        assert_eq!(place(&positions, 1, 2).as_deref(), Some("null"));
        assert_eq!(place(&positions, 1, 3).as_deref(), Some("0"));
        assert_eq!(place(&positions, 1, 4).as_deref(), Some("2"));
        assert_eq!(
            place(&positions, 1, 5),
            None,
            "the final is no rule of the list"
        );

        let second = running("route:\n  rules: [{to: c}]\n  final: x\n", &["{to: c}"]);
        let before = monitor.set_revision(1);
        std::thread::sleep(Duration::from_millis(5));
        monitor.rerouted();
        positions.switched(2, Some(&second), &monitor);
        positions.switched(3, None, &monitor);
        assert_eq!(place(&positions, 3, 0).as_deref(), Some("0"));
        assert_eq!(place(&positions, 1, 3).as_deref(), Some("0"));
        let then = positions.at(before + Duration::from_millis(1), 4);
        assert_eq!(then, Some(Value::Number(2u64.into())));
        assert_eq!(positions.at(before + Duration::from_secs(3600), 4), None);

        for revision in 4..=3 + KEPT as u64 {
            positions.switched(revision, None, &monitor);
        }
        assert_eq!(place(&positions, 3, 0), None, "too long ago");
        assert_eq!(place(&positions, 4, 0).as_deref(), Some("0"));
    }
}
