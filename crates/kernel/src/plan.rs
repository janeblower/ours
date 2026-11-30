//! How a reload compares two configurations.

use std::collections::BTreeSet;

use crate::graph::Graph;
use ours_api::component::ComponentId;

pub use ours_api::plan::{Change, Plan};

/// The plan from one graph to another.
pub trait PlanBetween {
    fn between(old: &Graph, new: &Graph) -> Plan;
}

impl PlanBetween for Plan {
    fn between(old: &Graph, new: &Graph) -> Plan {
        let mut plan = Plan::default();
        for component in new.components() {
            match old.get(&component.id) {
                None => {
                    plan.changes.insert(component.id.clone(), Change::Added);
                }
                Some(previous) if previous.fingerprint != component.fingerprint => {
                    plan.changes.insert(component.id.clone(), Change::Updated);
                }
                Some(_) => {}
            }
        }
        for component in old.components() {
            if !new.contains(&component.id) {
                plan.changes.insert(component.id.clone(), Change::Removed);
            }
        }
        for component in new.components() {
            if plan.changes.contains_key(&component.id) {
                continue;
            }
            let previous = &old
                .get(&component.id)
                .expect("kept components are in both graphs")
                .dependencies;
            let mut causes: BTreeSet<ComponentId> = previous
                .symmetric_difference(&component.dependencies)
                .cloned()
                .collect();
            causes.extend(
                new.transitive_dependencies(&component.id)
                    .into_iter()
                    .filter(|dependency| {
                        matches!(
                            plan.changes.get(dependency),
                            Some(Change::Added | Change::Updated)
                        )
                    }),
            );
            if causes.is_empty() {
                plan.unchanged.insert(component.id.clone());
            } else {
                plan.changes
                    .insert(component.id.clone(), Change::DependencyChanged(causes));
            }
        }
        plan
    }
}
