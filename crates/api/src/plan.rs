//! What a reload changes: the components to build, rebuild and drop, and the ones to keep.

use std::collections::{BTreeMap, BTreeSet};

use crate::component::ComponentId;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Added,
    Removed,
    /// The component's own options changed.
    Updated,
    /// Its options are the same, but components it depends on changed, directly or through
    /// others, or its references now resolve to other components. Holds those components.
    DependencyChanged(BTreeSet<ComponentId>),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub changes: BTreeMap<ComponentId, Change>,
    pub unchanged: BTreeSet<ComponentId>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    pub fn change(&self, id: &ComponentId) -> Option<&Change> {
        self.changes.get(id)
    }
}
