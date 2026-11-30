//! The outbounds a detour names, by tag.

use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::adapter::Outbound;

/// The outbounds a detour may name: the running configuration's, replaced on reload.
///
/// Every dialer reaches the table through a [`Weak`](std::sync::Weak): the table holds the outbounds, each outbound
/// holds a dialer, so a strong reference back would keep a whole configuration alive forever.
pub struct DialTable {
    snapshot: ArcSwap<Snapshot>,
}

/// One configuration's outbounds, as a detour sees them.
#[derive(Default)]
struct Snapshot {
    tagged: std::collections::HashMap<String, Arc<dyn Outbound>>,
}

impl DialTable {
    pub fn new() -> Arc<DialTable> {
        Arc::new(DialTable {
            snapshot: ArcSwap::from_pointee(Snapshot::default()),
        })
    }

    /// Points every dialer at this configuration's outbounds.
    pub fn set(&self, tagged: std::collections::HashMap<String, Arc<dyn Outbound>>) {
        self.snapshot.store(Arc::new(Snapshot { tagged }));
    }

    pub fn get(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
        self.snapshot.load().tagged.get(tag).cloned()
    }
}
