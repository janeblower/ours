//! The cache file as components take it: the cache module implements [`Cache`] and publishes it,
//! so DNS, groups and rule-sets keep what outlives a restart without naming the module.

use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use crate::services::Services;

/// Whoever keeps the state a journal writes down.
pub trait Snapshot: Send + Sync {
    /// Records that rebuild the whole state when read back in order.
    fn snapshot(&self) -> Vec<Vec<u8>>;
}

/// A store of the cache file, written behind its owner.
pub trait Journal: Send + Sync {
    /// Records `record` after the ones before it.
    fn append(&self, record: &[u8]);
}

/// A journal of the cache file.
#[derive(Clone, Copy, Debug)]
pub enum Store<'a> {
    /// The table of the fakeip server with this tag.
    FakeIp(&'a str),
    Dns,
    Rdrc,
}

/// A remote rule-set as last downloaded (sing-box's `SavedBinary`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedRuleSet {
    pub content: Vec<u8>,
    pub updated: SystemTime,
    pub etag: String,
    /// Where it was downloaded from: from another URL it is not the rule-set asked for.
    pub url: String,
}

/// The cache file a configuration has open. Records are written behind their owners, so nothing
/// waits on the disk to answer.
pub trait Cache: Send + Sync {
    fn store_fakeip(&self) -> bool;
    fn store_dns(&self) -> bool;
    /// How long a rejected response is remembered; `None` unless `store_rdrc` is on.
    fn rdrc_timeout(&self) -> Option<Duration>;
    /// The records `store` holds now.
    fn load(&self, store: Store<'_>) -> Vec<Vec<u8>>;
    /// Starts `store` over with `records`, its owner's whole state, and has it written behind
    /// the owner from now on.
    fn journal(
        &self,
        store: Store<'_>,
        records: &[Vec<u8>],
        owner: Weak<dyn Snapshot>,
    ) -> Option<Arc<dyn Journal>>;
    fn load_rule_set(&self, tag: &str) -> Option<SavedRuleSet>;
    fn save_rule_set(&self, tag: &str, saved: &SavedRuleSet) -> Result<(), String>;
    /// The last explicitly selected member of this group.
    fn load_selected(&self, group: &str) -> Option<String>;
    fn store_selected(&self, group: &str, selected: &str);
}

/// The service the cache file is published as.
struct Published(Arc<dyn Cache>);

/// Publishes `cache` for the components of the configuration being built.
pub fn publish(services: &mut Services, cache: Arc<dyn Cache>) {
    services.insert(Arc::new(Published(cache)));
}

/// The cache file of the configuration, if it has one open.
pub fn of(services: &Services) -> Option<Arc<dyn Cache>> {
    services
        .get::<Published>()
        .map(|published| Arc::clone(&published.0))
}
