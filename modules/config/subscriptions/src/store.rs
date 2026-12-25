//! What each subscription holds now: one store for an instance, so every load of its
//! configuration (start, reload, the dashboard) sees the same servers.

use ours_api::lock;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use crate::config::{Imported, Report, Servers, Source, Subscription};

/// One subscription as the store holds it.
#[derive(Clone, Debug, Default)]
pub struct Held {
    pub source: Option<Source>,
    /// Of the configuration that runs, rather than of a draft the dashboard checked.
    pub active: bool,
    pub servers: Vec<Imported>,
    pub groups: Vec<crate::Group>,
    pub status: Status,
    pub pending: Option<crate::runtime::Pending>,
}

/// What the dashboard and `check` show of a subscription.
#[derive(Clone, Debug, Default)]
pub struct Status {
    /// When the content the servers come from was downloaded, or last found unchanged.
    pub updated: Option<SystemTime>,
    /// Asked for or running: another request does not start a second one.
    pub updating: bool,
    /// How many servers the last download that succeeded added and removed.
    pub last: Option<(usize, usize)>,
    /// Why the last attempt failed; the servers are then the ones before it.
    pub error: Option<String>,
    pub format: String,
    /// Entries the reader left out, with the reason.
    pub skipped: Vec<(String, String)>,
    pub userinfo: String,
    pub etag: String,
    pub last_modified: String,
    /// What the last load made of the servers.
    pub servers: Vec<String>,
    pub dropped: Vec<(String, String)>,
}

impl Status {
    /// The content was the same `now`.
    pub fn unchanged(&mut self, now: SystemTime) {
        self.updated = Some(now);
        self.last = Some((0, 0));
    }
}

/// By name, and by source: a draft may name another URL than the configuration that runs.
pub type Holdings = HashMap<String, Vec<Held>>;

/// What the subscriptions of one instance hold; clones share it.
#[derive(Clone, Default)]
pub struct Store(Arc<Mutex<Holdings>>);

impl Store {
    pub fn lock(&self) -> MutexGuard<'_, Holdings> {
        lock(&self.0)
    }
}

pub fn find<'a>(store: &'a mut Holdings, subscription: &Subscription) -> Option<&'a mut Held> {
    store
        .get_mut(&subscription.name)?
        .iter_mut()
        .find(|held| held.source.as_ref() == Some(&subscription.source))
}

impl Servers for Store {
    fn servers(&self, subscription: &Subscription) -> Option<Vec<Imported>> {
        find(&mut self.lock(), subscription).map(|held| held.servers.clone())
    }

    fn groups(&self, subscription: &Subscription) -> Vec<crate::Group> {
        find(&mut self.lock(), subscription)
            .map(|held| held.groups.clone())
            .unwrap_or_default()
    }

    fn report(&self, subscription: &Subscription, report: Report) {
        if let Some(held) = find(&mut self.lock(), subscription) {
            held.status.servers = report.servers;
            held.status.dropped = report.dropped;
        }
    }
}
