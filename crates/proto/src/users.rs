//! Tables of users that connections consult while a reload replaces them.

use arc_swap::{ArcSwap, Guard};
use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::sync::Arc;

/// Users by key. Clones share the table, so an inbound and its connections see a replacement
/// at once; a connection that already took a snapshot keeps the users it started with.
pub struct Users<K, V> {
    table: Arc<ArcSwap<HashMap<K, V>>>,
}

impl<K, V> Users<K, V> {
    pub fn new(users: HashMap<K, V>) -> Users<K, V> {
        Users {
            table: Arc::new(ArcSwap::from_pointee(users)),
        }
    }

    /// Puts `users` in place of the table.
    pub fn replace(&self, users: HashMap<K, V>) {
        self.table.store(Arc::new(users));
    }

    /// The table now, for a lookup or two.
    pub fn load(&self) -> Guard<Arc<HashMap<K, V>>> {
        self.table.load()
    }

    /// The table now, to keep across an await.
    pub fn snapshot(&self) -> Arc<HashMap<K, V>> {
        self.table.load_full()
    }
}

impl<K: Eq + Hash, V: Clone> Users<K, V> {
    pub fn get(&self, key: &K) -> Option<V> {
        self.table.load().get(key).cloned()
    }
}

impl<K, V> Clone for Users<K, V> {
    fn clone(&self) -> Users<K, V> {
        Users {
            table: Arc::clone(&self.table),
        }
    }
}

impl<K, V> Default for Users<K, V> {
    fn default() -> Users<K, V> {
        Users::new(HashMap::new())
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for Users<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.table.load().fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replacement_reaches_every_clone() {
        let users = Users::new(HashMap::from([(1u8, "a")]));
        let clone = users.clone();
        users.replace(HashMap::from([(2, "b")]));
        assert_eq!(clone.get(&1), None);
        assert_eq!(clone.get(&2), Some("b"));
    }

    #[test]
    fn a_snapshot_keeps_the_users_it_took() {
        let users = Users::new(HashMap::from([(1u8, "a")]));
        let snapshot = users.snapshot();
        users.replace(HashMap::new());
        assert_eq!(snapshot.get(&1), Some(&"a"));
        assert!(users.load().is_empty());
    }
}
