use std::collections::HashSet;

use crate::Skipped;
use crate::json::Outbound;

/// One server a reader understood.
pub struct Entry {
    /// Unique among the entries: what a `detour` names.
    pub tag: String,
    /// The name the subscription gave it.
    pub name: String,
    /// How a report names it.
    pub label: String,
    pub outbound: Outbound,
}

/// A group a reader understood: its members by the tags of entries and the names of other
/// groups, and the `rank` of a native group, null for one a person chooses in.
pub struct Grouped {
    pub name: String,
    pub members: Vec<String>,
    pub rank: ours_json::Value,
}

/// What a reader hands back.
pub struct Collected {
    pub format: &'static str,
    pub entries: Vec<Entry>,
    pub groups: Vec<Grouped>,
    pub skipped: Vec<Skipped>,
    /// Tags of entries left out: whatever dials through them is left out too.
    pub refused: HashSet<String>,
    /// Tags of entries that stand for a plain connection: dialing through them is no detour.
    pub direct: HashSet<String>,
}

/// Gathers one subscription's servers and keeps track of the entries left out, so a chain whose
/// base is missing is not imported broken.
pub struct Collector {
    collected: Collected,
    taken: HashSet<String>,
}

impl Collector {
    pub fn new(format: &'static str) -> Collector {
        Collector {
            collected: Collected {
                format,
                entries: Vec::new(),
                groups: Vec::new(),
                skipped: Vec::new(),
                refused: HashSet::new(),
                direct: HashSet::new(),
            },
            taken: HashSet::new(),
        }
    }

    /// Keeps a server. `tag` is what other entries' `detour` names it by, `name` what the
    /// subscription calls it.
    pub fn add(&mut self, tag: &str, name: &str, label: String, outbound: Outbound) {
        let tag = self.unique(tag);
        self.collected.entries.push(Entry {
            tag,
            name: name.to_string(),
            label,
            outbound,
        });
    }

    /// A tag no entry has, `base` if it is free: what others' `detour` will name the entry by
    /// before it is added with [`Collector::add_claimed`].
    pub fn claim(&mut self, base: &str) -> String {
        self.unique(base)
    }

    /// Keeps a server under a tag [`Collector::claim`] gave.
    pub fn add_claimed(&mut self, tag: &str, name: &str, label: String, outbound: Outbound) {
        self.collected.entries.push(Entry {
            tag: tag.to_string(),
            name: name.to_string(),
            label,
            outbound,
        });
    }

    /// Keeps a group the subscription describes.
    pub fn group(&mut self, name: &str, members: Vec<String>, rank: ours_json::Value) {
        self.collected.groups.push(Grouped {
            name: name.to_string(),
            members,
            rank,
        });
    }

    /// The tag of an entry that is this very server, when one was added already.
    pub fn same(&self, outbound: &Outbound) -> Option<&str> {
        self.collected
            .entries
            .iter()
            .find(|entry| entry.outbound == *outbound)
            .map(|entry| entry.tag.as_str())
    }

    /// Leaves an entry out with the reason; when it has a tag, so is anything dialing through it.
    pub fn skip(&mut self, tag: &str, label: String, reason: impl Into<String>) {
        if !tag.is_empty() {
            self.collected.refused.insert(tag.to_string());
        }
        self.collected.skipped.push(Skipped {
            label,
            reason: reason.into(),
        });
    }

    /// Marks an entry that is a plain connection, as Xray's freedom or Clash's DIRECT.
    pub fn direct(&mut self, tag: &str) {
        if !tag.is_empty() {
            self.collected.direct.insert(tag.to_string());
        }
    }

    /// Marks an entry that discards what it is handed, as Clash's REJECT: not a failure, but
    /// nothing can dial through it.
    pub fn discard(&mut self, tag: &str) {
        if !tag.is_empty() {
            self.collected.refused.insert(tag.to_string());
        }
    }

    /// How a report names an entry: its position, and its name when it has one.
    pub fn label(&self, index: usize, name: &str) -> String {
        let format = self.collected.format;
        if name.is_empty() {
            format!("{format} server {}", index + 1)
        } else {
            format!("{format} server {} ({name})", index + 1)
        }
    }

    pub fn finish(self) -> Collected {
        self.collected
    }

    fn unique(&mut self, base: &str) -> String {
        let base = if base.is_empty() { "server" } else { base };
        if self.taken.insert(base.to_string()) {
            return base.to_string();
        }
        (1..)
            .map(|suffix| format!("{base}-{suffix}"))
            .find(|candidate| self.taken.insert(candidate.clone()))
            .expect("unbounded")
    }
}
