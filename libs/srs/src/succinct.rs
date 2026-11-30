//! sing's succinct trie (`common/domain/set.go`, after openacid/succinct): a sorted set of keys
//! as a LOUDS bitmap, a label per edge and a leaf bit per node. Domain matchers keep their keys
//! reversed in one, so a lookup walks a domain from its last label.
//!
//! Lookups on a set read from a file only touch what its header check vouches for; past that
//! they fail to match instead of panicking.

#[cfg(feature = "binary")]
use std::io::BufRead;

#[cfg(feature = "binary")]
use crate::varbin;

/// The marker of a suffix that matches subdomains only: `.example.com`.
pub(crate) const PREFIX_LABEL: u8 = b'\r';
/// The marker of a suffix that also matches the domain itself.
pub(crate) const ROOT_LABEL: u8 = b'\n';

pub(crate) struct Set {
    leaves: Vec<u64>,
    bitmap: Vec<u64>,
    labels: Vec<u8>,
    /// The ones before each word of `bitmap`, and in all of it at the end.
    ranks: Vec<u32>,
    /// The word of every [`SAMPLE`]th one, where a select starts looking.
    samples: Vec<u32>,
}

/// Ones between two select samples.
const SAMPLE: u32 = 256;

fn bit(words: &[u64], index: usize) -> bool {
    words
        .get(index >> 6)
        .is_some_and(|word| word >> (index & 63) & 1 != 0)
}

fn set_bit(words: &mut Vec<u64>, index: usize, value: bool) {
    while index >> 6 >= words.len() {
        words.push(0);
    }
    words[index >> 6] |= u64::from(value) << (index & 63);
}

impl Set {
    /// `newSuccinctSet`: `keys` sorted, without duplicates.
    pub fn build<K: AsRef<[u8]>>(keys: &[K]) -> Set {
        let (mut leaves, mut bitmap, mut labels) = (Vec::new(), Vec::new(), Vec::new());
        let mut label_index = 0;
        // Breadth first: only the nodes of a level or two wait at a time.
        let mut queue = std::collections::VecDeque::from([(0u32, keys.len() as u32, 0u32)]);
        let mut node = 0;
        while let Some((start, end, column)) = queue.pop_front() {
            let (mut start, end, column) = (start as usize, end as usize, column as usize);
            if start < end && column == keys[start].as_ref().len() {
                start += 1;
                set_bit(&mut leaves, node, true);
            }
            let mut next = start;
            while next < end {
                let from = next;
                while next < end && keys[next].as_ref()[column] == keys[from].as_ref()[column] {
                    next += 1;
                }
                queue.push_back((from as u32, next as u32, column as u32 + 1));
                labels.push(keys[from].as_ref()[column]);
                set_bit(&mut bitmap, label_index, false);
                label_index += 1;
            }
            set_bit(&mut bitmap, label_index, true);
            label_index += 1;
            node += 1;
        }
        Set::new(leaves, bitmap, labels)
    }

    fn new(leaves: Vec<u64>, bitmap: Vec<u64>, labels: Vec<u8>) -> Set {
        let mut ranks = Vec::with_capacity(bitmap.len() + 1);
        let mut samples = Vec::new();
        let mut ones = 0;
        for (index, word) in bitmap.iter().enumerate() {
            ranks.push(ones);
            let next = ones + word.count_ones();
            while (samples.len() as u32) * SAMPLE < next {
                samples.push(index as u32);
            }
            ones = next;
        }
        ranks.push(ones);
        let (mut leaves, mut bitmap, mut labels) = (leaves, bitmap, labels);
        leaves.shrink_to_fit();
        bitmap.shrink_to_fit();
        labels.shrink_to_fit();
        samples.shrink_to_fit();
        Set {
            leaves,
            bitmap,
            labels,
            ranks,
            samples,
        }
    }

    /// `readSuccinctSet`, with its check that the bitmap fits the labels.
    #[cfg(feature = "binary")]
    pub fn read(reader: &mut impl BufRead) -> Result<Set, String> {
        varbin::byte(reader)?;
        let leaves = varbin::u64_slice(reader)?;
        let bitmap = varbin::u64_slice(reader)?;
        let labels = varbin::bytes(reader)?;
        let ones: u64 = bitmap.iter().map(|word| u64::from(word.count_ones())).sum();
        let last_one = bitmap
            .iter()
            .enumerate()
            .rev()
            .find(|(_, word)| **word != 0)
            .map(|(index, word)| (index as u64) << 6 | u64::from(63 - word.leading_zeros()));
        let zeros = last_one.map_or(0, |last| last + 1 - ones);
        if ones != zeros + 1 || labels.len() as u64 != zeros {
            return Err("domain: malformed succinct set".to_string());
        }
        let mut leaves = leaves;
        let words =
            usize::try_from(ones.div_ceil(64)).map_err(|_| "domain: malformed succinct set")?;
        if leaves.len() < words {
            leaves.resize(words, 0);
        }
        Ok(Set::new(leaves, bitmap, labels))
    }

    /// The zeros before `index`: the id of the node the label at `index - 1` leads to.
    fn zeros(&self, index: usize) -> Option<usize> {
        let word = index >> 6;
        let before = *self.ranks.get(word)? as usize;
        let within = self
            .bitmap
            .get(word)
            .map_or(0, |bits| (bits & ((1u64 << (index & 63)) - 1)).count_ones());
        Some(index - before - within as usize)
    }

    /// Where the `nth` one, counted from zero, is.
    fn select(&self, nth: usize) -> Option<usize> {
        let nth = u32::try_from(nth).ok()?;
        let sample = (nth / SAMPLE) as usize;
        let from = *self.samples.get(sample)? as usize;
        let to = self
            .samples
            .get(sample + 1)
            .map_or(self.bitmap.len(), |&word| word as usize + 1);
        let word = from
            + self
                .ranks
                .get(from..to)?
                .partition_point(|&rank| rank <= nth)
                .checked_sub(1)?;
        let bits = *self.bitmap.get(word)?;
        let mut left = nth - self.ranks[word];
        let mut shift = 0;
        while shift < 64 {
            let ones = ((bits >> shift) & 0xff).count_ones();
            if left < ones {
                let mut byte = (bits >> shift) & 0xff;
                for _ in 0..left {
                    byte &= byte - 1;
                }
                return Some(word << 6 | (shift + byte.trailing_zeros()) as usize);
            }
            left -= ones;
            shift += 8;
        }
        None
    }

    /// Where the labels of node `node` start.
    fn first_label(&self, node: usize) -> Option<usize> {
        Some(self.select(node.checked_sub(1)?)? + 1)
    }

    fn label(&self, index: usize, node: usize) -> Option<u8> {
        self.labels.get(index.checked_sub(node)?).copied()
    }

    fn is_end(&self, index: usize) -> bool {
        bit(&self.bitmap, index) || index >= self.bitmap.len() << 6
    }

    fn is_leaf(&self, node: usize) -> bool {
        bit(&self.leaves, node)
    }

    /// The keys, in order.
    pub fn keys(&self) -> Vec<Vec<u8>> {
        let mut result = Vec::new();
        if self.is_leaf(0) {
            result.push(Vec::new());
        }
        let mut key = Vec::new();
        let mut stack = vec![(0usize, 0usize)];
        while let Some(&(node, index)) = stack.last() {
            if self.is_end(index) {
                stack.pop();
                if let Some(parent) = stack.last_mut() {
                    key.pop();
                    parent.1 += 1;
                }
                continue;
            }
            let (Some(label), Some(child)) = (self.label(index, node), self.zeros(index + 1))
            else {
                break;
            };
            let Some(first) = self.first_label(child) else {
                break;
            };
            key.push(label);
            if self.is_leaf(child) {
                result.push(key.clone());
            }
            stack.push((child, first));
        }
        result
    }
}

impl Set {
    /// `Write` of sing's set, after a byte its reader skips.
    fn write(&self, out: &mut impl std::io::Write, first: u8) -> std::io::Result<()> {
        out.write_all(&[first])?;
        for words in [&self.leaves, &self.bitmap] {
            uvarint(out, words.len() as u64)?;
            for word in words.iter() {
                out.write_all(&word.to_be_bytes())?;
            }
        }
        uvarint(out, self.labels.len() as u64)?;
        out.write_all(&self.labels)
    }
}

/// Go's `binary.PutUvarint`.
pub(crate) fn uvarint(out: &mut impl std::io::Write, mut value: u64) -> std::io::Result<()> {
    while value >= 0x80 {
        out.write_all(&[value as u8 | 0x80])?;
        value >>= 7;
    }
    out.write_all(&[value as u8])
}

/// A domain reversed by characters, as sing's `reverseDomain` does.
fn reverse(domain: &str) -> Vec<u8> {
    domain.chars().rev().collect::<String>().into_bytes()
}

fn unreverse(key: &[u8]) -> String {
    String::from_utf8_lossy(key).chars().rev().collect()
}

/// sing's `domain.Matcher`: domains, and suffixes that match the domain itself and its
/// subdomains, or only its subdomains when they start with a dot.
pub struct Matcher {
    set: Set,
}

impl Matcher {
    /// `NewMatcher` without the legacy layout, which only version 1 rule-sets are written in.
    pub fn new(domains: &[String], suffixes: &[String]) -> Matcher {
        Matcher::with_layout(domains, suffixes, false)
    }

    /// `NewMatcher`: with `legacy`, a suffix is stored as the domain itself and as its dotted
    /// subdomains, as version 1 rule-sets have it. A domain also written as a suffix is left out.
    pub fn with_layout(domains: &[String], suffixes: &[String], legacy: bool) -> Matcher {
        let mut keys: Vec<Vec<u8>> = Vec::with_capacity(domains.len() + 2 * suffixes.len());
        let mut seen = std::collections::HashSet::with_capacity(domains.len() + suffixes.len());
        let marked = |label: u8, suffix: &str| reverse(&format!("{}{suffix}", label as char));
        for suffix in suffixes {
            if !seen.insert(suffix.clone()) {
                continue;
            }
            if suffix.starts_with('.') {
                keys.push(marked(PREFIX_LABEL, suffix));
            } else if legacy {
                keys.push(reverse(suffix));
                let dotted = format!(".{suffix}");
                if seen.insert(dotted.clone()) {
                    keys.push(marked(PREFIX_LABEL, &dotted));
                }
            } else {
                keys.push(marked(ROOT_LABEL, suffix));
            }
        }
        for domain in domains {
            if seen.insert(domain.clone()) {
                keys.push(reverse(domain));
            }
        }
        keys.sort_unstable();
        keys.dedup();
        Matcher {
            set: Set::build(&keys),
        }
    }

    /// Writes the matcher as sing does.
    pub fn write(&self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        self.set.write(out, 0)
    }

    #[cfg(feature = "binary")]
    pub fn read(reader: &mut impl BufRead) -> Result<Matcher, String> {
        Set::read(reader).map(|set| Matcher { set })
    }

    pub fn matches(&self, domain: &str) -> bool {
        self.has(&reverse(domain)).unwrap_or(false)
    }

    fn has(&self, key: &[u8]) -> Option<bool> {
        let set = &self.set;
        let (mut node, mut index) = (0, 0);
        for &current in key {
            loop {
                if set.is_end(index) {
                    return Some(false);
                }
                let label = set.label(index, node)?;
                if label == PREFIX_LABEL {
                    return Some(true);
                }
                if label == ROOT_LABEL && current == b'.' && set.is_leaf(set.zeros(index + 1)?) {
                    return Some(true);
                }
                if label == current {
                    break;
                }
                index += 1;
            }
            node = set.zeros(index + 1)?;
            index = set.first_label(node)?;
        }
        if set.is_leaf(node) {
            return Some(true);
        }
        loop {
            if set.is_end(index) {
                return Some(false);
            }
            let label = set.label(index, node)?;
            if label == PREFIX_LABEL || label == ROOT_LABEL {
                return Some(true);
            }
            index += 1;
        }
    }

    /// `Dump`: the domains and the suffixes, sorted. A domain stored both as itself and as a
    /// dotted suffix, as version 1 stores a suffix, comes back as one suffix.
    pub fn dump(&self) -> (Vec<String>, Vec<String>) {
        let mut domains = std::collections::BTreeSet::new();
        let mut dotted = Vec::new();
        let mut suffixes = Vec::new();
        for key in self.set.keys() {
            let key = unreverse(&key);
            match key.as_bytes().first() {
                Some(&PREFIX_LABEL) => dotted.push(key[1..].to_string()),
                Some(&ROOT_LABEL) => suffixes.push(key[1..].to_string()),
                _ => {
                    domains.insert(key);
                }
            }
        }
        for prefix in dotted {
            match prefix.strip_prefix('.') {
                Some(root) if domains.remove(root) => suffixes.push(root.to_string()),
                _ => suffixes.push(prefix),
            }
        }
        suffixes.sort();
        suffixes.dedup();
        (domains.into_iter().collect(), suffixes)
    }
}

/// Keys that end in a tag byte below [`TAG_LIMIT`]: one walk along a key finds every tag stored
/// for it and for each of its prefixes that a `stop` byte follows. Reversed domains make that
/// every rule for a domain and its parent domains.
pub struct TaggedSet {
    set: Set,
}

/// Tags are the bytes below this one, which sort before any domain character.
pub const TAG_LIMIT: u8 = 0x20;

impl TaggedSet {
    /// `keys` are each a key and a tag after it; they are sorted and deduplicated here.
    pub fn build<K: AsRef<[u8]> + Ord>(mut keys: Vec<K>) -> TaggedSet {
        keys.sort_unstable();
        keys.dedup();
        TaggedSet {
            set: Set::build(&keys),
        }
    }

    /// Calls `found(length, tag)` for each tag of `key[..length]`, where `length` is the end of
    /// `key` or the position of a `stop` byte, shortest first.
    pub fn walk(&self, key: &[u8], stop: u8, mut found: impl FnMut(usize, u8)) {
        let _ = self.try_walk(key, stop, &mut found);
    }

    fn try_walk(&self, key: &[u8], stop: u8, found: &mut impl FnMut(usize, u8)) -> Option<()> {
        let set = &self.set;
        let (mut node, mut index) = (0, 0);
        for (at, &current) in key.iter().enumerate() {
            if current == stop {
                self.tags(node, index, at, found)?;
            }
            loop {
                if set.is_end(index) {
                    return Some(());
                }
                if set.label(index, node)? == current {
                    break;
                }
                index += 1;
            }
            node = set.zeros(index + 1)?;
            index = set.first_label(node)?;
        }
        self.tags(node, index, key.len(), found)
    }

    fn tags(
        &self,
        node: usize,
        mut index: usize,
        at: usize,
        found: &mut impl FnMut(usize, u8),
    ) -> Option<()> {
        let set = &self.set;
        while !set.is_end(index) {
            let label = set.label(index, node)?;
            if label >= TAG_LIMIT {
                break;
            }
            if set.is_leaf(set.zeros(index + 1)?) {
                found(at, label);
            }
            index += 1;
        }
        Some(())
    }

    /// The keys with their tags, in order.
    pub fn keys(&self) -> Vec<Vec<u8>> {
        self.set.keys()
    }

    /// What the set holds on the heap.
    pub fn heap_bytes(&self) -> usize {
        let set = &self.set;
        (set.leaves.capacity() + set.bitmap.capacity()) * 8
            + set.labels.capacity()
            + (set.ranks.capacity() + set.samples.capacity()) * 4
    }

    /// Writes the set as [`TaggedSet::read`] reads it, which is how sing writes a succinct set.
    pub fn write(&self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        self.set.write(out, 1)
    }

    #[cfg(feature = "binary")]
    pub fn read(reader: &mut impl BufRead) -> Result<TaggedSet, String> {
        Set::read(reader).map(|set| TaggedSet { set })
    }
}

/// The wildcard of AdGuard rules: `*`.
const ANY_LABEL: u8 = b'*';
/// The end of a rule without `^`, which may go on inside a label.
const SUFFIX_LABEL: u8 = 0x08;

/// How deep a lookup follows wildcards before giving up, as sing does.
const MAX_DEPTH: usize = 100;

/// sing's `domain.AdGuardMatcher`: AdGuard DNS filter rules (`||example.org^`, `|ads.`,
/// `*.tracker.`), which only binary rule-sets carry.
pub struct AdGuardMatcher {
    set: Set,
}

impl AdGuardMatcher {
    /// `NewAdGuardMatcher`: rules in AdGuard syntax, as `rule-set convert` leaves them.
    pub fn new(rules: &[String]) -> AdGuardMatcher {
        let mut keys: Vec<Vec<u8>> = Vec::with_capacity(rules.len());
        for rule in rules {
            let mut rule = rule.as_str();
            let (mut suffix, mut start, mut end) = (false, false, false);
            if let Some(rest) = rule.strip_prefix("||") {
                rule = rest;
                suffix = true;
            } else if let Some(rest) = rule.strip_prefix('|') {
                rule = rest;
                start = true;
            }
            if let Some(rest) = rule.strip_suffix('^') {
                rule = rest;
                end = true;
            }
            let mut key = String::with_capacity(rule.len() + 2);
            if suffix {
                key.push(ROOT_LABEL as char);
            } else if !start {
                key.push(PREFIX_LABEL as char);
            }
            key.push_str(rule);
            if !end {
                if key.ends_with('.') {
                    key.pop();
                }
                key.push(SUFFIX_LABEL as char);
            }
            keys.push(reverse(&key));
        }
        keys.sort_unstable();
        keys.dedup();
        AdGuardMatcher {
            set: Set::build(&keys),
        }
    }

    pub fn write(&self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        self.set.write(out, 0)
    }

    #[cfg(feature = "binary")]
    pub fn read(reader: &mut impl BufRead) -> Result<AdGuardMatcher, String> {
        Set::read(reader).map(|set| AdGuardMatcher { set })
    }

    pub fn matches(&self, domain: &str) -> bool {
        let mut key = reverse(domain);
        if self.has(&key, 0, 0, 0) {
            return true;
        }
        loop {
            let mut suffixed = Vec::with_capacity(key.len() + 1);
            suffixed.push(SUFFIX_LABEL);
            suffixed.extend_from_slice(&key);
            if self.has(&suffixed, 0, 0, 0) {
                return true;
            }
            match key.iter().position(|&byte| byte == b'.') {
                Some(dot) => key.drain(..=dot),
                None => return false,
            };
        }
    }

    fn has(&self, key: &[u8], node: usize, index: usize, depth: usize) -> bool {
        depth <= MAX_DEPTH && self.walk(key, node, index, depth).unwrap_or(false)
    }

    fn walk(&self, key: &[u8], mut node: usize, mut index: usize, depth: usize) -> Option<bool> {
        let set = &self.set;
        for (at, &current) in key.iter().enumerate() {
            loop {
                if set.is_end(index) {
                    return Some(false);
                }
                let label = set.label(index, node)?;
                if label == PREFIX_LABEL {
                    return Some(true);
                }
                if label == ROOT_LABEL && current == b'.' && set.is_leaf(set.zeros(index + 1)?) {
                    return Some(true);
                }
                if label == current {
                    break;
                }
                if label == ANY_LABEL || label == SUFFIX_LABEL {
                    let child = set.zeros(index + 1)?;
                    let first = set.first_label(child)?;
                    if (at..=key.len()).any(|from| self.has(&key[from..], child, first, depth + 1))
                    {
                        return Some(true);
                    }
                }
                index += 1;
            }
            node = set.zeros(index + 1)?;
            index = set.first_label(node)?;
        }
        if set.is_leaf(node) {
            return Some(true);
        }
        loop {
            if set.is_end(index) {
                return Some(false);
            }
            let label = set.label(index, node)?;
            if label == PREFIX_LABEL || label == ROOT_LABEL || label == SUFFIX_LABEL {
                return Some(true);
            }
            if label == ANY_LABEL {
                let child = set.zeros(index + 1)?;
                let first = set.first_label(child)?;
                return Some(self.has(&[], child, first, depth + 1));
            }
            index += 1;
        }
    }

    /// `Dump`: the rules back in AdGuard syntax.
    pub fn dump(&self) -> Vec<String> {
        let mut rules = Vec::new();
        for key in self.set.keys() {
            let mut key = unreverse(&key).into_bytes();
            let (mut suffix, mut start) = (false, false);
            match key.first() {
                Some(&PREFIX_LABEL) => {
                    key.remove(0);
                }
                Some(&ROOT_LABEL) => {
                    key.remove(0);
                    suffix = true;
                }
                _ => start = true,
            }
            let end = key.last() != Some(&SUFFIX_LABEL);
            if !end {
                key.pop();
            }
            let mut rule = String::from_utf8_lossy_owned(key);
            if suffix {
                rule.insert_str(0, "||");
            } else if start {
                rule.insert(0, '|');
            }
            if end {
                rule.push('^');
            }
            rules.push(rule);
        }
        rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn domains_and_suffixes_as_sing_matches_them() {
        let matcher = Matcher::new(
            &strings(&["exact.example"]),
            &strings(&["root.example", ".dotted.example"]),
        );
        for (host, want) in [
            ("exact.example", true),
            ("sub.exact.example", false),
            ("root.example", true),
            ("a.b.root.example", true),
            ("xroot.example", false),
            ("dotted.example", false),
            ("a.dotted.example", true),
            ("adotted.example", false),
            ("example", false),
            ("", false),
        ] {
            assert_eq!(matcher.matches(host), want, "{host}");
        }
    }

    #[test]
    fn keys_come_back_in_order() {
        let keys: Vec<Vec<u8>> = ["", "a", "ab", "abc", "b", "ba"]
            .iter()
            .map(|key| key.as_bytes().to_vec())
            .collect();
        assert_eq!(Set::build(&keys).keys(), keys);
        let matcher = Matcher::new(
            &strings(&["a.example", "b.example"]),
            &strings(&["c.example", ".d.example"]),
        );
        assert_eq!(
            matcher.dump(),
            (
                strings(&["a.example", "b.example"]),
                strings(&[".d.example", "c.example"])
            )
        );
    }

    #[cfg(feature = "binary")]
    #[test]
    fn a_walk_finds_the_tags_of_each_prefix_and_survives_a_write() {
        let key = |text: &str, tag: u8| {
            let mut key = text.as_bytes().to_vec();
            key.push(tag);
            key
        };
        let set = TaggedSet::build(vec![
            key("com", 2),
            key("com.example", 1),
            key("com.example", 3),
            key("com.example.www", 2),
            key("org", 1),
        ]);
        let mut written = Vec::new();
        set.write(&mut written).unwrap();
        let read = TaggedSet::read(&mut &written[..]).unwrap();
        for set in [&set, &read] {
            let mut found = Vec::new();
            set.walk(b"com.example.www", b'.', |at, tag| found.push((at, tag)));
            assert_eq!(found, [(3, 2), (11, 1), (11, 3), (15, 2)]);
            let mut found = Vec::new();
            set.walk(b"com.examples", b'.', |at, tag| found.push((at, tag)));
            assert_eq!(found, [(3, 2)]);
            let mut found = Vec::new();
            set.walk(b"net", b'.', |at, tag| found.push((at, tag)));
            assert!(found.is_empty());
        }
        assert_eq!(read.keys().len(), 5);
    }

    #[test]
    fn selects_find_every_one() {
        let keys: Vec<Vec<u8>> = (0..500).map(|n| format!("{n:04}").into_bytes()).collect();
        let set = Set::build(&keys);
        let ones = set.ranks[set.ranks.len() - 1] as usize;
        let mut seen = 0;
        for index in 0..set.bitmap.len() * 64 {
            if bit(&set.bitmap, index) {
                assert_eq!(set.select(seen), Some(index));
                seen += 1;
            }
        }
        assert_eq!(seen, ones);
        assert_eq!(set.select(ones), None);
    }
}
