//! A list compiled: its names, its other rules and what it disables, kept on disk so a restart
//! neither downloads nor compiles it again.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::Write;

use crate::names::Names;
use crate::rules::{self, ALLOW, Client, IMPORTANT, Pattern, Rewrite, Rule, SUFFIX, Warning};

const MAGIC: &[u8; 4] = b"OAB2";

pub struct Compiled {
    names: Option<Names>,
    complex: Vec<Rule>,
    grams: Grams,
    pub badfilter: Vec<Box<str>>,
    pub rules: usize,
    pub warnings: Vec<Warning>,
    pub skipped: usize,
    /// Of the content it was compiled from.
    pub hash: u64,
}

/// FNV-1a: stable across builds, which a hash kept on disk needs.
pub fn hash(content: &[u8]) -> u64 {
    let mut hash = Fnv::default();
    hash.write(content);
    hash.finish()
}

/// FNV-1a for the grams: looked up for every three bytes of every name, and they come from the
/// lists, not from the names asked.
struct Fnv(u64);

impl Default for Fnv {
    fn default() -> Fnv {
        Fnv(0xcbf2_9ce4_8422_2325)
    }
}

impl Hasher for Fnv {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0 = bytes.iter().fold(self.0, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
        });
    }
}

/// The rules beside the trie by three bytes of text each needs in a name, so a name is tried
/// against the few that may match; regular expressions and short patterns are always tried.
#[derive(Default)]
struct Grams {
    always: Vec<u32>,
    by: HashMap<u32, Vec<u32>, BuildHasherDefault<Fnv>>,
}

fn gram(bytes: &[u8]) -> u32 {
    (u32::from(bytes[0]) << 16) | (u32::from(bytes[1]) << 8) | u32::from(bytes[2])
}

impl Grams {
    fn new(rules: &[Rule]) -> Grams {
        let mut grams = Grams::default();
        for (index, rule) in rules.iter().enumerate() {
            let longest = match &rule.pattern {
                Pattern::Glob { parts, .. } => parts
                    .iter()
                    .map(|part| part.as_bytes())
                    .max_by_key(|part| part.len())
                    .filter(|part| part.len() >= 3),
                Pattern::Regex(_) => None,
            };
            match longest {
                // A dot is in most names: three bytes without one say more.
                Some(part) => {
                    let windows = || part.windows(3);
                    let chosen = windows()
                        .find(|window| !window.contains(&b'.'))
                        .unwrap_or_else(|| windows().next().expect("three bytes"));
                    grams.by.entry(gram(chosen)).or_default().push(index as u32);
                }
                None => grams.always.push(index as u32),
            }
        }
        grams.by.values_mut().for_each(Vec::shrink_to_fit);
        grams
    }

    /// The rules that may match `domain`, in order; `out` holds them unless `always` alone does.
    fn candidates<'a>(&'a self, domain: &[u8], out: &'a mut Vec<u32>) -> &'a [u32] {
        let mut found = domain
            .windows(3)
            .take_while(|_| !self.by.is_empty())
            .filter_map(|window| self.by.get(&gram(window)));
        let Some(first) = found.next() else {
            return &self.always;
        };
        out.extend_from_slice(&self.always);
        out.extend_from_slice(first);
        found.for_each(|rules| out.extend_from_slice(rules));
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// A name as the lists look it up.
pub struct Lookup<'a> {
    pub domain: &'a str,
    /// The domain's bytes reversed, as the trie keeps names.
    pub reversed: &'a [u8],
    pub qtype: u16,
    pub client: &'a Client<'a>,
}

/// A rule that matched: the list it is in and how it reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub list: usize,
    pub text: String,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Hit>() == 32);

/// The rules of every list that matched a name, by how they decide.
#[derive(Default, Debug)]
pub struct Found {
    pub important_allow: Option<Hit>,
    pub important_block: Option<Hit>,
    pub allow: Option<Hit>,
    pub block: Option<Hit>,
    pub rewrites: Vec<(Hit, Rewrite)>,
    pub rewrites_lifted: Option<Hit>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Found>() == 184);

impl Found {
    fn slot(&mut self, bits: u8) -> &mut Option<Hit> {
        match (bits & ALLOW != 0, bits & IMPORTANT != 0) {
            (true, true) => &mut self.important_allow,
            (false, true) => &mut self.important_block,
            (true, false) => &mut self.allow,
            (false, false) => &mut self.block,
        }
    }
}

impl Compiled {
    pub fn compile(content: Vec<u8>, allow_list: bool) -> Compiled {
        let hash = hash(&content);
        let parsed = rules::parse(content, allow_list);
        let count = parsed.split_keys().count() + parsed.complex.len();
        let names = (!parsed.keys.is_empty()).then(|| Names::build(&parsed.keys));
        drop(parsed.keys);
        Compiled {
            names,
            grams: Grams::new(&parsed.complex),
            complex: parsed.complex,
            badfilter: parsed.badfilter,
            rules: count,
            warnings: parsed.warnings,
            skipped: parsed.skipped,
            hash,
        }
    }

    /// An estimate of what the list holds on the heap.
    pub fn heap_bytes(&self) -> usize {
        let names = self.names.as_ref().map_or(0, Names::heap_bytes);
        let complex: usize = self
            .complex
            .iter()
            .map(|rule| std::mem::size_of::<Rule>() + rule.text.len() * 3)
            .sum();
        names
            + complex
            + self
                .badfilter
                .iter()
                .map(|text| text.len() + 16)
                .sum::<usize>()
    }

    /// Adds what of the list matches `name` to `found`, but the rules `disabled` names.
    pub fn lookup(
        &self,
        list: usize,
        name: &Lookup<'_>,
        disabled: &HashSet<Box<str>>,
        found: &mut Found,
    ) {
        let Lookup {
            domain,
            reversed,
            qtype,
            client,
        } = *name;
        if let Some(names) = &self.names {
            names.walk(reversed, b'.', |at, tag| {
                let bits = rules::bits(tag);
                if bits & SUFFIX == 0 && at != reversed.len() {
                    return;
                }
                let suffix = &domain[domain.len() - at..];
                let text = rules::simple_text(suffix, bits);
                if !disabled.contains(text.as_str()) {
                    // Walked shortest first: the most specific rule is the one kept.
                    *found.slot(bits) = Some(Hit { list, text });
                }
            });
        }
        if self.complex.is_empty() {
            return;
        }
        let mut candidates = Vec::new();
        for rule in self
            .grams
            .candidates(domain.as_bytes(), &mut candidates)
            .iter()
            .map(|&index| &self.complex[index as usize])
        {
            if !rule.matches(domain, qtype, client) || disabled.contains(&rule.text) {
                continue;
            }
            let hit = || Hit {
                list,
                text: rule.text.to_string(),
            };
            if rule.cancels_rewrites {
                found.rewrites_lifted.get_or_insert_with(hit);
            } else if let Some(rewrite) = &rule.rewrite {
                found.rewrites.push((hit(), rewrite.clone()));
            } else {
                found.slot(rule.bits).get_or_insert_with(hit);
            }
        }
    }

    pub fn write(&self, out: &mut impl Write) -> std::io::Result<()> {
        let u32 = |out: &mut dyn Write, value: usize| out.write_all(&(value as u32).to_le_bytes());
        let text = |out: &mut dyn Write, text: &str| -> std::io::Result<()> {
            out.write_all(&(text.len() as u32).to_le_bytes())?;
            out.write_all(text.as_bytes())
        };
        out.write_all(MAGIC)?;
        out.write_all(&self.hash.to_le_bytes())?;
        u32(out, self.rules)?;
        u32(out, self.skipped)?;
        u32(out, self.warnings.len())?;
        for warning in &self.warnings {
            u32(out, warning.line as usize)?;
            text(out, &warning.text)?;
        }
        u32(out, self.complex.len())?;
        for rule in &self.complex {
            text(out, &rule.text)?;
        }
        u32(out, self.badfilter.len())?;
        for named in &self.badfilter {
            text(out, named)?;
        }
        match &self.names {
            Some(names) => {
                out.write_all(&[1])?;
                names.write(out)
            }
            None => out.write_all(&[0]),
        }
    }

    /// What [`Compiled::write`] wrote; the other rules are read again from their text.
    pub fn read(mut bytes: &[u8], allow_list: bool) -> Result<Compiled, String> {
        fn take<'a>(bytes: &mut &'a [u8], count: usize) -> Result<&'a [u8], String> {
            if bytes.len() < count {
                return Err("compiled list: truncated".into());
            }
            let (head, rest) = bytes.split_at(count);
            *bytes = rest;
            Ok(head)
        }
        let u32 = |bytes: &mut &[u8]| -> Result<usize, String> {
            Ok(u32::from_le_bytes(take(bytes, 4)?.try_into().expect("four bytes")) as usize)
        };
        let text = |bytes: &mut &[u8]| -> Result<String, String> {
            let length = u32(bytes)?;
            Ok(String::from_utf8_lossy(take(bytes, length)?).into_owned())
        };
        if take(&mut bytes, 4)? != MAGIC {
            return Err("compiled list: not one".into());
        }
        let hash = u64::from_le_bytes(take(&mut bytes, 8)?.try_into().expect("eight bytes"));
        let rules = u32(&mut bytes)?;
        let skipped = u32(&mut bytes)?;
        let mut warnings = Vec::new();
        for _ in 0..u32(&mut bytes)? {
            let line = u32(&mut bytes)? as u32;
            warnings.push(Warning {
                line,
                text: text(&mut bytes)?,
            });
        }
        let mut lines = String::new();
        for _ in 0..u32(&mut bytes)? {
            lines.push_str(&text(&mut bytes)?);
            lines.push('\n');
        }
        let mut badfilter = Vec::new();
        for _ in 0..u32(&mut bytes)? {
            badfilter.push(text(&mut bytes)?.into());
        }
        let names = match take(&mut bytes, 1)?[0] {
            0 => None,
            _ => Some(Names::read(&mut bytes)?),
        };
        let complex = rules::parse(lines.into_bytes(), allow_list).complex;
        Ok(Compiled {
            names,
            grams: Grams::new(&complex),
            complex,
            badfilter,
            rules,
            warnings,
            skipped,
            hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_reads_back_as_written() {
        let content = b"||ads.example^\n@@||ok.ads.example^\n/^track[0-9]+\\./\n||x.example^$dnstype=AAAA\n||y.example^$badfilter\n||bad.example^$csp=x\n";
        let compiled = Compiled::compile(content.to_vec(), false);
        let mut written = Vec::new();
        compiled.write(&mut written).unwrap();
        let read = Compiled::read(&written, false).unwrap();
        assert_eq!(
            (read.rules, read.skipped, read.hash),
            (compiled.rules, compiled.skipped, hash(content))
        );
        assert_eq!(read.warnings, compiled.warnings);
        assert_eq!(read.badfilter, compiled.badfilter);
        let client = Client {
            address: None,
            name: None,
        };
        for domain in [
            "a.ads.example",
            "ok.ads.example",
            "track12.example",
            "x.example",
        ] {
            let reversed: Vec<u8> = domain.bytes().rev().collect();
            let (mut before, mut after) = (Found::default(), Found::default());
            let name = Lookup {
                domain,
                reversed: &reversed,
                qtype: 28,
                client: &client,
            };
            compiled.lookup(0, &name, &HashSet::new(), &mut before);
            read.lookup(0, &name, &HashSet::new(), &mut after);
            assert_eq!(format!("{before:?}"), format!("{after:?}"), "{domain}");
        }
        assert!(Compiled::read(&written[..written.len() - 3], false).is_err());
    }
}
