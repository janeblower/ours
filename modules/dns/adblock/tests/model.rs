//! A compiled list against its rules tried one by one: `||name^` matches the name and its
//! subdomains, `|name^`, a plain name with a dot and an `/etc/hosts` name the name alone, the
//! other patterns as globs; exceptions and `$important` decide which of the four slots a match
//! goes to. In a slot the longest matching plain rule wins, then the first other rule.
//!
//! Plain rules are kept as 56-bit hashes, so the list may find a name no rule holds. Such an
//! answer passes only when a rule alone, compiled on its own, finds that name too. `fuzz/` runs
//! the same check over inputs a fuzzer finds.

use std::collections::HashSet;

use ours_mod_adblock::list::{Compiled, Found, Hit, Lookup};
use ours_mod_adblock::rules::Client;

/// Few letters, so that rules and names share suffixes.
const ALPHABET: [char; 5] = ['a', 'b', '.', '-', '*'];

struct Rule {
    line: String,
    allow: bool,
    important: bool,
    /// The name of a plain rule, and whether it covers subdomains.
    plain: Option<(String, bool)>,
    /// Otherwise: a glob, anchored at the start (`|`), at a label (`||`) or not.
    start: u8,
    body: String,
    end: bool,
}

/// [`ours_mod_adblock::rules::is_domain`] over the letters these rules have.
fn is_domain(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('.')
        && !text.ends_with('.')
        && !text.contains("..")
        && !text.contains('*')
}

/// `*` matches any run of bytes; `matched[at]`: whether `text[..at]` matches the pattern so far.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    let mut matched = vec![false; text.len() + 1];
    matched[0] = true;
    for &byte in pattern {
        let mut next = vec![false; text.len() + 1];
        for at in 0..=text.len() {
            next[at] = match byte {
                b'*' => matched[at] || at > 0 && next[at - 1],
                _ => at > 0 && matched[at - 1] && text[at - 1] == byte,
            };
        }
        matched = next;
    }
    matched[text.len()]
}

impl Rule {
    fn new(kind: u8, body: String, allow_list: bool) -> Option<Rule> {
        let (exception, important) = (kind & 1 != 0, kind & 2 != 0);
        let (start, end) = (kind / 4 % 3, kind & 16 != 0);
        if kind & 32 != 0 {
            let name = body.trim_end_matches('.');
            return is_domain(name).then(|| Rule {
                line: format!("0.0.0.0 {body}"),
                allow: allow_list,
                important: false,
                plain: Some((name.to_string(), false)),
                start: 1,
                body: name.to_string(),
                end: true,
            });
        }
        let line = format!(
            "{}{}{body}{}{}",
            if exception { "@@" } else { "" },
            ["", "|", "||"][usize::from(start)],
            if end { "^" } else { "" },
            if important { "$important" } else { "" },
        );
        if line.is_empty() {
            return None;
        }
        let plain = match (start, end) {
            (2, true) => is_domain(&body).then(|| (body.clone(), true)),
            (1, true) => is_domain(&body).then(|| (body.clone(), false)),
            (0, false) => (is_domain(&body) && body.contains('.')).then(|| (body.clone(), false)),
            _ => None,
        };
        Some(Rule {
            line,
            allow: exception || allow_list,
            important,
            plain,
            start,
            body,
            end,
        })
    }

    /// How long the name this plain rule matches by is, and whether it is a suffix rule.
    fn plain_match(&self, domain: &str) -> Option<(usize, bool)> {
        let (name, suffix) = self.plain.as_ref()?;
        let hit = domain == name
            || *suffix
                && domain
                    .strip_suffix(name.as_str())
                    .is_some_and(|rest| rest.ends_with('.'));
        hit.then_some((name.len(), *suffix))
    }

    fn glob_matches(&self, domain: &str) -> bool {
        let pattern = format!(
            "{}{}{}",
            if self.start == 0 { "*" } else { "" },
            self.body,
            if self.end { "" } else { "*" }
        );
        let starts = match self.start {
            2 => std::iter::once(0)
                .chain(domain.match_indices('.').map(|(at, _)| at + 1))
                .collect(),
            _ => vec![0],
        };
        starts
            .into_iter()
            .any(|from| glob(pattern.as_bytes(), &domain.as_bytes()[from..]))
    }

    /// The text a plain rule's hit reads as.
    fn plain_text(&self) -> String {
        let (name, suffix) = self.plain.as_ref().expect("a plain rule");
        format!(
            "{}{}{name}^{}",
            if self.allow { "@@" } else { "" },
            if *suffix { "||" } else { "|" },
            if self.important { "$important" } else { "" },
        )
    }
}

fn find(list: &Compiled, domain: &str) -> Found {
    let client = Client {
        address: None,
        name: None,
    };
    let reversed: Vec<u8> = domain.bytes().rev().collect();
    let name = Lookup {
        domain,
        reversed: &reversed,
        qtype: 1,
        client: &client,
    };
    let mut found = Found::default();
    list.lookup(0, &name, &HashSet::new(), &mut found);
    found
}

fn slots(found: &Found) -> [Option<&str>; 4] {
    [
        &found.important_allow,
        &found.important_block,
        &found.allow,
        &found.block,
    ]
    .map(|hit| hit.as_ref().map(|hit: &Hit| hit.text.as_str()))
}

/// What the rules say for each slot of [`slots`].
fn expected(rules: &[Rule], domain: &str) -> [Option<String>; 4] {
    [(true, true), (false, true), (true, false), (false, false)].map(|(allow, important)| {
        let in_slot = || {
            rules
                .iter()
                .filter(move |rule| rule.allow == allow && rule.important == important)
        };
        in_slot()
            .filter_map(|rule| rule.plain_match(domain).map(|key| (key, rule)))
            .max_by_key(|(key, _)| *key)
            .map(|(_, rule)| rule.plain_text())
            .or_else(|| {
                in_slot()
                    .find(|rule| rule.plain.is_none() && rule.glob_matches(domain))
                    .map(|rule| rule.line.clone())
            })
    })
}

/// Whether `text`, a plain rule's hit for a suffix of `domain`, is a rule whose name only hashes
/// the same as that suffix: a rule compiled alone finds it.
fn collides(rules: &[Rule], domain: &str, text: &str, allow_list: bool) -> bool {
    let suffixes =
        std::iter::once(domain).chain(domain.match_indices('.').map(|(at, _)| &domain[at + 1..]));
    suffixes.into_iter().any(|suffix| {
        rules.iter().any(|rule| {
            rule.plain.as_ref().is_some_and(|(name, _)| name != suffix)
                && slots(&find(
                    &Compiled::compile(rule.line.clone().into_bytes(), allow_list),
                    suffix,
                ))
                .contains(&Some(text))
        })
    })
}

/// The first byte picks block list or allow list; the rest is tokens split at `0xff`, each a
/// kind byte and letters: a rule, or a name to look up.
pub fn check(input: &[u8]) {
    let Some((&flags, rest)) = input.split_first() else {
        return;
    };
    let allow_list = flags & 1 != 0;
    let (mut rules, mut names) = (Vec::new(), Vec::new());
    for token in rest.split(|&byte| byte == 0xff).take(64) {
        let Some((&kind, letters)) = token.split_first() else {
            continue;
        };
        let text: String = letters
            .iter()
            .take(16)
            .map(|&byte| ALPHABET[usize::from(byte) % ALPHABET.len()])
            .collect();
        match kind % 4 {
            3 => names.push(text.replace('*', "")),
            _ => rules.extend(Rule::new(kind / 4, text, allow_list)),
        }
    }
    for rule in &rules {
        for name in [rule.body.replace('*', ""), rule.body.replace('*', "a.b")] {
            for affix in ["", "a.", "b", "-"] {
                names.push(format!("{affix}{name}"));
            }
            names.push(format!("{name}.a"));
            names.push(format!("{name}b"));
        }
    }

    let content: String = rules
        .iter()
        .map(|rule| format!("{}\n", rule.line))
        .collect();
    let list = Compiled::compile(content.into_bytes(), allow_list);
    for name in &names {
        let found = find(&list, name);
        let got = slots(&found);
        let want = expected(&rules, name);
        for (got, want) in got.iter().zip(&want) {
            if *got == want.as_deref() {
                continue;
            }
            if let Some(got) = got
                && collides(&rules, name, got, allow_list)
            {
                return;
            }
            let lines: Vec<&str> = rules.iter().map(|rule| rule.line.as_str()).collect();
            panic!("{name:?}: {got:?}, the rules say {want:?}; allow list {allow_list}, {lines:?}");
        }
    }
}

#[test]
fn lists_agree_with_their_rules() {
    // xorshift64*: reproducible without a dependency.
    let mut state = 0x5eed_0adb_10c4_5eedu64;
    let mut next = || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    for _ in 0..1_500 {
        let length = next() % 96;
        let input: Vec<u8> = (0..length)
            .map(|_| match next() % 8 {
                0 => 0xff,
                _ => next() as u8,
            })
            .collect();
        check(&input);
    }
}
