//! The domain matchers against their rules tried one by one, as sing documents them: a domain
//! matches itself; a suffix matches itself and its subdomains, or only names ending in it when
//! it starts with a dot; AdGuard rules (`||`, `|`, `^`) as `rule-set convert` leaves them, without
//! `*`, whose lookups give up past a depth. Every matcher is also written and read back.
//! `fuzz/` runs the same check over inputs a fuzzer finds.

use ours_srs::{AdGuardMatcher, Matcher};

/// Few letters, so that rules and names share suffixes; `é` takes the path of other names.
const ALPHABET: [char; 4] = ['a', 'b', '.', 'é'];

struct AdGuard {
    /// 0 for none, 1 for `|`, 2 for `||`.
    start: u8,
    end: bool,
    body: String,
}

impl AdGuard {
    fn text(&self) -> String {
        let start = ["", "|", "||"][usize::from(self.start)];
        format!("{start}{}{}", self.body, if self.end { "^" } else { "" })
    }

    fn matches(&self, domain: &str) -> bool {
        let body = match self.end {
            true => &self.body[..],
            // Without `^` the rule may go on inside a label, a dot at its end or not.
            false => self.body.strip_suffix('.').unwrap_or(&self.body),
        };
        match (self.start, self.end) {
            (0, true) => domain.ends_with(body),
            (0, false) => domain.contains(body),
            (1, true) => domain == body,
            (1, false) => domain.starts_with(body),
            (_, true) => suffix_matches(domain, body),
            (_, false) => std::iter::once(0)
                .chain(domain.match_indices('.').map(|(at, _)| at + 1))
                .any(|from| domain[from..].starts_with(body)),
        }
    }
}

fn suffix_matches(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|rest| rest.ends_with('.'))
}

fn domain_matches(domains: &[String], suffixes: &[String], domain: &str) -> bool {
    domains.iter().any(|exact| exact == domain)
        || suffixes.iter().any(|suffix| match suffix.starts_with('.') {
            true => domain.ends_with(suffix.as_str()),
            false => suffix_matches(domain, suffix),
        })
}

/// The first byte picks the layout; the rest is tokens split at `0xff`, each a kind byte and
/// letters: a domain, a suffix, an AdGuard rule or a name to look up.
pub fn check(input: &[u8]) {
    let Some((&flags, rest)) = input.split_first() else {
        return;
    };
    let legacy = flags & 1 != 0;
    let (mut domains, mut suffixes, mut adguard, mut names) = (vec![], vec![], vec![], vec![]);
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
            0 => domains.push(text),
            1 => suffixes.push(text),
            2 => adguard.push(AdGuard {
                start: kind / 4 % 3,
                end: kind / 16 % 2 == 1,
                body: text,
            }),
            _ => names.push(text),
        }
    }
    let texts: Vec<String> = domains
        .iter()
        .chain(&suffixes)
        .chain(adguard.iter().map(|rule| &rule.body))
        .cloned()
        .collect();
    for text in texts {
        let trimmed = text.trim_start_matches('.').to_string();
        for affix in ["", ".", "a.", "a", "é."] {
            names.push(format!("{affix}{text}"));
            names.push(format!("{text}{affix}"));
        }
        names.push(trimmed);
    }

    let matcher = Matcher::with_layout(&domains, &suffixes, legacy);
    let mut written = Vec::new();
    matcher.write(&mut written).unwrap();
    let read = Matcher::read(&mut &written[..]).expect("what was written reads");
    let rules: Vec<String> = adguard.iter().map(AdGuard::text).collect();
    let adguard_matcher = AdGuardMatcher::new(&rules);
    written.clear();
    adguard_matcher.write(&mut written).unwrap();
    let adguard_read = AdGuardMatcher::read(&mut &written[..]).expect("what was written reads");
    for name in &names {
        let want = domain_matches(&domains, &suffixes, name);
        assert_eq!(
            matcher.matches(name),
            want,
            "{name:?}: domains {domains:?}, suffixes {suffixes:?}, legacy {legacy}"
        );
        assert_eq!(read.matches(name), want, "{name:?} read back");
        // The walk takes a rule without `^` for done once the name is: an empty one, which no
        // query has, matches them all.
        if name.is_empty() {
            continue;
        }
        let want = adguard.iter().any(|rule| rule.matches(name));
        assert_eq!(adguard_matcher.matches(name), want, "{name:?}: {rules:?}");
        assert_eq!(adguard_read.matches(name), want, "{name:?} read back");
    }
}

#[test]
fn matchers_agree_with_their_rules() {
    // xorshift64*: reproducible without a dependency.
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    for _ in 0..3_000 {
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
