//! Filter lists as AdGuard Home reads them: AdGuard DNS rules (`||example.org^`, `@@`,
//! `$important`, `$client`, `$dnstype`, `$dnsrewrite`, `$badfilter`, `/regex/`), `/etc/hosts`
//! lines, plain domains, and binary rule-sets (`.srs`).
//!
//! Rules that only name a domain, or it and its subdomains, are most of every list: they become
//! keys, the domain reversed and a tag saying how it matches, kept as hashes ([`crate::names`]).
//! The rest are kept as rules and tried one by one.

use std::net::IpAddr;

use ours_dns_types::message::{
    RCODE_NAME_ERROR, RCODE_REFUSED, RCODE_SERVER_FAILURE, RCODE_SUCCESS, TYPE_A, TYPE_AAAA,
    TYPE_CNAME,
};

/// Tag bits: the key matches subdomains too; the rule is an exception; it is `$important`.
pub const SUFFIX: u8 = 1;
pub const ALLOW: u8 = 2;
pub const IMPORTANT: u8 = 4;

/// The tag stored after a key: never zero, below `crate::names::TAG_LIMIT`.
pub fn tag(bits: u8) -> u8 {
    bits + 1
}

pub fn bits(tag: u8) -> u8 {
    tag - 1
}

/// Host names `/etc/hosts` files map that are no rules.
const HOSTS_IGNORED: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
];

/// How many warnings a list keeps; the rest are only counted.
const WARNINGS: usize = 50;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    pub line: u32,
    pub text: String,
}

impl Warning {
    /// What is wrong as a code, and the modifier it is about. Told from the text, which is all
    /// a compiled list on disk keeps of a warning.
    pub fn problem(&self) -> (&'static str, Option<&str>) {
        if let Some(rest) = self.text.strip_prefix("modifier ") {
            (
                "modifier",
                Some(rest.strip_suffix(NOT_FOR_DNS).unwrap_or(rest)),
            )
        } else if self.text.starts_with('$') {
            ("value", self.text.split([':', ' ']).next())
        } else if self.text.starts_with("bad regular expression") {
            ("regex", None)
        } else {
            ("syntax", None)
        }
    }
}

/// How the warning of an unknown modifier ends, after its name.
const NOT_FOR_DNS: &str = " is not for DNS, rule skipped";

/// A list read: trie keys, the other rules, what `$badfilter` disables, and what was skipped.
#[derive(Default)]
pub struct Parsed {
    /// Each key followed by its tag, one after another: no allocation per rule.
    pub keys: Vec<u8>,
    pub complex: Vec<Rule>,
    pub badfilter: Vec<Box<str>>,
    pub warnings: Vec<Warning>,
    /// Lines skipped with a warning, the kept ones included.
    pub skipped: usize,
}

/// Appends the key of a trie rule: the domain reversed, then its tag.
fn push_key(keys: &mut Vec<u8>, domain: &str, bits: u8) {
    keys.extend(domain.bytes().rev());
    keys.push(tag(bits));
}

impl Parsed {
    /// The keys one by one, each with its tag: they end at the first byte below the tag limit.
    pub fn split_keys(&self) -> impl Iterator<Item = &[u8]> {
        self.keys
            .split_inclusive(|byte| *byte < crate::names::TAG_LIMIT)
    }
}

/// The text a trie rule reads as, and the key `$badfilter` names it by.
pub fn simple_text(domain: &str, bits: u8) -> String {
    let mut text = String::with_capacity(domain.len() + 16);
    if bits & ALLOW != 0 {
        text.push_str("@@");
    }
    text.push_str(if bits & SUFFIX != 0 { "||" } else { "|" });
    text.push_str(domain);
    text.push('^');
    if bits & IMPORTANT != 0 {
        text.push_str("$important");
    }
    text
}

#[derive(Debug)]
pub enum Pattern {
    /// `*` wildcards between literal parts; `start` is 0 for none, 1 for `|`, 2 for `||`.
    Glob {
        start: u8,
        parts: Vec<Box<str>>,
        end: bool,
    },
    Regex(regex::Regex),
}

/// A `$client` value: an address, a network, or a client's name; `~` excludes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientRef {
    Address(IpAddr),
    Network(IpAddr, u8),
    Name(Box<str>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Rewrite {
    /// An answer with this code and no records.
    Rcode(u16),
    Address(IpAddr),
    Cname(Box<str>),
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Rewrite>() == 24);

#[derive(Debug)]
pub struct Rule {
    pub text: Box<str>,
    pub pattern: Pattern,
    /// [`ALLOW`] and [`IMPORTANT`].
    pub bits: u8,
    pub clients: Vec<(bool, ClientRef)>,
    /// Query types, and whether they are the ones excluded.
    pub types: Option<(bool, Vec<u16>)>,
    pub rewrite: Option<Rewrite>,
    /// An exception with `$dnsrewrite`: it lifts rewrites only.
    pub cancels_rewrites: bool,
}

/// Who asks, as `$client` and per-client settings see it.
pub struct Client<'a> {
    pub address: Option<IpAddr>,
    pub name: Option<&'a str>,
}

impl Rule {
    pub fn matches(&self, domain: &str, qtype: u16, client: &Client<'_>) -> bool {
        if let Some((excluded, types)) = &self.types
            && types.contains(&qtype) == *excluded
        {
            return false;
        }
        if !self.clients.is_empty() && !client_matches(&self.clients, client) {
            return false;
        }
        match &self.pattern {
            Pattern::Regex(regex) => regex.is_match(domain),
            Pattern::Glob { start, parts, end } => glob(domain, *start, parts, *end),
        }
    }
}

fn client_matches(refs: &[(bool, ClientRef)], client: &Client<'_>) -> bool {
    let hit = |reference: &ClientRef| match reference {
        ClientRef::Address(address) => client.address == Some(*address),
        ClientRef::Network(base, bits) => client
            .address
            .is_some_and(|address| in_network(address, *base, *bits)),
        ClientRef::Name(name) => client.name == Some(&**name),
    };
    let mut included = None;
    for (excluded, reference) in refs {
        if *excluded {
            if hit(reference) {
                return false;
            }
        } else {
            included = Some(included.unwrap_or(false) || hit(reference));
        }
    }
    included.unwrap_or(true)
}

pub fn in_network(address: IpAddr, base: IpAddr, bits: u8) -> bool {
    match (address.to_canonical(), base) {
        (IpAddr::V4(address), IpAddr::V4(base)) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(bits.min(32)))
                .unwrap_or(0);
            u32::from(address) & mask == u32::from(base) & mask
        }
        (IpAddr::V6(address), IpAddr::V6(base)) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(bits.min(128)))
                .unwrap_or(0);
            u128::from(address) & mask == u128::from(base) & mask
        }
        _ => false,
    }
}

/// Whether `domain` matches the parts from one of the places `start` allows, to its end when
/// `end` says so.
fn glob(domain: &str, start: u8, parts: &[Box<str>], end: bool) -> bool {
    match start {
        1 => wildcard(domain.as_bytes(), parts, true, end),
        2 => {
            let bytes = domain.as_bytes();
            std::iter::once(0)
                .chain(
                    bytes
                        .iter()
                        .enumerate()
                        .filter(|(_, byte)| **byte == b'.')
                        .map(|(at, _)| at + 1),
                )
                .any(|from| wildcard(&bytes[from..], parts, true, end))
        }
        _ => wildcard(domain.as_bytes(), parts, false, end),
    }
}

/// Literal `parts` in order, anything between them; the first at the start when `anchored`,
/// the last at the end when `end`.
fn wildcard(text: &[u8], parts: &[Box<str>], anchored: bool, end: bool) -> bool {
    let Some((first, rest)) = parts.split_first() else {
        return true;
    };
    let first = first.as_bytes();
    if rest.is_empty() {
        return match (anchored, end) {
            (true, true) => text == first,
            (true, false) => text.starts_with(first),
            (false, true) => text.ends_with(first),
            (false, false) => find(text, first).is_some(),
        };
    }
    let mut at = if anchored {
        if !text.starts_with(first) {
            return false;
        }
        first.len()
    } else {
        match find(text, first) {
            Some(found) => found + first.len(),
            None => return false,
        }
    };
    let (last, middle) = rest.split_last().expect("not empty");
    for part in middle {
        match find(&text[at..], part.as_bytes()) {
            Some(found) => at += found + part.len(),
            None => return false,
        }
    }
    let last = last.as_bytes();
    if end {
        text.len() >= at + last.len() && text.ends_with(last)
    } else {
        find(&text[at..], last).is_some()
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// A host name as rules write it: letters, digits, `-`, `_`, dots between labels.
pub fn is_domain(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('.')
        && !text.ends_with('.')
        && !text.contains("..")
        && text.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
}

/// `text` in lower case, its labels beyond ASCII in punycode, as DNS asks for them.
fn ascii(text: &str) -> String {
    if text.is_ascii() {
        return text.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(text.len());
    for piece in text.to_lowercase().split_inclusive(['.', '*', '^', '|']) {
        let (label, end) = piece.split_at(piece.trim_end_matches(['.', '*', '^', '|']).len());
        // A label is 63 bytes at most; encoding takes the square of its length. Text that is no
        // label stays as it is written, for the warning about it.
        let foreign =
            |c: char| c.is_whitespace() || c.is_ascii_punctuation() && !matches!(c, '-' | '_');
        if label.is_ascii() || label.contains(foreign) || label.chars().count() > 63 {
            out.push_str(label);
        } else {
            out.push_str("xn--");
            punycode(label, &mut out);
        }
        out.push_str(end);
    }
    out
}

/// Appends `label` encoded as RFC 3492, section 6.3 has it.
fn punycode(label: &str, out: &mut String) {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    let digit = |value: u32| char::from(b"abcdefghijklmnopqrstuvwxyz0123456789"[value as usize]);
    let codes = || label.chars().map(u32::from);
    out.extend(label.chars().filter(char::is_ascii));
    let basic = codes().filter(|code| *code < 128).count() as u32;
    if basic > 0 {
        out.push('-');
    }
    let (mut handled, mut n, mut delta, mut bias) = (basic, 128, 0, 72);
    while let Some(next) = codes().filter(|code| *code >= n).min() {
        delta += (next - n) * (handled + 1);
        n = next;
        for code in codes() {
            if code < n {
                delta += 1;
            }
            if code != n {
                continue;
            }
            let (mut q, mut k) = (delta, BASE);
            loop {
                let t = k.saturating_sub(bias).clamp(TMIN, TMAX);
                if q < t {
                    break;
                }
                out.push(digit(t + (q - t) % (BASE - t)));
                q = (q - t) / (BASE - t);
                k += BASE;
            }
            out.push(digit(q));
            delta /= if handled == basic { 700 } else { 2 };
            delta += delta / (handled + 1);
            k = 0;
            while delta > (BASE - TMIN) * TMAX / 2 {
                delta /= BASE - TMIN;
                k += BASE;
            }
            bias = k + (BASE - TMIN + 1) * delta / (delta + 38);
            delta = 0;
            handled += 1;
        }
        delta += 1;
        n += 1;
    }
}

/// The name rules are matched with: `text` itself, or the host of a URL; an address stays one.
pub fn host(text: &str) -> Option<String> {
    let text = text.trim();
    let rest = match text.split_once("://") {
        Some((scheme, rest)) if !scheme.contains(['/', '?', '#']) => rest,
        _ => text,
    };
    let rest = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let rest = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
    let address = |text: &str| text.trim_matches(['[', ']']).parse::<IpAddr>().ok();
    let rest = match rest.rsplit_once(':') {
        Some((host, port))
            if address(rest).is_none() && port.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            host
        }
        _ => rest,
    };
    if let Some(address) = address(rest) {
        return Some(address.to_string());
    }
    let name = ascii(rest.trim_end_matches('.'));
    is_domain(&name).then_some(name)
}

/// What is wrong with `text` as a rule of the section, and whether it is none at all, such as
/// a comment.
pub fn examine(text: &str) -> (Option<Warning>, bool) {
    let refused = |text: &str| Warning {
        line: 1,
        text: text.into(),
    };
    if text.trim().contains(['\n', '\r']) {
        return (Some(refused("a rule is one line")), false);
    }
    let mut parsed = Parsed::default();
    parsed.line(1, text, false);
    let warning = match parsed.warnings.pop() {
        None if parsed.skipped > 0 => Some(refused("a cosmetic rule is not for DNS")),
        warning => warning,
    };
    let comment = warning.is_none()
        && parsed.keys.is_empty()
        && parsed.complex.is_empty()
        && parsed.badfilter.is_empty();
    (warning, comment)
}

/// Reads a list, whichever format it is in. The keys of a text list take the place of its text.
pub fn parse(mut content: Vec<u8>, allow_list: bool) -> Parsed {
    let mut parsed = Parsed::default();
    if content.starts_with(b"SRS") {
        match srs(&content) {
            Ok(lines) => {
                for (index, line) in lines.iter().enumerate() {
                    parsed.line(index as u32 + 1, line, allow_list);
                }
            }
            Err(error) => parsed.warn(0, format!("binary rule-set: {error}")),
        }
        return parsed;
    }
    // A line's keys are no longer than the line and its newline, so they are written over it.
    // Keys that would not fit are kept aside in `parsed.keys`; their order does not matter.
    let (mut start, mut written, mut number) = (0, 0, 0);
    while start < content.len() {
        let end = content[start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(content.len(), |at| start + at);
        number += 1;
        let before = parsed.keys.len();
        parsed.line(
            number,
            &String::from_utf8_lossy(&content[start..end]),
            allow_list,
        );
        let keys = &parsed.keys[before..];
        if written + keys.len() <= (end + 1).min(content.len()) {
            content[written..written + keys.len()].copy_from_slice(keys);
            written += keys.len();
            parsed.keys.truncate(before);
        }
        start = end + 1;
    }
    content.truncate(written);
    content.extend_from_slice(&parsed.keys);
    content.shrink_to_fit();
    parsed.keys = content;
    parsed
}

/// A binary rule-set as rule lines: its domains, suffixes and AdGuard rules. Other items cannot
/// apply to a DNS query's name and are left out with the rule they are in.
fn srs(content: &[u8]) -> Result<Vec<String>, String> {
    let rule_set = ours_srs::read(content)?;
    let mut lines = Vec::new();
    let mut stack: Vec<ours_srs::Rule> = rule_set.rules;
    while let Some(rule) = stack.pop() {
        match rule {
            ours_srs::Rule::Logical(logical) => stack.extend(logical.rules),
            ours_srs::Rule::Default(rule) => {
                if let Some(domain) = &rule.domain {
                    let (domains, suffixes) = domain.dump();
                    lines.extend(domains.into_iter().map(|domain| format!("|{domain}^")));
                    lines.extend(
                        suffixes
                            .into_iter()
                            .map(|suffix| format!("||{}^", suffix.trim_start_matches('.'))),
                    );
                }
                if let Some(adguard) = &rule.adguard_domain {
                    lines.extend(adguard.dump());
                }
                lines.extend(
                    rule.domain_keyword
                        .iter()
                        .map(|keyword| format!("*{keyword}*")),
                );
                lines.extend(rule.domain_regex.iter().map(|regex| format!("/{regex}/")));
            }
        }
    }
    Ok(lines)
}

impl Parsed {
    fn warn(&mut self, line: u32, text: String) {
        self.skipped += 1;
        if self.warnings.len() < WARNINGS {
            self.warnings.push(Warning { line, text });
        }
    }

    fn line(&mut self, number: u32, line: &str, allow_list: bool) {
        let text = line.trim();
        if text.is_empty()
            || text.starts_with('!')
            || text.starts_with('#')
            || text.starts_with('[')
        {
            return;
        }
        // Cosmetic rules of browser lists hide page elements: nothing to do with DNS.
        if ["##", "#@#", "#?#", "#$#", "#%#", "$$", "$@$"]
            .iter()
            .any(|marker| text.contains(marker))
        {
            self.skipped += 1;
            return;
        }
        if let Err(error) = self
            .hosts(text, allow_list)
            .unwrap_or_else(|| self.adguard(text, allow_list))
        {
            self.warn(number, error);
        }
    }

    /// An `/etc/hosts` line, if `text` is one: each name answered with the address, exactly; an
    /// unspecified or loopback address blocks it.
    fn hosts(&mut self, text: &str, allow_list: bool) -> Option<Result<(), String>> {
        let text = text.split('#').next().unwrap_or_default();
        let mut words = text.split_whitespace();
        let address: IpAddr = words.next()?.parse().ok()?;
        let block = address.is_unspecified() || address.is_loopback();
        for name in words {
            let name = ascii(name.trim_end_matches('.'));
            if HOSTS_IGNORED.contains(&name.as_str()) {
                continue;
            }
            if !is_domain(&name) {
                return Some(Err(format!("`{name}` is not a host name")));
            }
            if allow_list {
                push_key(&mut self.keys, &name, ALLOW);
            } else if block {
                push_key(&mut self.keys, &name, 0);
            } else {
                self.complex.push(Rule {
                    text: format!("{address} {name}").into(),
                    pattern: Pattern::Glob {
                        start: 1,
                        parts: vec![name.into()],
                        end: true,
                    },
                    bits: 0,
                    clients: Vec::new(),
                    types: Some((
                        false,
                        vec![if address.is_ipv4() { TYPE_A } else { TYPE_AAAA }],
                    )),
                    rewrite: Some(Rewrite::Address(address)),
                    cancels_rewrites: false,
                });
            }
        }
        Some(Ok(()))
    }

    fn adguard(&mut self, text: &str, allow_list: bool) -> Result<(), String> {
        let (exception, body) = match text.strip_prefix("@@") {
            Some(body) => (true, body),
            None => (false, text),
        };
        let (pattern, modifiers) = split_modifiers(body);
        let mut bits = if exception || allow_list { ALLOW } else { 0 };
        let mut badfilter = false;
        let mut clients = Vec::new();
        let mut types = None;
        let mut rewrite = None;
        let mut has_rewrite = false;
        let mut kept = Vec::new();
        for modifier in modifiers.as_deref().map(split_list).unwrap_or_default() {
            let (name, value) = match modifier.split_once('=') {
                Some((name, value)) => (name.trim(), Some(value.trim())),
                None => (modifier.trim(), None),
            };
            match (name, value) {
                ("important", None) => bits |= IMPORTANT,
                ("badfilter", None) => {
                    badfilter = true;
                    continue;
                }
                ("client" | "dnstype", None | Some("")) => {
                    return Err(format!("${name} needs a value"));
                }
                ("client", Some(value)) => clients = client_refs(value)?,
                ("dnstype", Some(value)) => types = Some(dns_types(value)?),
                ("dnsrewrite", value) => {
                    has_rewrite = true;
                    rewrite = match value {
                        Some(value) if !value.is_empty() => Some(dns_rewrite(value)?),
                        _ if exception => None,
                        _ => return Err("$dnsrewrite needs a value".into()),
                    };
                }
                (name, _) => return Err(format!("modifier ${name}{NOT_FOR_DNS}")),
            }
            kept.push(modifier);
        }
        let pattern = if pattern.starts_with('/') {
            pattern.to_string()
        } else {
            ascii(pattern)
        };
        let simple = simple(&pattern);
        let plain = clients.is_empty() && types.is_none() && !has_rewrite;
        if badfilter {
            let named = match (simple, plain) {
                (Some((domain, suffix)), true) => {
                    simple_text(domain, bits | if suffix { SUFFIX } else { 0 })
                }
                _ => rebuild(exception, &pattern, &kept),
            };
            self.badfilter.push(named.into());
            return Ok(());
        }
        if let (Some((domain, suffix)), true) = (simple, plain) {
            push_key(
                &mut self.keys,
                domain,
                bits | if suffix { SUFFIX } else { 0 },
            );
            return Ok(());
        }
        self.complex.push(Rule {
            text: rebuild(exception, &pattern, &kept).into(),
            pattern: complex(&pattern)?,
            bits,
            clients,
            types,
            cancels_rewrites: exception && has_rewrite,
            rewrite: if exception { None } else { rewrite },
        });
        Ok(())
    }
}

/// The rule written back the one way it is compared with `$badfilter`.
fn rebuild(exception: bool, pattern: &str, modifiers: &[String]) -> String {
    let mut text = String::new();
    if exception {
        text.push_str("@@");
    }
    text.push_str(pattern);
    if !modifiers.is_empty() {
        text.push('$');
        text.push_str(&modifiers.join(","));
    }
    text
}

/// The pattern and the modifiers after its last `$`; a regular expression may hold `$` itself.
fn split_modifiers(body: &str) -> (&str, Option<String>) {
    if body.starts_with('/')
        && let Some(close) = body.rfind('/').filter(|&close| close > 0)
    {
        let after = &body[close + 1..];
        if after.is_empty() {
            return (body, None);
        }
        if let Some(modifiers) = after.strip_prefix('$') {
            return (&body[..=close], Some(modifiers.to_string()));
        }
    }
    match body.rfind('$') {
        Some(at)
            if body[at + 1..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '~') =>
        {
            (&body[..at], Some(body[at + 1..].to_string()))
        }
        _ => (body, None),
    }
}

/// Splits on commas outside quotes; `\` escapes the next character.
fn split_list(text: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                current.push(c);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '\'' | '"' if quote.is_none() => {
                quote = Some(c);
                current.push(c);
            }
            c if Some(c) == quote => {
                quote = None;
                current.push(c);
            }
            ',' if quote.is_none() => items.push(std::mem::take(&mut current)),
            c => current.push(c),
        }
    }
    items.push(current);
    items
        .into_iter()
        .filter(|item| !item.trim().is_empty())
        .collect()
}

/// `||domain^` matches it and its subdomains, `|domain^` and a plain domain it alone.
fn simple(pattern: &str) -> Option<(&str, bool)> {
    fn end(rest: &str) -> Option<&str> {
        strip_end(rest)
    }
    if let Some(rest) = pattern.strip_prefix("||") {
        return end(rest)
            .filter(|domain| is_domain(domain))
            .map(|domain| (domain, true));
    }
    if let Some(rest) = pattern.strip_prefix('|') {
        return end(rest)
            .filter(|domain| is_domain(domain))
            .map(|domain| (domain, false));
    }
    let domain = end(pattern).unwrap_or(pattern);
    // `example.org^` without a start anchor matches `myexample.org` as well.
    (domain.len() == pattern.len() && is_domain(domain) && domain.contains('.'))
        .then_some((domain, false))
}

/// The pattern without the end of the name it says: `^`, `|`, or both.
fn strip_end(pattern: &str) -> Option<&str> {
    pattern
        .strip_suffix("^|")
        .or_else(|| pattern.strip_suffix('^'))
        .or_else(|| pattern.strip_suffix('|'))
}

fn complex(pattern: &str) -> Result<Pattern, String> {
    if pattern.len() > 2 && pattern.starts_with('/') && pattern.ends_with('/') {
        let inner = &pattern[1..pattern.len() - 1];
        return regex::RegexBuilder::new(inner)
            .case_insensitive(true)
            .size_limit(1 << 16)
            .build()
            .map(Pattern::Regex)
            .map_err(|error| format!("bad regular expression: {error}"));
    }
    let (start, rest) = match pattern.strip_prefix("||") {
        Some(rest) => (2, rest),
        None => match pattern.strip_prefix('|') {
            Some(rest) => (1, rest),
            None => (0, pattern),
        },
    };
    let (end, rest) = match strip_end(rest) {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    if rest.contains(|c: char| c.is_whitespace() || "^|/:?&=".contains(c)) {
        return Err(format!("`{pattern}` is not a host name pattern"));
    }
    let parts = rest.split('*').map(Box::from).collect();
    Ok(Pattern::Glob { start, parts, end })
}

fn client_refs(value: &str) -> Result<Vec<(bool, ClientRef)>, String> {
    let mut refs = Vec::new();
    for item in value.split('|') {
        let (excluded, item) = match item.strip_prefix('~') {
            Some(item) => (true, item),
            None => (false, item),
        };
        let item = item.trim();
        let unquoted = item
            .strip_prefix(['\'', '"'])
            .and_then(|item| item.strip_suffix(['\'', '"']));
        let reference = match unquoted {
            Some(name) => ClientRef::Name(name.replace('\\', "").into()),
            None => match item.split_once('/') {
                Some((base, bits)) => ClientRef::Network(
                    base.parse()
                        .map_err(|_| format!("$client: bad network `{item}`"))?,
                    bits.parse()
                        .map_err(|_| format!("$client: bad network `{item}`"))?,
                ),
                None => match item.parse() {
                    Ok(address) => ClientRef::Address(address),
                    Err(_) => ClientRef::Name(item.replace('\\', "").into()),
                },
            },
        };
        refs.push((excluded, reference));
    }
    Ok(refs)
}

pub fn type_code(name: &str) -> Option<u16> {
    Some(match name.to_ascii_uppercase().as_str() {
        "A" => TYPE_A,
        "AAAA" => TYPE_AAAA,
        "CNAME" => TYPE_CNAME,
        "NS" => 2,
        "SOA" => 6,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "SRV" => 33,
        "SVCB" => 64,
        "HTTPS" => 65,
        "ANY" => 255,
        other => other
            .strip_prefix("TYPE")
            .and_then(|code| code.parse().ok())?,
    })
}

fn dns_types(value: &str) -> Result<(bool, Vec<u16>), String> {
    let mut excluded = None;
    let mut types = Vec::new();
    for item in value.split('|') {
        let (negated, name) = match item.strip_prefix('~') {
            Some(name) => (true, name),
            None => (false, item),
        };
        if excluded.is_some_and(|excluded| excluded != negated) {
            return Err("$dnstype: types are either all excluded or all included".into());
        }
        excluded = Some(negated);
        types.push(type_code(name).ok_or_else(|| format!("$dnstype: unknown type `{name}`"))?);
    }
    Ok((excluded.unwrap_or(false), types))
}

fn dns_rewrite(value: &str) -> Result<Rewrite, String> {
    let rcode = |name: &str| match name {
        "NOERROR" => Some(RCODE_SUCCESS),
        "NXDOMAIN" => Some(RCODE_NAME_ERROR),
        "REFUSED" => Some(RCODE_REFUSED),
        "SERVFAIL" => Some(RCODE_SERVER_FAILURE),
        _ => None,
    };
    let record = |rtype: &str, data: &str| -> Result<Rewrite, String> {
        match rtype.to_ascii_uppercase().as_str() {
            "A" | "AAAA" => data
                .parse()
                .map(Rewrite::Address)
                .map_err(|_| format!("$dnsrewrite: bad address `{data}`")),
            "CNAME" if is_domain(&data.to_ascii_lowercase()) => {
                Ok(Rewrite::Cname(data.to_ascii_lowercase().into()))
            }
            other => Err(format!(
                "$dnsrewrite: records of type {other} are not supported"
            )),
        }
    };
    let fields: Vec<&str> = value.split(';').collect();
    match fields.as_slice() {
        [only] => match rcode(only) {
            Some(code) => Ok(Rewrite::Rcode(code)),
            None => match only.parse::<IpAddr>() {
                Ok(address) => Ok(Rewrite::Address(address)),
                Err(_) => record("CNAME", only),
            },
        },
        [code, "", ""] => rcode(code)
            .map(Rewrite::Rcode)
            .ok_or_else(|| format!("$dnsrewrite: unknown code `{code}`")),
        [code, rtype, data] => match rcode(code) {
            Some(RCODE_SUCCESS) => record(rtype, data),
            Some(code) => Ok(Rewrite::Rcode(code)),
            None => Err(format!("$dnsrewrite: unknown code `{code}`")),
        },
        _ => Err(format!(
            "$dnsrewrite: `{value}` is neither a keyword, a value nor RCODE;TYPE;VALUE"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(text: &str) -> Rule {
        let mut parsed = Parsed::default();
        parsed.adguard(text, false).unwrap();
        parsed
            .complex
            .pop()
            .unwrap_or_else(|| panic!("{text} is a trie rule"))
    }

    #[test]
    fn modifiers_split_after_the_last_dollar_outside_a_regex() {
        assert_eq!(
            split_modifiers("||a.com^$important"),
            ("||a.com^", Some("important".into()))
        );
        assert_eq!(
            split_modifiers("/^ad[0-9]+\\.example$/"),
            ("/^ad[0-9]+\\.example$/", None)
        );
        assert_eq!(
            split_modifiers("/ads$/$client=1.2.3.4"),
            ("/ads$/", Some("client=1.2.3.4".into()))
        );
        assert_eq!(
            split_list("client='a, b'|c,important"),
            ["client='a, b'|c", "important"]
        );
    }

    #[test]
    fn a_warning_tells_its_problem() {
        let problem = |line: &str| {
            let (warning, comment) = examine(line);
            warning.map_or_else(
                || if comment { "comment" } else { "" }.to_string(),
                |warning| {
                    let (problem, what) = warning.problem();
                    format!("{problem} {}", what.unwrap_or("-"))
                },
            )
        };
        for (line, want) in [
            ("||ads.example^", ""),
            ("@@||ok.example^$important", ""),
            ("0.0.0.0 ads.example", ""),
            ("||ads.example^$badfilter", ""),
            ("/^ad[0-9]+/", ""),
            ("! note", "comment"),
            ("", "comment"),
            ("||ads.example^$popup", "modifier $popup"),
            ("||ads.example^$third-party=x", "modifier $third-party"),
            ("||ads.example^$client", "value $client"),
            ("||ads.example^$client=", "value $client"),
            ("||ads.example^$dnstype=BOGUS", "value $dnstype"),
            ("||ads.example^$dnsrewrite", "value $dnsrewrite"),
            ("/(open/", "regex -"),
            ("https://ads.example/x", "syntax -"),
            ("not a rule", "syntax -"),
            ("example.org##.banner", "syntax -"),
            ("||a.example^\n||b.example^", "syntax -"),
        ] {
            assert_eq!(problem(line), want, "{line:?}");
        }
    }

    #[test]
    fn a_name_is_taken_from_what_people_paste() {
        for (text, want) in [
            (" Ads.Example. ", Some("ads.example")),
            ("https://u:p@ads.example:8443/x?y#z", Some("ads.example")),
            ("ads.example/x", Some("ads.example")),
            ("ads.example/?to=https://ok.example/", Some("ads.example")),
            ("пример.рф", Some("xn--e1afmkfd.xn--p1ai")),
            ("http://Bücher.example/", Some("xn--bcher-kva.example")),
            ("例え.テスト", Some("xn--r8jz45g.xn--zckzah")),
            ("192.0.2.1:80", Some("192.0.2.1")),
            ("2001:DB8::1", Some("2001:db8::1")),
            ("http://[2001:db8::1]:80/", Some("2001:db8::1")),
            ("", None),
            ("http://", None),
            ("two words", None),
            ("a..example", None),
        ] {
            assert_eq!(host(text).as_deref(), want, "{text:?}");
        }
    }

    #[test]
    fn rules_beyond_ascii_match_the_name_dns_asks_for() {
        let parsed = parse("||пример.рф^\n0.0.0.0 Реклама.рф\n".into(), false);
        let mut keys: Vec<Vec<u8>> = parsed
            .split_keys()
            .map(|key| key[..key.len() - 1].iter().rev().copied().collect())
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            [&b"xn--80aanufhx.xn--p1ai"[..], b"xn--e1afmkfd.xn--p1ai"]
        );
    }

    #[test]
    fn a_warning_shows_text_beyond_ascii_as_written() {
        for line in ["реклама на сайте", "http://пример.рф/x"] {
            let (warning, _) = examine(line);
            assert_eq!(
                warning.unwrap().text,
                format!("`{line}` is not a host name pattern")
            );
        }
    }

    #[test]
    fn globs_follow_their_anchors() {
        let anywhere = Client {
            address: None,
            name: None,
        };
        let cases = [
            ("||ads.*.example^", "ads.x.example", true),
            ("||ads.*.example^", "sub.ads.x.example", true),
            ("||ads.*.example^", "myads.x.example", false),
            ("|ads.", "ads.example", true),
            ("|ads.", "x.ads.example", false),
            ("ads.", "x.ads.example", true),
            ("example.org^", "myexample.org", true),
            ("ample.org|", "example.org", true),
            ("ample.org|", "example.org.com", false),
            ("||*^", "anything.example", true),
        ];
        for (text, domain, want) in cases {
            assert_eq!(
                rule(text).matches(domain, TYPE_A, &anywhere),
                want,
                "{text} on {domain}"
            );
        }
    }

    #[test]
    fn clients_and_types_narrow_a_rule() {
        let rule = rule("||a.com^$client=192.168.1.0/24|~192.168.1.5|'tv',dnstype=~AAAA");
        let at = |address: &str| Client {
            address: Some(address.parse().unwrap()),
            name: None,
        };
        assert!(rule.matches("a.com", TYPE_A, &at("192.168.1.4")));
        assert!(!rule.matches("a.com", TYPE_A, &at("192.168.1.5")));
        assert!(!rule.matches("a.com", TYPE_A, &at("10.0.0.1")));
        assert!(rule.matches(
            "a.com",
            TYPE_A,
            &Client {
                address: None,
                name: Some("tv")
            }
        ));
        assert!(!rule.matches("a.com", TYPE_AAAA, &at("192.168.1.4")));
    }

    #[test]
    fn rewrites_read_both_syntaxes() {
        assert_eq!(
            dns_rewrite("1.2.3.4"),
            Ok(Rewrite::Address("1.2.3.4".parse().unwrap()))
        );
        assert_eq!(
            dns_rewrite("NOERROR;A;0.0.0.0"),
            Ok(Rewrite::Address("0.0.0.0".parse().unwrap()))
        );
        assert_eq!(dns_rewrite("REFUSED;;"), Ok(Rewrite::Rcode(RCODE_REFUSED)));
        assert_eq!(
            dns_rewrite("NXDOMAIN"),
            Ok(Rewrite::Rcode(RCODE_NAME_ERROR))
        );
        assert_eq!(
            dns_rewrite("example.net"),
            Ok(Rewrite::Cname("example.net".into()))
        );
        assert!(dns_rewrite("NOERROR;MX;1 mail.example").is_err());
    }
}
