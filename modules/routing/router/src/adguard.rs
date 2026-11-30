//! AdGuard DNS filters as headless rules (`common/convertor/adguard` in sing-box 1.14.4): what
//! `rule-set convert --type adguard` writes into a binary rule-set.

use std::net::IpAddr;

use ours_codec::types::Listable;

use crate::options::{DefaultHeadlessRule, HeadlessRule, LogicalHeadlessRule};

#[derive(Default)]
struct Line {
    rule: String,
    raw_domain: bool,
    exclude: bool,
    suffix: bool,
    start: bool,
    end: bool,
    regexp: bool,
    important: bool,
}

/// The rules of a filter, how many lines were left out as unsupported, and how many were taken.
pub fn to_options(text: &str) -> Result<(Vec<HeadlessRule>, usize, usize), String> {
    let mut lines = Vec::new();
    let mut ignored = 0;
    'lines: for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }
        if is_domain_name(line) {
            lines.push(Line {
                rule: line.to_string(),
                raw_domain: true,
                ..Default::default()
            });
            continue;
        }
        if let Some(host) = host_line(line) {
            if let Some(domain) = host {
                lines.push(Line {
                    rule: domain,
                    raw_domain: true,
                    start: true,
                    end: true,
                    ..Default::default()
                });
            }
            continue;
        }
        let mut rule = line.strip_suffix('|').unwrap_or(line);
        let mut parsed = Line::default();
        if !rule.starts_with('/')
            && let Some((before, params)) = rule.split_once('$')
        {
            for param in params.split(',') {
                let parts: Vec<&str> = param.split('=').collect();
                let supported = match parts[..] {
                    ["important"] => {
                        parsed.important = true;
                        true
                    }
                    ["dnsrewrite", address] => address
                        .parse::<IpAddr>()
                        .is_ok_and(|address| address.is_unspecified()),
                    _ => false,
                };
                if !supported {
                    ignored += 1;
                    continue 'lines;
                }
            }
            rule = before;
        }
        if let Some(rest) = rule.strip_prefix("@@") {
            rule = rest;
            parsed.exclude = true;
        }
        rule = rule.strip_suffix('|').unwrap_or(rule);
        if let Some(rest) = rule.strip_prefix("||") {
            rule = rest;
            parsed.suffix = true;
        } else if let Some(rest) = rule.strip_prefix('|') {
            rule = rest;
            parsed.start = true;
        }
        if let Some(rest) = rule.strip_suffix('^') {
            rule = rest;
            parsed.end = true;
        }
        if rule.len() >= 2 && rule.starts_with('/') && rule.ends_with('/') {
            rule = &rule[1..rule.len() - 1];
            if ip_regexp(rule) {
                ignored += 1;
                continue;
            }
            parsed.regexp = true;
        } else {
            if let Some((_, after)) = rule.split_once("://") {
                rule = after;
                parsed.suffix = true;
            }
            if rule.contains('/')
                || rule.contains('?')
                || rule.contains('&')
                || rule.contains(['[', ']', '(', ')', '!', '#', '~'])
                || rule.is_empty()
            {
                ignored += 1;
                continue;
            }
            let check = if rule.starts_with('.') || rule.starts_with('-') {
                format!("r{rule}")
            } else {
                rule.to_string()
            };
            if !is_domain_name(&check.replace('*', "x")) {
                ignored += 1;
                continue;
            }
        }
        parsed.rule = rule.to_string();
        lines.push(parsed);
    }
    if lines.is_empty() {
        return Err("AdGuard rule-set is empty or all rules are unsupported".to_string());
    }
    let parsed = lines.len();
    if lines.iter().all(|line| line.raw_domain) {
        let domains = lines.into_iter().map(|line| line.rule).collect();
        return Ok((
            vec![default(DefaultHeadlessRule {
                domain: Listable(domains),
                ..Default::default()
            })],
            ignored,
            parsed,
        ));
    }
    let pick = |important: bool, regexp: bool, exclude: bool| -> Vec<String> {
        lines
            .iter()
            .filter(|line| {
                line.important == important && line.regexp == regexp && line.exclude == exclude
            })
            .map(|line| {
                let prefix = if line.suffix {
                    "||"
                } else if line.start {
                    "|"
                } else {
                    ""
                };
                format!("{prefix}{}{}", line.rule, if line.end { "^" } else { "" })
            })
            .collect()
    };
    let item = |domains: Vec<String>, regexes: Vec<String>, invert: bool| {
        default(DefaultHeadlessRule {
            adguard_domain: Listable(domains),
            domain_regex: Listable(regexes),
            invert,
            ..Default::default()
        })
    };
    let wrap = |and: bool, first: HeadlessRule, current: HeadlessRule| HeadlessRule {
        type_name: "logical".to_string(),
        logical_options: LogicalHeadlessRule {
            mode: if and { "and" } else { "or" }.to_string(),
            rules: vec![first, current],
            invert: false,
        },
        ..Default::default()
    };
    let mut current = item(pick(false, false, false), pick(false, true, false), false);
    let (exclude, exclude_regex) = (pick(false, false, true), pick(false, true, true));
    if !exclude.is_empty() || !exclude_regex.is_empty() {
        current = wrap(true, item(exclude, exclude_regex, true), current);
    }
    let (important, important_regex) = (pick(true, false, false), pick(true, true, false));
    if !important.is_empty() || !important_regex.is_empty() {
        current = wrap(false, item(important, important_regex, false), current);
    }
    let (important_exclude, important_exclude_regex) =
        (pick(true, false, true), pick(true, true, true));
    if !important_exclude.is_empty() || !important_exclude_regex.is_empty() {
        current = wrap(
            true,
            item(important_exclude, important_exclude_regex, true),
            current,
        );
    }
    Ok((vec![current], ignored, parsed))
}

fn default(rule: DefaultHeadlessRule) -> HeadlessRule {
    HeadlessRule {
        type_name: "default".to_string(),
        default_options: rule,
        ..Default::default()
    }
}

/// A hosts line, `0.0.0.0 example.org`: `None` when the line is not one, the domain when it
/// blocks it, nothing when it maps the domain to a real address.
fn host_line(line: &str) -> Option<Option<String>> {
    let (address, domain) = line.split_once(' ')?;
    let address: IpAddr = address.parse().ok()?;
    if !address.is_unspecified() {
        return Some(None);
    }
    is_domain_name(domain).then(|| Some(domain.to_string()))
}

/// `ignoreIPCIDRRegexp`: a regular expression that starts with an IPv4 octet.
fn ip_regexp(rule: &str) -> bool {
    let rule = rule
        .strip_prefix(r"(http?:\/\/)")
        .or_else(|| rule.strip_prefix(r"(https?:\/\/)"))
        .or_else(|| rule.strip_prefix('^'))
        .unwrap_or(rule);
    let before = |separator: &str| {
        rule.split_once(separator)
            .map_or(rule, |(before, _)| before)
    };
    before(r"\.").parse::<u8>().is_ok() || before(".").parse::<u8>().is_ok()
}

/// Go's `net.isDomainName`.
fn is_domain_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if name == "." {
        return true;
    }
    let length = bytes.len();
    if length == 0 || length > 254 || length == 254 && bytes[length - 1] != b'.' {
        return false;
    }
    let (mut last, mut non_numeric, mut part) = (b'.', false, 0);
    for &byte in bytes {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                non_numeric = true;
                part += 1;
            }
            b'0'..=b'9' => part += 1,
            b'-' => {
                if last == b'.' {
                    return false;
                }
                part += 1;
                non_numeric = true;
            }
            b'.' => {
                if last == b'.' || last == b'-' || part > 63 || part == 0 {
                    return false;
                }
                part = 0;
            }
            _ => return false,
        }
        last = byte;
    }
    last != b'-' && part <= 63 && non_numeric
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_names_as_go_checks_them() {
        for (name, valid) in [
            ("example.org", true),
            ("a-b.example", true),
            ("1.2.3.4", false),
            ("-a.example", false),
            ("a..b", false),
            ("a.example.", true),
            ("ex ample", false),
            ("", false),
        ] {
            assert_eq!(is_domain_name(name), valid, "{name}");
        }
    }

    #[test]
    fn plain_domains_and_hosts_lines_make_one_domain_rule() {
        let (rules, ignored, parsed) =
            to_options("! comment\nexample.org\n0.0.0.0 ads.example\n127.0.0.1 local.example\n")
                .unwrap();
        assert_eq!((ignored, parsed), (0, 2));
        assert_eq!(
            rules[0].default_options.domain.0,
            ["example.org", "ads.example"]
        );
    }

    #[test]
    fn filter_rules_nest_as_sing_box_nests_them() {
        let text = "||ads.example^\n@@||good.ads.example^\n||vip.example^$important\n/^track[0-9]+\\./\n||x.example^$third-party\n||host.example/path\n";
        let (rules, ignored, parsed) = to_options(text).unwrap();
        assert_eq!((ignored, parsed), (2, 4));
        let or = &rules[0].logical_options;
        assert_eq!(or.mode, "or");
        assert_eq!(
            or.rules[0].default_options.adguard_domain.0,
            ["||vip.example^"]
        );
        let and = &or.rules[1].logical_options;
        assert_eq!(and.mode, "and");
        assert!(and.rules[0].default_options.invert);
        assert_eq!(
            and.rules[0].default_options.adguard_domain.0,
            ["||good.ads.example^"]
        );
        assert_eq!(
            and.rules[1].default_options.adguard_domain.0,
            ["||ads.example^"]
        );
        assert_eq!(
            and.rules[1].default_options.domain_regex.0,
            ["^track[0-9]+\\."]
        );
        assert!(to_options("! only comments\n").is_err());
    }
}
