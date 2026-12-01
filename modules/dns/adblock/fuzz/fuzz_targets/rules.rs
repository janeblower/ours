//! Reads a filter list (AdGuard, hosts, plain domains or a binary rule-set; the first byte picks
//! block list or allow list). Reading is deterministic. The domain of each accepted trie rule is
//! found by its own rule, a subdomain by the rules that cover subdomains, and a compiled list
//! written and read back answers every name as the original does.

#![no_main]

use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;
use ours_mod_adblock::list::{Compiled, Found, Lookup};
use ours_mod_adblock::rules::{self, ALLOW, Client, IMPORTANT, SUFFIX};

fn find(list: &Compiled, domain: &str, qtype: u16) -> Found {
    let client = Client {
        address: None,
        name: None,
    };
    let reversed: Vec<u8> = domain.bytes().rev().collect();
    let name = Lookup {
        domain,
        reversed: &reversed,
        qtype,
        client: &client,
    };
    let mut found = Found::default();
    list.lookup(0, &name, &HashSet::new(), &mut found);
    found
}

fn slot(found: &Found, bits: u8) -> Option<&str> {
    let hit = match (bits & ALLOW != 0, bits & IMPORTANT != 0) {
        (true, true) => &found.important_allow,
        (false, true) => &found.important_block,
        (true, false) => &found.allow,
        (false, false) => &found.block,
    };
    hit.as_ref().map(|hit| hit.text.as_str())
}

fuzz_target!(|data: &[u8]| {
    let Some((flag, content)) = data.split_first() else {
        return;
    };
    let allow_list = flag & 1 != 0;
    let parsed = rules::parse(content.to_vec(), allow_list);
    let again = rules::parse(content.to_vec(), allow_list);
    assert_eq!(parsed.keys, again.keys);
    assert_eq!(parsed.warnings, again.warnings);
    assert_eq!(parsed.skipped, again.skipped);
    assert_eq!(parsed.badfilter, again.badfilter);
    assert_eq!(
        parsed
            .complex
            .iter()
            .map(|rule| &rule.text)
            .collect::<Vec<_>>(),
        again
            .complex
            .iter()
            .map(|rule| &rule.text)
            .collect::<Vec<_>>()
    );

    let list = Compiled::compile(content.to_vec(), allow_list);
    assert_eq!(list.rules, parsed.split_keys().count() + parsed.complex.len());

    let mut names = Vec::new();
    for key in parsed.split_keys() {
        let (tag, reversed) = key.split_last().unwrap();
        let Ok(domain) = String::from_utf8(reversed.iter().rev().copied().collect()) else {
            continue;
        };
        let bits = rules::bits(*tag);
        let found = find(&list, &domain, 1);
        // `|name^` and `||name^` of one name share a slot, and either may be the one kept.
        let kept = slot(&found, bits);
        assert!(
            kept == Some(rules::simple_text(&domain, bits).as_str())
                || kept == Some(rules::simple_text(&domain, bits | SUFFIX).as_str()),
            "{domain}: {kept:?}"
        );
        if bits & SUFFIX != 0 {
            let sub = format!("sub.{domain}");
            let found = find(&list, &sub, 1);
            assert_eq!(
                slot(&found, bits).is_some(),
                true,
                "{sub} is not covered by ||{domain}^"
            );
        }
        names.push(domain);
        if names.len() == 16 {
            break;
        }
    }
    for token in String::from_utf8_lossy(content)
        .split(|c: char| c.is_whitespace() || "^|/$,*".contains(c))
        .filter(|token| !token.is_empty())
        .take(16)
    {
        names.push(token.to_ascii_lowercase());
    }

    let mut written = Vec::new();
    list.write(&mut written).unwrap();
    let read = Compiled::read(&written, allow_list).unwrap();
    assert_eq!(
        (
            read.rules,
            read.skipped,
            read.hash,
            &read.warnings,
            &read.badfilter
        ),
        (
            list.rules,
            list.skipped,
            list.hash,
            &list.warnings,
            &list.badfilter
        )
    );
    for name in names {
        for qtype in [1, 28, 5] {
            assert_eq!(
                format!("{:?}", find(&list, &name, qtype)),
                format!("{:?}", find(&read, &name, qtype)),
                "{name} {qtype}"
            );
        }
    }
});
