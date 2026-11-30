//! The writer against rule-sets sing-box 1.14.4 wrote (`data/`): what it writes back holds the
//! same bytes before compression.

use std::io::Read;

use ours_srs::{AdGuardMatcher, DefaultRule, IpSet, Matcher, Rule};

const FILES: [(&str, &[u8]); 5] = [
    ("all", include_bytes!("data/all.srs")),
    ("adguard", include_bytes!("data/adguard.srs")),
    ("big", include_bytes!("data/big.srs")),
    ("domains-v1", include_bytes!("data/domains-v1.srs")),
    ("domains-v3", include_bytes!("data/domains-v3.srs")),
];

fn body(file: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    flate2::read::ZlibDecoder::new(&file[4..])
        .read_to_end(&mut body)
        .unwrap();
    body
}

fn written(rules: &[Rule], version: u8) -> Vec<u8> {
    let mut out = Vec::new();
    ours_srs::write(&mut out, rules, version).unwrap();
    out
}

#[test]
fn rules_read_write_back_as_sing_box_wrote_them() {
    for (name, file) in FILES {
        let set = ours_srs::read(file).unwrap();
        let out = written(&set.rules, set.version);
        assert_eq!(out[..4], file[..4], "{name}: header");
        assert!(
            body(&out) == body(file),
            "{name}: {} bytes written, sing-box wrote {}",
            body(&out).len(),
            body(file).len()
        );
    }
}

fn first(file: &[u8]) -> DefaultRule {
    match ours_srs::read(file).unwrap().rules.into_iter().next() {
        Some(Rule::Default(rule)) => *rule,
        _ => panic!("a default rule first"),
    }
}

fn domain_rule(matcher: Matcher) -> Vec<Rule> {
    vec![Rule::Default(Box::new(DefaultRule {
        domain: Some(matcher),
        ..Default::default()
    }))]
}

#[test]
fn matchers_built_from_lists_are_the_ones_sing_box_builds() {
    for (name, file, legacy) in [
        ("domains-v1", FILES[3].1, true),
        ("domains-v3", FILES[4].1, false),
    ] {
        let (domains, suffixes) = first(file).domain.unwrap().dump();
        let version = file[3];
        let out = written(
            &domain_rule(Matcher::with_layout(&domains, &suffixes, legacy)),
            version,
        );
        assert!(
            body(&out) == body(file),
            "{name}: domains {domains:?}, suffixes {suffixes:?}"
        );
    }
    let rules = first(FILES[1].1).adguard_domain.unwrap().dump();
    let rebuilt = DefaultRule {
        adguard_domain: Some(AdGuardMatcher::new(&rules)),
        ..Default::default()
    };
    let original = ours_srs::read(FILES[1].1).unwrap();
    let out = written(&[Rule::Default(Box::new(rebuilt))], original.version);
    let expected = written(&original.rules, original.version);
    assert!(body(&out) == body(&expected), "adguard: {rules:?}");
}

#[test]
fn items_newer_than_the_version_are_refused() {
    let rule = DefaultRule {
        network_type: vec![1],
        ..Default::default()
    };
    let error = ours_srs::write(Vec::new(), &[Rule::Default(Box::new(rule))], 2).unwrap_err();
    assert!(
        error.contains("network_type") && error.contains("version 3"),
        "{error}"
    );
    let rule = DefaultRule {
        adguard_domain: Some(AdGuardMatcher::new(&["||x.example^".to_string()])),
        ..Default::default()
    };
    assert!(ours_srs::write(Vec::new(), &[Rule::Default(Box::new(rule))], 1).is_err());
    assert!(ours_srs::write(Vec::new(), &[], 6).is_err());
}

#[test]
fn address_sets_read_back() {
    let set = IpSet::parse(&[
        "10.0.0.0/8".to_string(),
        "2001:db8::/32".into(),
        "192.0.2.1".into(),
    ])
    .unwrap();
    let rule = DefaultRule {
        ip_cidr: Some(set),
        ..Default::default()
    };
    let back = first(&written(&[Rule::Default(Box::new(rule))], 2));
    let ranges: Vec<_> = back
        .ip_cidr
        .unwrap()
        .ranges()
        .map(|(from, to)| format!("{from}-{to}"))
        .collect();
    assert_eq!(
        ranges,
        [
            "10.0.0.0-10.255.255.255",
            "192.0.2.1-192.0.2.1",
            "2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"
        ]
    );
}
