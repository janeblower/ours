//! Rule-sets written by sing-box 1.14.4 (`srs.Write`) and what it reads back from them and
//! matches with them; `data/` holds the files.

use std::net::IpAddr;

use ours_srs::{DefaultRule, IpSet, Matcher, Prefix, Rule};

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

fn read(data: &[u8]) -> ours_srs::RuleSet {
    ours_srs::read(data).unwrap()
}

fn default(rule: &Rule) -> &DefaultRule {
    match rule {
        Rule::Default(rule) => rule,
        Rule::Logical(_) => panic!("a logical rule"),
    }
}

fn ranges(set: &IpSet) -> Vec<(IpAddr, IpAddr)> {
    set.ranges().collect()
}

fn range(from: &str, to: &str) -> (IpAddr, IpAddr) {
    (from.parse().unwrap(), to.parse().unwrap())
}

fn prefix(text: &str) -> Prefix {
    let (address, bits) = text.split_once('/').unwrap();
    Prefix {
        address: address.parse().unwrap(),
        bits: bits.parse().unwrap(),
    }
}

#[test]
fn domain_matchers_match_as_sing_does() {
    let domains = strings(&[
        "exact.example",
        "xn--80ak6aa92e.example",
        "пример.рф",
        "Mixed.Example",
    ]);
    let suffixes = strings(&["root.example", ".dotted.example", "co", "a.b.c.example"]);
    let hosts = [
        "exact.example",
        "a.exact.example",
        "root.example",
        "x.root.example",
        "xroot.example",
        "dotted.example",
        "a.dotted.example",
        "co",
        "x.co",
        "xco",
        "c.example",
        "a.b.c.example",
        "z.a.b.c.example",
        "b.c.example",
        "пример.рф",
        "x.пример.рф",
        "mixed.example",
        "Mixed.Example",
        "",
        ".",
        "example",
        "root.example.",
        ".root.example",
    ];
    let matched = [
        "exact.example",
        "root.example",
        "x.root.example",
        "a.dotted.example",
        "co",
        "x.co",
        "a.b.c.example",
        "z.a.b.c.example",
        "пример.рф",
        "Mixed.Example",
        ".root.example",
    ];
    let matcher = Matcher::new(&domains, &suffixes);
    let found: Vec<&str> = hosts
        .into_iter()
        .filter(|host| matcher.matches(host))
        .collect();
    assert_eq!(found, matched);
}

#[test]
fn every_item_reads_back() {
    let set = read(include_bytes!("data/all.srs"));
    assert_eq!(set.version, 5);
    assert_eq!(set.rules.len(), 2);
    let rule = default(&set.rules[0]);
    assert_eq!(rule.query_type, [1, 28]);
    assert_eq!(rule.network, ["tcp"]);
    assert_eq!(
        rule.domain.as_ref().unwrap().dump(),
        (
            strings(&["exact.example"]),
            strings(&[".dotted.example", "root.example"])
        )
    );
    assert_eq!(rule.domain_keyword, ["key"]);
    assert_eq!(rule.domain_regex, [r"^re[0-9]+\.example$"]);
    assert_eq!(
        ranges(rule.source_ip_cidr.as_ref().unwrap()),
        [
            range("192.0.2.0", "192.0.2.255"),
            range("2001:db8::1", "2001:db8::1")
        ]
    );
    assert_eq!(
        ranges(rule.ip_cidr.as_ref().unwrap()),
        [
            range("198.51.100.0", "198.51.100.255"),
            range("203.0.113.7", "203.0.113.7"),
            range("2001:db8:1::", "2001:db8:1:ffff:ffff:ffff:ffff:ffff"),
        ]
    );
    assert_eq!(rule.source_port, [1000, 1001]);
    assert_eq!(rule.source_port_range, ["2000:3000"]);
    assert_eq!(rule.port, [80, 443]);
    assert_eq!(rule.port_range, [":100", "8000:"]);
    assert_eq!(rule.process_name, ["curl"]);
    assert_eq!(rule.process_path, ["/usr/bin/curl"]);
    assert_eq!(rule.process_path_regex, ["^/usr/"]);
    assert_eq!(rule.package_name, ["com.example"]);
    assert_eq!(rule.package_name_regex, [r"^com\."]);
    // wifi, cellular
    assert_eq!(rule.network_type, [0, 1]);
    assert!(rule.network_is_expensive && rule.network_is_constrained);
    assert_eq!(rule.wifi_ssid, ["home"]);
    assert_eq!(rule.wifi_bssid, ["00:11:22:33:44:55"]);
    // wifi, ethernet
    assert_eq!(
        rule.network_interface_address,
        [
            (0, vec![prefix("192.168.1.0/24")]),
            (2, vec![prefix("10.0.0.0/8"), prefix("fd00::/8")])
        ]
    );
    assert_eq!(rule.default_interface_address, [prefix("172.16.0.0/12")]);
    assert!(rule.invert);

    let Rule::Logical(or) = &set.rules[1] else {
        panic!("a default rule")
    };
    assert!(!or.and && !or.invert);
    assert_eq!(
        default(&or.rules[0]).domain.as_ref().unwrap().dump().0,
        ["a.example"]
    );
    let Rule::Logical(and) = &or.rules[1] else {
        panic!("a default rule")
    };
    assert!(and.and && and.invert);
    assert_eq!(default(&and.rules[0]).port, [53]);
    let udp = default(&and.rules[1]);
    assert_eq!(udp.network, ["udp"]);
    assert!(udp.invert);
}

#[test]
fn each_version_stores_suffixes_its_own_way() {
    for (data, version) in [
        (&include_bytes!("data/domains-v1.srs")[..], 1),
        (include_bytes!("data/domains-v3.srs"), 3),
    ] {
        let set = read(data);
        assert_eq!(set.version, version);
        let matcher = default(&set.rules[0]).domain.as_ref().unwrap();
        assert_eq!(
            matcher.dump(),
            (
                strings(&["exact.example"]),
                strings(&[".dotted.example", "root.example"])
            )
        );
        for (host, want) in [
            ("exact.example", true),
            ("a.exact.example", false),
            ("root.example", true),
            ("x.root.example", true),
            ("xroot.example", false),
            ("dotted.example", false),
            ("a.dotted.example", true),
        ] {
            assert_eq!(matcher.matches(host), want, "version {version}: {host}");
        }
    }
}

#[test]
fn adguard_rules_match_as_sing_does() {
    let set = read(include_bytes!("data/adguard.srs"));
    let matcher = default(&set.rules[0]).adguard_domain.as_ref().unwrap();
    let mut dump = matcher.dump();
    dump.sort();
    let mut want = strings(&[
        "middle",
        "||end.example",
        "||track*.example^",
        "@@||allowed.example^",
        "*.wild.example^",
        "bare.example^",
        "||ads.example^",
        "|start.example^",
    ]);
    want.sort();
    assert_eq!(dump, want);
    let hosts = [
        "ads.example",
        "x.ads.example",
        "xads.example",
        "start.example",
        "x.start.example",
        "middle.example",
        "amiddle.x",
        "a.wild.example",
        "wild.example",
        "a.b.wild.example",
        "tracker.example",
        "x.tracking.example",
        "end.example",
        "end.examplex",
        "x.end.example.com",
        "bare.example",
        "x.bare.example",
        "allowed.example",
        "other.example",
    ];
    let matched = [
        "ads.example",
        "x.ads.example",
        "start.example",
        "middle.example",
        "amiddle.x",
        "a.wild.example",
        "a.b.wild.example",
        "tracker.example",
        "x.tracking.example",
        "end.example",
        "end.examplex",
        "x.end.example.com",
        "bare.example",
        "x.bare.example",
    ];
    let found: Vec<&str> = hosts
        .into_iter()
        .filter(|host| matcher.matches(host))
        .collect();
    assert_eq!(found, matched);
}

#[test]
fn large_tries_find_every_key() {
    let set = read(include_bytes!("data/big.srs"));
    let matcher = default(&set.rules[0]).domain.as_ref().unwrap();
    for n in 0..21000 {
        let host = format!("d{n}.example");
        assert_eq!(matcher.matches(&host), n % 7 == 0, "{host}");
        assert_eq!(
            matcher.matches(&format!("x.{host}")),
            n % 7 == 0,
            "x.{host}"
        );
    }
    assert_eq!(matcher.dump().1.len(), 3000);
}

/// A file with `body` as its compressed part, as sing-box's `craftRuleSet` makes one.
fn craft(body: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut file = b"SRS\x05".to_vec();
    let mut encoder = flate2::write::ZlibEncoder::new(&mut file, flate2::Compression::default());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap();
    file
}

fn uvarint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

/// sing-box's `TestReadMalformed`.
#[test]
fn malformed_files_fail() {
    let one_default = [uvarint(1), vec![0x00]].concat();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("huge_rule_count", uvarint(1 << 40)),
        (
            "huge_string_count",
            [one_default.clone(), vec![3], uvarint(1 << 40)].concat(),
        ),
        (
            "huge_string_length",
            [one_default.clone(), vec![3], uvarint(1), uvarint(1 << 40)].concat(),
        ),
        (
            "huge_uint16_count",
            [one_default.clone(), vec![0], uvarint(1 << 40)].concat(),
        ),
        (
            "huge_ip_range_count",
            [
                one_default.clone(),
                vec![6, 0x01],
                (1u64 << 40).to_be_bytes().to_vec(),
            ]
            .concat(),
        ),
        (
            "bad_ip_range_address_length",
            [
                one_default.clone(),
                vec![6, 0x01],
                1u64.to_be_bytes().to_vec(),
                uvarint(99),
            ]
            .concat(),
        ),
        (
            "huge_prefix_address_length",
            [one_default.clone(), vec![22], uvarint(1), uvarint(1 << 40)].concat(),
        ),
        (
            "empty_domain_matcher",
            [
                one_default.clone(),
                vec![2, 0x00],
                uvarint(0),
                uvarint(0),
                uvarint(0),
            ]
            .concat(),
        ),
        (
            "huge_domain_matcher_bitmap",
            [one_default, vec![2, 0x00], uvarint(1 << 40)].concat(),
        ),
        (
            "deep_logical_nesting",
            [uvarint(1), [0x01, 0x00, 0x01].repeat(10000)].concat(),
        ),
    ];
    for (name, body) in cases {
        assert!(ours_srs::read(&craft(&body)[..]).is_err(), "{name}");
    }
    assert_eq!(
        ours_srs::read(&b"SRT\x01"[..]).err().unwrap(),
        "invalid binary rule-set file"
    );
    assert_eq!(
        ours_srs::read(&b"SRS\x06"[..]).err().unwrap(),
        "unsupported version: 6"
    );
    assert_eq!(
        ours_srs::read(&craft(&[uvarint(1), vec![0x00, 0x42]].concat())[..])
            .err()
            .unwrap(),
        "read rule[0]: unknown rule item type: 66, last type: 0"
    );
}

/// Logical rules one inside another, the innermost a default one with no items.
#[test]
fn logical_rules_nest_as_deep_as_sing_box_lets_them() {
    let nested = |depth: usize| {
        let body = [
            uvarint(1),
            [0x01, 0x00, 0x01].repeat(depth),
            vec![0x00, 0xff, 0x00],
            vec![0x00; depth],
        ]
        .concat();
        ours_srs::read(&craft(&body)[..])
    };
    assert_eq!(nested(100).unwrap().rules.len(), 1);
    let error = nested(101).err().unwrap();
    assert!(error.ends_with("logical rule nested too deep"), "{error}");
}

/// A range that ends before it starts, or in the other family, is no range: taken as one it
/// would match nothing, and the rule quietly with it.
#[test]
fn impossible_address_ranges_are_refused() {
    let set = |from: &[u8], to: &[u8]| {
        let body = [
            uvarint(1),
            vec![0x00, 6, 0x01],
            1u64.to_be_bytes().to_vec(),
            uvarint(from.len() as u64),
            from.to_vec(),
            uvarint(to.len() as u64),
            to.to_vec(),
            vec![0xff, 0x00],
        ]
        .concat();
        ours_srs::read(&craft(&body)[..])
    };
    assert!(set(&[10, 0, 0, 1], &[10, 0, 0, 2]).is_ok());
    for (from, to) in [
        (&[10, 0, 0, 2][..], &[10, 0, 0, 1][..]),
        (&[10, 0, 0, 1], &[0xff; 16]),
        (&[0; 16], &[10, 0, 0, 1]),
    ] {
        let error = set(from, to).err().unwrap();
        assert!(error.contains("invalid address range"), "{error}");
    }
}
