//! Rule-sets as sing-box 1.14.4 matches them: its route cases of
//! `route/rule/rule_set_semantics_test.go`, written as configurations, and the files a rule-set
//! loads from.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use ours_api::route::Rules;
use ours_api::{
    BoxFuture, Destination, Metadata, Network, Outbound, Outbounds, PacketConn, Stream,
};

struct Unused;

impl Outbound for Unused {
    fn kind(&self) -> &'static str {
        "unused"
    }

    fn tag(&self) -> &str {
        "unused"
    }

    fn connect_stream<'a>(&'a self, _metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
}

/// The route rules of a configuration with these rule-sets, each rule routing to `out`.
fn compile(rule_sets: &str, rules: &str) -> Result<Arc<dyn Rules>, String> {
    let text = format!(r#"{{"route": {{"rule_set": {rule_sets}, "rules": {rules}}}}}"#);
    let written: ours_mod_router::options::RouteRules =
        ours_codec::section(text.as_bytes(), "route").map_err(|error| error.to_string())?;
    let (dns, tls) = (
        ours_api::DnsCell::new(),
        ours_tls_options::Tls::new(ours_mod_tls::Certificates::new(None).unwrap()),
    );
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &dns,
        services: &ours_api::Services::of(std::sync::Arc::new(tls)),
        host: None,
    };
    let default: Arc<dyn Outbound> = Arc::new(Unused);
    let outbounds = Outbounds {
        tagged: &HashMap::new(),
        default: &default,
    };
    let mut built = HashMap::new();
    for rule_set in &written.rule_set {
        for tag in rule_set.tag.iter() {
            built.insert(
                tag.clone(),
                ours_mod_router::build_from_options(tag, rule_set, &outbounds, &cx)?,
            );
        }
    }
    ours_mod_router::compile(&written.rules, &built)
}

/// An inline rule-set of these headless rules.
fn set(tag: &str, rules: &[&str]) -> String {
    format!(r#"{{"tag": "{tag}", "rules": [{}]}}"#, rules.join(", "))
}

/// A connection as sing-box's `testMetadata` makes one.
fn connection(domain: &str) -> Metadata {
    let source = "10.0.0.1:1000".parse().unwrap();
    Metadata::new(
        "in".into(),
        "test",
        Network::Tcp,
        source,
        Destination::Domain(domain.into(), 443),
    )
}

fn port(mut metadata: Metadata, port: u16) -> Metadata {
    if let Destination::Domain(domain, _) = &metadata.destination {
        metadata.destination = Destination::Domain(Arc::clone(domain), port);
    }
    metadata
}

fn resolved(mut metadata: Metadata, ip: &str) -> Metadata {
    metadata.learn().resolved = vec![ip.parse::<IpAddr>().unwrap()];
    metadata
}

/// Whether the route rule `rule` (its conditions, without an action) matches.
fn matches(sets: &[String], rule: &str, metadata: &Metadata) -> bool {
    let rule = format!(r#"[{{{rule}, "outbound": "out"}}]"#);
    compile(&format!("[{}]", sets.join(", ")), &rule)
        .unwrap()
        .matches(0, metadata, None)
}

#[test]
fn a_single_rule_merges_into_the_destination_address_group() {
    for inner in [
        r#"{"domain": "www.example.com"}"#,
        r#"{"domain_suffix": "example.com"}"#,
        r#"{"domain_keyword": "example"}"#,
        r#"{"domain_regex": "^www\\.example\\.com$"}"#,
    ] {
        let sets = [set("s", &[inner])];
        assert!(
            matches(
                &sets,
                r#""rule_set": "s", "ip_cidr": "203.0.113.0/24""#,
                &connection("www.example.com")
            ),
            "{inner}"
        );
    }
    let sets = [set("s", &[r#"{"ip_cidr": "8.8.8.0/24"}"#])];
    let metadata = resolved(connection("lookup.example"), "8.8.8.8");
    assert!(matches(
        &sets,
        r#""rule_set": "s", "ip_cidr": "203.0.113.0/24""#,
        &metadata
    ));
}

#[test]
fn a_single_rule_merges_into_source_and_port_groups() {
    let www = connection("www.example.com");
    let cases = [
        (
            r#"{"source_ip_cidr": "10.0.0.0/8"}"#,
            r#""source_ip_cidr": "198.51.100.0/24""#,
            false,
        ),
        (
            r#"{"ip_cidr": "10.0.0.0/8"}"#,
            r#""source_ip_cidr": "198.51.100.0/24""#,
            true,
        ),
        (r#"{"port": 443}"#, r#""port": 8443"#, false),
        (r#"{"port_range": "400:500"}"#, r#""port": 8443"#, false),
        (r#"{"source_port": 1000}"#, r#""source_port": 2000"#, false),
        (
            r#"{"source_port_range": "900:1100"}"#,
            r#""source_port": 2000"#,
            false,
        ),
    ];
    for (inner, outer, match_source) in cases {
        let sets = [set("s", &[inner])];
        let rule =
            format!(r#""rule_set": "s", "rule_set_ip_cidr_match_source": {match_source}, {outer}"#);
        assert!(matches(&sets, &rule, &www), "{inner} with {outer}");
    }
}

#[test]
fn an_outer_group_that_matched_stays_matched() {
    let www = connection("www.example.com");
    let cases = [
        (
            r#""domain_suffix": "example.com""#,
            r#"{"domain_suffix": "google.com"}"#,
            www.clone(),
        ),
        (
            r#""source_ip_cidr": "10.0.0.0/8""#,
            r#"{"source_ip_cidr": "198.51.100.0/24"}"#,
            www.clone(),
        ),
        (
            r#""source_port": 1000"#,
            r#"{"source_port": 2000}"#,
            www.clone(),
        ),
        (r#""port": 443"#, r#"{"port": 8443}"#, www),
        (
            r#""ip_cidr": "203.0.113.0/24""#,
            r#"{"ip_cidr": "198.51.100.0/24"}"#,
            resolved(connection("lookup.example"), "203.0.113.1"),
        ),
    ];
    for (outer, inner, metadata) in cases {
        let sets = [set("s", &[inner])];
        assert!(
            matches(&sets, &format!(r#"{outer}, "rule_set": "s""#), &metadata),
            "{outer} with {inner}"
        );
    }
}

#[test]
fn conditions_outside_groups_stay_required() {
    let www = connection("www.example.com");
    let sets = [set("s", &[r#"{"domain_suffix": "example.com"}"#])];
    assert!(!matches(
        &sets,
        r#""rule_set": "s", "network": "udp""#,
        &www
    ));
    let sets = [set("s", &[r#"{"network": "udp"}"#])];
    assert!(!matches(
        &sets,
        r#""domain_suffix": "example.com", "rule_set": "s""#,
        &www
    ));
    let sets = [set("s", &[r#"{"domain_suffix": "google.com"}"#])];
    assert!(!matches(
        &sets,
        r#""source_port": 1000, "rule_set": "s""#,
        &www
    ));
}

#[test]
fn rule_sets_are_alternatives_but_do_not_combine() {
    let www = connection("www.example.com");
    let sets = [
        set("tcp", &[r#"{"network": "tcp"}"#]),
        set("domain", &[r#"{"domain_suffix": "example.com"}"#]),
    ];
    assert!(matches(
        &sets,
        r#""rule_set": ["tcp", "domain"], "ip_cidr": "203.0.113.0/24""#,
        &www
    ));
    let sets = [set(
        "s",
        &[
            r#"{"network": "tcp"}"#,
            r#"{"domain_suffix": "example.com"}"#,
        ],
    )];
    assert!(
        !matches(
            &sets,
            r#""rule_set": "s", "ip_cidr": "203.0.113.0/24""#,
            &www
        ),
        "several rules do not merge"
    );
    let sets = [
        set("source", &[r#"{"source_port": 1000}"#]),
        set("destination", &[r#"{"domain_suffix": "example.com"}"#]),
    ];
    let rule = r#""rule_set": ["source", "destination"], "source_port": 2000, "ip_cidr": "203.0.113.0/24""#;
    assert!(
        !matches(&sets, rule, &www),
        "groups from different rule-sets do not add up"
    );
}

#[test]
fn logical_and_inverted_rules_are_self_contained() {
    let www = connection("www.example.com");
    let or = r#"{"type": "logical", "mode": "or", "rules": [{"network": "tcp"}, {"domain_suffix": "example.com"}]}"#;
    assert!(!matches(
        &[set("s", &[or])],
        r#""rule_set": "s", "ip_cidr": "203.0.113.0/24""#,
        &www
    ));
    let and = r#"{"type": "logical", "mode": "and", "rules": [{"domain_suffix": "example.com"}, {"source_port": 1000}]}"#;
    assert!(!matches(
        &[set("s", &[and])],
        r#""rule_set": "s", "ip_cidr": "203.0.113.0/24", "source_port": 2000"#,
        &www
    ));
    assert!(matches(
        &[set("s", &[and])],
        r#""rule_set": "s", "source_port": 1000"#,
        &www
    ));
    let inverted = r#"{"domain_suffix": "cn", "invert": true}"#;
    assert!(!matches(
        &[set("s", &[inverted])],
        r#""rule_set": "s", "ip_cidr": "203.0.113.0/24""#,
        &www
    ));
}

#[test]
fn the_shape_of_a_rule_set_decides_how_it_combines() {
    let one = [set(
        "s",
        &[r#"{"domain_suffix": ["a.example.com", "b.example.com"]}"#],
    )];
    let two = [set(
        "s",
        &[
            r#"{"domain_suffix": "a.example.com"}"#,
            r#"{"domain_suffix": "b.example.com"}"#,
        ],
    )];
    let rule = r#""domain": "extra.example.org", "port": 443, "rule_set": "s""#;
    for (domain, port_number, single, multi) in [
        ("www.b.example.com", 443, true, false),
        ("extra.example.org", 443, true, false),
        ("other.example.net", 443, false, false),
        ("www.b.example.com", 80, false, false),
    ] {
        let metadata = port(connection(domain), port_number);
        assert_eq!(
            matches(&one, rule, &metadata),
            single,
            "single rule: {domain}:{port_number}"
        );
        assert_eq!(
            matches(&two, rule, &metadata),
            multi,
            "two rules: {domain}:{port_number}"
        );
    }

    let www = connection("www.example.com");
    let sets = [set("s", &[r#"{"port_range": "400:500"}"#])];
    assert!(matches(&sets, r#""port": 8080, "rule_set": "s""#, &www));
    let sets = [set(
        "s",
        &[
            r#"{"port_range": "400:500"}"#,
            r#"{"domain_suffix": "never.example"}"#,
        ],
    )];
    assert!(!matches(&sets, r#""port": 8080, "rule_set": "s""#, &www));
}

#[test]
fn a_logical_branch_matches_on_its_own_conditions() {
    let and = r#"{"type": "logical", "mode": "and", "rules": [{"domain_suffix": "b.example.com"}, {"port_range": "800:900"}]}"#;
    let sets = [set("s", &[and])];
    assert!(matches(
        &sets,
        r#""rule_set": "s""#,
        &port(connection("www.b.example.com"), 850)
    ));
    assert!(!matches(
        &sets,
        r#""rule_set": "s""#,
        &connection("www.b.example.com")
    ));
    assert!(matches(
        &sets,
        r#""source_port": 1000, "rule_set": "s""#,
        &port(connection("www.b.example.com"), 850)
    ));
    assert!(!matches(
        &sets,
        r#""source_port": 1000, "rule_set": "s""#,
        &port(connection("other.example.net"), 850)
    ));
    assert!(!matches(
        &sets,
        r#""source_port": 2000, "rule_set": "s""#,
        &port(connection("www.b.example.com"), 850)
    ));
}

#[test]
fn mixed_and_standalone_references() {
    let sets = [set("s", &[r#"{"domain_suffix": "set.example.com"}"#])];
    let rule = r#""domain": "extra.example.org", "rule_set": "s""#;
    assert!(matches(&sets, rule, &connection("extra.example.org")));
    assert!(matches(&sets, rule, &connection("www.set.example.com")));
    assert!(!matches(&sets, rule, &connection("other.example.net")));

    let sets = [set(
        "s",
        &[
            r#"{"domain_suffix": "set.example.com"}"#,
            r#"{"domain_suffix": "set2.example.com"}"#,
        ],
    )];
    let rule = r#""port": 443, "rule_set": "s""#;
    assert!(matches(&sets, rule, &connection("www.set2.example.com")));
    assert!(!matches(
        &sets,
        rule,
        &port(connection("www.set2.example.com"), 80)
    ));
    assert!(!matches(&sets, rule, &connection("other.example.net")));

    let sets = [set(
        "s",
        &[
            r#"{"domain_suffix": "a.example.net"}"#,
            r#"{"port_range": "400:500"}"#,
        ],
    )];
    assert!(matches(
        &sets,
        r#""rule_set": "s""#,
        &port(connection("www.a.example.net"), 80)
    ));
    assert!(matches(
        &sets,
        r#""rule_set": "s""#,
        &connection("other.example.org")
    ));
    assert!(!matches(
        &sets,
        r#""rule_set": "s""#,
        &port(connection("other.example.org"), 80)
    ));
}

#[test]
fn inverted_rules_are_plain_terms() {
    let sets = [set(
        "s",
        &[r#"{"domain_suffix": "blocked.example", "invert": true}"#],
    )];
    assert!(matches(
        &sets,
        r#""rule_set": "s""#,
        &connection("good.example.org")
    ));
    assert!(!matches(
        &sets,
        r#""rule_set": "s""#,
        &connection("www.blocked.example")
    ));
    let www = connection("www.example.com");
    for inner in [
        r#"{"domain_suffix": "google.com", "invert": true}"#,
        r#"{"network": "udp", "invert": true}"#,
        r#"{"type": "logical", "mode": "or", "invert": true, "rules": [{"domain_suffix": "google.com"}]}"#,
        r#"{"type": "logical", "mode": "or", "invert": true, "rules": [{"network": "udp"}]}"#,
    ] {
        assert!(
            matches(
                &[set("s", &[inner])],
                r#""domain_suffix": "example.com", "rule_set": "s""#,
                &www
            ),
            "{inner}"
        );
    }
}

#[test]
fn a_failed_rule_leaves_nothing_behind() {
    let sets = [set(
        "s",
        &[
            r#"{"domain_suffix": "example.com", "source_port": 1}"#,
            r#"{"ip_cidr": "203.0.113.0/24", "source_port": 1000}"#,
        ],
    )];
    assert!(!matches(
        &sets,
        r#""rule_set": "s""#,
        &connection("www.example.com")
    ));
}

/// What a rule needs looked up is found wherever it is written, or the rule would never match.
#[test]
fn what_nested_rules_and_rule_sets_need_is_looked_up() {
    const MAC: &str = r#""source_mac_address": "02:00:00:00:00:01""#;
    let sets = format!("[{}]", set("wifi", &[r#"{"network_type": "wifi"}"#]));
    let logical = |rules: &str| format!(r#""type": "logical", "mode": "and", "rules": [{rules}]"#);
    for (rule, neighbour, network_type) in [
        (r#""port": 80"#.to_string(), false, false),
        (format!(r#"{MAC}, "port": 80"#), true, false),
        (format!(r#"{MAC}, "network_type": "wifi""#), true, true),
        (
            logical(&format!(r#"{{{MAC}}}, {{"port": 80}}"#)),
            true,
            false,
        ),
        (
            logical(&format!(r#"{{"port": 80}}, {{{MAC}}}"#)),
            true,
            false,
        ),
        (
            logical(r#"{"network_type": "wifi"}, {"port": 80}"#),
            false,
            true,
        ),
        (r#""rule_set": "wifi""#.to_string(), false, true),
        (
            logical(r#"{"rule_set": "wifi"}, {"port": 80}"#),
            false,
            true,
        ),
    ] {
        let compiled = compile(&sets, &format!(r#"[{{{rule}, "outbound": "out"}}]"#)).unwrap();
        let needs = compiled.needs(&connection("www.example.com"));
        assert_eq!(
            (needs.neighbour, needs.network_type),
            (neighbour, network_type),
            "{rule}"
        );
        assert_eq!(compiled.dependencies(), needs, "{rule}");
    }
}

#[test]
fn errors_name_the_rule_set_and_the_rule() {
    let error = |sets: &str, rules: &str| compile(sets, rules).err().unwrap();
    assert_eq!(
        error("[]", r#"[{"rule_set": "missing", "outbound": "out"}]"#),
        "parse rule[0]: rule-set not found: missing"
    );
    assert_eq!(
        error(r#"[{"tag": "s", "rules": []}]"#, "[]"),
        "empty inline rule-set"
    );
    assert_eq!(
        error(r#"[{"tag": "s", "rules": [{"invert": true}]}]"#, "[]"),
        "parse rule_set.rules.[0]: missing conditions"
    );
    assert_eq!(
        error(
            r#"[{"tag": "s", "rules": [{"ip_cidr": "example.com"}]}]"#,
            "[]"
        ),
        "parse rule_set.rules.[0]: ip_cidr: `example.com` is not an IP address or prefix"
    );
    assert_eq!(
        error(
            r#"[{"tag": "s", "rules": [{"package_name": "com.example"}]}]"#,
            "[]"
        ),
        "parse rule_set.rules.[0]: package_name: only supported on Android"
    );
    assert_eq!(
        error(
            r#"[{"type": "local", "tag": "s", "path": "/nonexistent/s.srs"}]"#,
            "[]"
        ),
        "open /nonexistent/s.srs: No such file or directory (os error 2)"
    );
}

#[test]
fn descriptions_and_explanations_name_the_rule_set() {
    let sets = format!(
        "[{}, {}]",
        set("a", &[r#"{"domain_suffix": "a.example"}"#]),
        set("b", &[r#"{"port": 80}"#, r#"{"domain": "b.example"}"#])
    );
    let rules = compile(
        &sets,
        r#"[{"port": 443, "rule_set": ["a", "b"], "outbound": "out"}]"#,
    )
    .unwrap();
    assert_eq!(rules.describe(0), "port=443 rule_set=[a b]");
    let mut why = String::new();
    assert!(rules.matches(0, &connection("b.example"), Some(&mut why)));
    assert_eq!(why, "port=443 ✓, rule_set=[a b] ✓ (b: rule[1])");
    assert!(rules.uses_rule_set(0, "b") && !rules.uses_rule_set(0, "c"));
}

/// The conditions no rule-set rule of this build matches on, in the order they are looked for.
#[test]
fn conditions_a_rule_set_cannot_have_are_named_in_either_format() {
    const WIFI: &str = "Wi-Fi state is only supported on Android, Apple platforms and Windows";
    let conditions = [
        (
            r#""package_name": "a""#,
            "package_name",
            "only supported on Android",
        ),
        (
            r#""package_name_regex": "a""#,
            "package_name_regex",
            "only supported on Android",
        ),
        (
            r#""network_is_expensive": true"#,
            "network_is_expensive",
            "the host does not report metered networks",
        ),
        (
            r#""network_is_constrained": true"#,
            "network_is_constrained",
            "the host does not report constrained networks",
        ),
        (r#""wifi_ssid": "home""#, "wifi_ssid", WIFI),
        (r#""wifi_bssid": "02:00:00:00:00:01""#, "wifi_bssid", WIFI),
        (
            r#""network_interface_address": {"wifi": ["192.0.2.0/24"]}"#,
            "network_interface_address",
            "not implemented yet",
        ),
        (
            r#""default_interface_address": "192.0.2.0/24""#,
            "default_interface_address",
            "not implemented yet",
        ),
    ];
    let dir = std::env::temp_dir().join(format!("ours-router-lacks-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("s.srs");
    let check = |rule: &str, name: &str, reason: &str| {
        let want = format!("parse rule_set.rules.[0]: {name}: {reason}");
        assert_eq!(
            compile(&format!("[{}]", set("s", &[rule])), "[]")
                .err()
                .unwrap(),
            want,
            "text: {rule}"
        );
        let source = format!(r#"{{"version": 5, "rules": [{rule}]}}"#);
        std::fs::write(
            &path,
            ours_mod_router::files::compile(source.as_bytes()).unwrap(),
        )
        .unwrap();
        let local = format!(
            r#"[{{"type": "local", "tag": "s", "path": "{}"}}]"#,
            path.display()
        );
        assert_eq!(compile(&local, "[]").err().unwrap(), want, "binary: {rule}");
    };
    for (index, (condition, name, reason)) in conditions.iter().enumerate() {
        check(&format!("{{{condition}}}"), name, reason);
        let rest: Vec<_> = conditions[index..]
            .iter()
            .rev()
            .map(|(condition, ..)| *condition)
            .collect();
        check(&format!("{{{}}}", rest.join(", ")), name, reason);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_name_in_capitals_matches_and_an_empty_one_is_refused() {
    let sets = [set(
        "s",
        &[r#"{"domain": "WWW.Example.com", "domain_suffix": "Example.ORG"}"#],
    )];
    for name in ["www.example.com", "a.example.org"] {
        assert!(
            matches(&sets, r#""rule_set": "s""#, &connection(name)),
            "{name}"
        );
    }
    for name in ["domain", "domain_suffix"] {
        let sets = format!("[{}]", set("s", &[&format!(r#"{{"{name}": ["a", ""]}}"#)]));
        assert_eq!(
            compile(&sets, "[]").err(),
            Some(format!(
                "parse rule_set.rules.[0]: {name}: empty item is not allowed"
            ))
        );
    }
}

#[test]
fn errors_in_logical_rules_name_the_sub_rule() {
    let error = |rule: &str| {
        compile(&format!("[{}]", set("s", &[rule])), "[]")
            .err()
            .unwrap()
    };
    assert_eq!(
        error(r#"{"type": "logical", "mode": "xor", "rules": [{"port_range": "80"}]}"#),
        "parse rule_set.rules.[0]: unknown logical mode: xor"
    );
    assert_eq!(
        error(r#"{"type": "logical", "mode": "or", "rules": [{"port": 1}, {"invert": true}]}"#),
        "parse rule_set.rules.[0]: missing conditions"
    );
    assert_eq!(
        error(
            r#"{"type": "logical", "mode": "or", "rules": [{"port": 1},
                {"type": "logical", "mode": "and", "rules": [{"port_range": "80"}]}]}"#
        ),
        "parse rule_set.rules.[0]: sub rule[1]: sub rule[0]: port_range: bad port range: 80"
    );
}

fn data(name: &str) -> String {
    format!(
        "{}/../../../libs/srs/tests/data/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[test]
fn local_files_load_in_either_format() {
    let binary = format!(
        r#"[{{"type": "local", "tag": "s", "path": "{}"}}]"#,
        data("domains-v3.srs")
    );
    let rules = compile(&binary, r#"[{"rule_set": "s", "outbound": "out"}]"#).unwrap();
    assert!(rules.matches(0, &connection("x.root.example"), None));
    assert!(!rules.matches(0, &connection("dotted.example"), None));
    let mut why = String::new();
    rules.matches(0, &connection("exact.example"), Some(&mut why));
    assert_eq!(why, "rule_set=s ✓ (s: rule[0])");

    let dir = std::env::temp_dir().join(format!("ours-router-rule-sets-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("s.json");
    std::fs::write(
        &source,
        r#"{"version": 3, "rules": [{"domain_suffix": "root.example"}]}"#,
    )
    .unwrap();
    let sets = format!(
        r#"[{{"type": "local", "tag": ["s", "t"], "path": "{}/{{tag}}.json"}}]"#,
        dir.display()
    );
    std::fs::copy(&source, dir.join("t.json")).unwrap();
    let rules = compile(&sets, r#"[{"rule_set": "t", "outbound": "out"}]"#).unwrap();
    assert!(rules.matches(0, &connection("a.root.example"), None));
    std::fs::write(&source, r#"{"version": 9, "rules": []}"#).unwrap();
    assert_eq!(
        compile(&sets, "[]").err().unwrap(),
        "unknown rule-set version: 9"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(feature = "rule-set-dat")]
fn geodata(name: &str) -> String {
    format!(
        "{}/../../../libs/geodat/tests/data/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[cfg(feature = "rule-set-dat")]
#[test]
fn dat_categories_match_as_xray_matches_them() {
    let site = |category: &str| {
        format!(
            r#"[{{"type": "local", "tag": "s", "path": "{}", "category": {category}}}]"#,
            geodata("geosite.dat")
        )
    };
    let rules = compile(
        &site(r#""cn""#),
        r#"[{"rule_set": "s", "outbound": "out"}]"#,
    )
    .unwrap();
    for (domain, matched) in [
        ("cn", true),
        ("a.b.cn", true),
        ("www.example.cn", true),
        ("baidu.com", true),
        ("ads42.example.org", true),
        ("example.org", false),
    ] {
        assert_eq!(
            rules.matches(0, &connection(domain), None),
            matched,
            "cn: {domain}"
        );
    }
    let rules = compile(
        &site(r#"["google@cn", "google@ads"]"#),
        r#"[{"rule_set": "s", "outbound": "out"}]"#,
    )
    .unwrap();
    for (domain, matched) in [
        ("google.cn", true),
        ("ads.google.cn", true),
        ("google.com", false),
    ] {
        assert_eq!(
            rules.matches(0, &connection(domain), None),
            matched,
            "google@cn: {domain}"
        );
    }
    let rules = compile(
        &site(r#""google@ads""#),
        r#"[{"rule_set": "s", "outbound": "out"}]"#,
    )
    .unwrap();
    for (domain, matched) in [
        ("ads.google.cn", true),
        ("x.ads.google.cn", false),
        ("google.cn", false),
    ] {
        assert_eq!(
            rules.matches(0, &connection(domain), None),
            matched,
            "google@ads: {domain}"
        );
    }

    let ip = |category: &str| {
        format!(
            r#"[{{"type": "local", "tag": "s", "path": "{}", "category": "{category}"}}]"#,
            geodata("geoip.dat")
        )
    };
    let rules = compile(&ip("private"), r#"[{"rule_set": "s", "outbound": "out"}]"#).unwrap();
    assert!(rules.matches(0, &resolved(connection("a.example"), "10.1.2.3"), None));
    assert!(rules.matches(0, &resolved(connection("a.example"), "fd00::1"), None));
    assert!(!rules.matches(0, &resolved(connection("a.example"), "8.8.8.8"), None));
    let rules = compile(&ip("!private"), r#"[{"rule_set": "s", "outbound": "out"}]"#).unwrap();
    assert!(!rules.matches(0, &resolved(connection("a.example"), "10.1.2.3"), None));
    assert!(rules.matches(0, &resolved(connection("a.example"), "8.8.8.8"), None));

    let error = compile(&ip("nowhere"), "[]").err().unwrap();
    assert!(
        error.contains("category nowhere") && error.contains("NOWHERE"),
        "{error}"
    );
    let error = compile(
        &format!(
            r#"[{{"type": "local", "tag": "s", "path": "{}", "format": "dat"}}]"#,
            geodata("geoip.dat")
        ),
        "[]",
    )
    .err()
    .unwrap();
    assert!(error.contains("needs `category`"), "{error}");
}
