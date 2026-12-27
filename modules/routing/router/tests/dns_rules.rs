//! DNS rules as sing-box 1.14.4 matches them: the DNS cases of
//! `route/rule/rule_set_semantics_test.go`, written as configurations, and the mode the rules
//! run in, by what they and their rule-sets hold.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use ours_api::{
    BoxFuture, Destination, Metadata, Network, Outbound, Outbounds, PacketConn, Stream,
};
use ours_mod_dns::message::{CLASS_INET, TYPE_A, TYPE_AAAA};
use ours_mod_dns::rules::{Query, Rules};
use ours_mod_dns::{Message, Name, Record};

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

/// The DNS rules of a configuration with these rule-sets.
fn compile(rule_sets: &str, rules: &str) -> Result<Arc<dyn Rules>, String> {
    let text = format!(
        r#"{{"route": {{"rule_set": {rule_sets}}}, "dns": {{"servers": [{{"type": "local", "tag": "s"}}], "rules": {rules}}}}}"#
    );
    let written: ours_mod_router::options::RouteRules =
        ours_codec::section(text.as_bytes(), "route").map_err(|error| error.to_string())?;
    let dns_options: ours_dns_types::options::DNSOptions =
        ours_codec::section(text.as_bytes(), "dns").map_err(|error| error.to_string())?;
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
    ours_mod_router::compile_dns(&dns_options.raw.rules, &built)
}

fn set(tag: &str, rules: &[&str]) -> String {
    format!(r#"{{"tag": "{tag}", "rules": [{}]}}"#, rules.join(", "))
}

/// A DNS rule routing to `s` with these conditions.
fn rule(conditions: &str) -> String {
    format!(r#"[{{{conditions}, "server": "s"}}]"#)
}

/// The connection of sing-box's `testMetadata`.
fn connection() -> Metadata {
    Metadata::new(
        "in".into(),
        "test",
        Network::Tcp,
        "10.0.0.1:1000".parse().unwrap(),
        Destination::Domain("x".into(), 443),
    )
}

fn query<'a>(metadata: &'a Metadata, domain: &str) -> Query<'a> {
    Query {
        metadata: Some(metadata),
        domain: domain.to_string(),
        ..Query::default()
    }
}

/// sing-box's `dnsResponseForTest`.
fn response(addresses: &[&str]) -> Message {
    let mut message = Message::default();
    message.set_response(true);
    for address in addresses {
        let (rtype, data) = match address.parse::<IpAddr>().unwrap() {
            IpAddr::V4(v4) => (TYPE_A, v4.octets().to_vec()),
            IpAddr::V6(v6) => (TYPE_AAAA, v6.octets().to_vec()),
        };
        message.answers.push(Record {
            name: Name::parse("lookup.example").unwrap(),
            rtype,
            class: CLASS_INET,
            ttl: 60,
            data,
        });
    }
    message
}

fn matches(rules: &dyn Rules, domain: &str) -> bool {
    let metadata = connection();
    rules.matches(0, &query(&metadata, domain), None)
}

fn pre_match(rules: &dyn Rules, domain: &str) -> bool {
    let metadata = connection();
    rules.pre_match(0, &query(&metadata, domain), None)
}

fn limit(rules: &dyn Rules, domain: &str, answer: &[&str]) -> bool {
    let metadata = connection();
    rules.match_address_limit(0, &query(&metadata, domain), &response(answer))
}

const DOMAIN_GOOGLE: &str = r#"{"domain_suffix": "google.com"}"#;
const NETWORK_UDP: &str = r#"{"network": "udp"}"#;
const NETWORK_TCP: &str = r#"{"network": "tcp"}"#;
const CIDR: &str = r#"{"ip_cidr": "203.0.113.0/24"}"#;

#[test]
fn rule_sets_merge_and_stay_conditions_as_for_routes() {
    let sets = |rules: &[&str]| format!("[{}]", set("s1", rules));
    let merged = compile(
        &sets(&[DOMAIN_GOOGLE]),
        &rule(r#""domain_suffix": "baidu.com", "rule_set": "s1""#),
    )
    .unwrap();
    assert!(
        matches(merged.as_ref(), "www.baidu.com"),
        "outer destination group merges into the branch"
    );
    let network = compile(
        &sets(&[NETWORK_UDP]),
        &rule(r#""domain_suffix": "example.com", "rule_set": "s1""#),
    )
    .unwrap();
    assert!(
        !matches(network.as_ref(), "www.example.com"),
        "outer group does not bypass the set's own condition"
    );
    let inverted = compile(
        &sets(&[r#"{"domain_suffix": "google.com", "invert": true}"#]),
        &rule(r#""domain_suffix": "baidu.com", "rule_set": "s1""#),
    )
    .unwrap();
    assert!(
        matches(inverted.as_ref(), "www.baidu.com"),
        "an inverted branch is a boolean term"
    );
    let logical = compile(
        &sets(&[
            r#"{"type": "logical", "mode": "or", "invert": true, "rules": [{"network": "udp"}]}"#,
        ]),
        &rule(r#""domain_suffix": "example.com", "rule_set": "s1""#),
    )
    .unwrap();
    assert!(
        matches(logical.as_ref(), "www.example.com"),
        "an inverted logical branch is a boolean term"
    );
}

#[test]
fn address_limits_merge_with_rule_sets() {
    let merge = compile(
        &format!("[{}]", set("s1", &[r#"{"domain_suffix": "example.com"}"#])),
        &rule(r#""rule_set": "s1", "ip_cidr": "203.0.113.0/24""#),
    )
    .unwrap();
    assert!(limit(merge.as_ref(), "www.example.com", &["203.0.113.1"]));
    let or = compile(
        &format!(
            "[{}, {}]",
            set("empty", &[NETWORK_TCP]),
            set("destination", &[r#"{"domain_suffix": "example.com"}"#])
        ),
        &rule(r#""rule_set": ["empty", "destination"], "ip_cidr": "203.0.113.0/24""#),
    )
    .unwrap();
    assert!(
        limit(or.as_ref(), "www.example.com", &["203.0.113.1"]),
        "rule-sets stay an or"
    );
    let accept_empty = compile(
        &format!("[{}]", set("s1", &[CIDR])),
        &rule(r#""rule_set": "s1", "rule_set_ip_cidr_accept_empty": true"#),
    )
    .unwrap();
    assert!(limit(
        accept_empty.as_ref(),
        "www.example.com",
        &["203.0.113.1"]
    ));
    assert!(!limit(
        accept_empty.as_ref(),
        "www.example.com",
        &["8.8.8.8"]
    ));
    assert!(
        limit(accept_empty.as_ref(), "www.example.com", &[]),
        "no address is accepted"
    );
}

#[test]
fn before_an_answer_address_conditions_fail_closed() {
    let only = compile(
        &format!("[{}]", set("s1", &[CIDR])),
        &rule(r#""rule_set": "s1""#),
    )
    .unwrap();
    assert!(!matches(only.as_ref(), "lookup.example"));
    let and = compile(
        &format!(
            "[{}]",
            set(
                "s1",
                &[r#"{"network": "tcp", "ip_cidr": "203.0.113.0/24"}"#]
            )
        ),
        &rule(r#""rule_set": "s1""#),
    )
    .unwrap();
    assert!(
        !matches(and.as_ref(), "lookup.example"),
        "no fall back to other conditions"
    );
    let mixed = compile(
        &format!(
            "[{}]",
            set(
                "s1",
                &[
                    r#"{"network": "tcp", "ip_cidr": "203.0.113.0/24"}"#,
                    r#"{"domain_suffix": "example.com"}"#
                ]
            )
        ),
        &rule(r#""rule_set": "s1""#),
    )
    .unwrap();
    assert!(
        matches(mixed.as_ref(), "www.example.com"),
        "a sibling branch without addresses still matches"
    );
}

#[test]
fn address_limits_look_at_the_answer_only() {
    for (conditions, hit, miss) in [
        (
            r#""ip_cidr": "203.0.113.0/24""#,
            &["203.0.113.1"][..],
            &["8.8.8.8"][..],
        ),
        (
            r#""ip_is_private": true"#,
            &["10.0.0.1"][..],
            &["8.8.8.8"][..],
        ),
        (r#""ip_accept_any": true"#, &["203.0.113.1"][..], &[][..]),
    ] {
        let rules = compile("[]", &rule(conditions)).unwrap();
        assert!(limit(rules.as_ref(), "lookup.example", hit), "{conditions}");
        assert!(
            !limit(rules.as_ref(), "lookup.example", miss),
            "{conditions}"
        );
        assert!(
            pre_match(rules.as_ref(), "lookup.example"),
            "{conditions}: deferred before the answer"
        );
        assert!(rules.with_address_limit(0), "{conditions}");

        let inverted = compile("[]", &rule(&format!(r#"{conditions}, "invert": true"#))).unwrap();
        assert!(
            pre_match(inverted.as_ref(), "lookup.example"),
            "{conditions}: inverted"
        );
        assert!(
            !limit(inverted.as_ref(), "lookup.example", hit),
            "{conditions}: inverted"
        );
        assert!(
            limit(inverted.as_ref(), "lookup.example", miss),
            "{conditions}: inverted"
        );
        assert!(
            matches(inverted.as_ref(), "lookup.example"),
            "{conditions}: inverted, without an answer"
        );
    }
    let mixed = compile(
        "[]",
        &rule(r#""network": "tcp", "ip_cidr": "203.0.113.0/24", "invert": true"#),
    )
    .unwrap();
    assert!(matches(mixed.as_ref(), "lookup.example"));
}

#[test]
fn legacy_pre_matching_defers_nested_and_rule_set_addresses() {
    let set_cidr = compile(
        &format!("[{}]", set("s1", &[CIDR])),
        &rule(r#""rule_set": "s1""#),
    )
    .unwrap();
    assert!(pre_match(set_cidr.as_ref(), "lookup.example"));
    assert!(limit(set_cidr.as_ref(), "lookup.example", &["203.0.113.1"]));
    assert!(!limit(set_cidr.as_ref(), "lookup.example", &["8.8.8.8"]));

    let logical = compile("[]", r#"[{"type": "logical", "mode": "and", "rules": [{"ip_is_private": true}], "server": "s"}]"#).unwrap();
    assert!(pre_match(logical.as_ref(), "lookup.example"));
    assert!(limit(logical.as_ref(), "lookup.example", &["10.0.0.1"]));
    assert!(!limit(logical.as_ref(), "lookup.example", &["8.8.8.8"]));

    let inverted_child = compile("[]", r#"[{"type": "logical", "mode": "and", "rules": [{"ip_is_private": true, "invert": true}], "server": "s"}]"#).unwrap();
    assert!(
        pre_match(inverted_child.as_ref(), "lookup.example"),
        "an inverted deferred child does not suppress the branch"
    );

    let inverted_set = compile(
        &format!(
            "[{}]",
            set("s1", &[r#"{"ip_cidr": "203.0.113.0/24", "invert": true}"#])
        ),
        &rule(r#""rule_set": "s1""#),
    )
    .unwrap();
    assert!(pre_match(inverted_set.as_ref(), "lookup.example"));
    assert!(!limit(
        inverted_set.as_ref(),
        "lookup.example",
        &["203.0.113.1"]
    ));
    assert!(limit(inverted_set.as_ref(), "lookup.example", &["8.8.8.8"]));
}

/// An inverted logical rule passes before the answer when only an address left to come decides
/// it, and is settled by a sub-rule that matches without one (`abstractLogicalRule.Match`).
#[test]
fn an_inverted_logical_rule_waits_for_the_address_that_decides_it() {
    const PRIVATE: &str = r#"{"ip_is_private": true}"#;
    let nested = format!(r#"{{"type": "logical", "mode": "and", "rules": [{PRIVATE}]}}"#);
    for (mode, rules, before, with_private, with_public) in [
        ("and", PRIVATE.to_string(), true, false, true),
        ("and", nested, true, false, true),
        (
            "and",
            format!("{NETWORK_TCP}, {PRIVATE}"),
            true,
            false,
            true,
        ),
        ("and", format!("{NETWORK_UDP}, {PRIVATE}"), true, true, true),
        ("or", format!("{PRIVATE}, {NETWORK_UDP}"), true, false, true),
        (
            "or",
            format!("{PRIVATE}, {NETWORK_TCP}"),
            false,
            false,
            false,
        ),
        (
            "or",
            format!("{NETWORK_TCP}, {PRIVATE}"),
            false,
            false,
            false,
        ),
    ] {
        let text = format!(
            r#"[{{"type": "logical", "mode": "{mode}", "invert": true, "rules": [{rules}], "server": "s"}}]"#
        );
        let compiled = compile("[]", &text).unwrap();
        let case = format!("not {mode} of {rules}");
        assert_eq!(
            pre_match(compiled.as_ref(), "lookup.example"),
            before,
            "{case}"
        );
        let limited = |address| limit(compiled.as_ref(), "lookup.example", &[address]);
        assert_eq!(limited("10.0.0.1"), with_private, "{case}: 10.0.0.1");
        assert_eq!(limited("8.8.8.8"), with_public, "{case}: 8.8.8.8");
    }
}

#[test]
fn query_conditions() {
    let rules = compile(
        "[]",
        &rule(r#""query_type": ["A", "HTTPS"], "domain_suffix": "example.com""#),
    )
    .unwrap();
    let metadata = connection();
    let mut query = query(&metadata, "www.example.com");
    query.query_type = TYPE_AAAA;
    assert!(!rules.matches(0, &query, None));
    query.query_type = TYPE_A;
    assert!(rules.matches(0, &query, None));
    assert_eq!(
        rules.rule(0).description,
        "query_type=[A HTTPS] domain_suffix=example.com"
    );
    assert_eq!(rules.rule(0).action.to_string(), "route(s)");
}

/// What only the DNS query tells: each condition fails when the query leaves it out.
#[test]
fn conditions_on_the_query_itself() {
    let subnet = |addr: &str, bits| {
        Some(ours_mod_dns::client::Subnet {
            addr: addr.parse().unwrap(),
            bits,
        })
    };
    let metadata = connection();
    let plain = || query(&metadata, "www.example.com");
    for (conditions, asked, matched) in [
        (r#""ip_version": 6"#, plain(), false),
        (
            r#""ip_version": 6"#,
            Query {
                ip_version: 6,
                ..plain()
            },
            true,
        ),
        (
            r#""ip_version": 6"#,
            Query {
                ip_version: 4,
                ..plain()
            },
            false,
        ),
        (
            r#""ip_version": 4"#,
            Query {
                ip_version: 4,
                ..plain()
            },
            true,
        ),
        (r#""ip_version": 4"#, plain(), false),
        (r#""query_dnssec": true"#, plain(), false),
        (
            r#""query_dnssec": true"#,
            Query {
                dnssec: true,
                ..plain()
            },
            true,
        ),
        (r#""query_client_subnet": "192.0.2.0/24""#, plain(), false),
        (
            r#""query_client_subnet": "192.0.2.0/24""#,
            Query {
                client_subnet: subnet("192.0.2.128", 25),
                ..plain()
            },
            true,
        ),
        (
            r#""query_client_subnet": "192.0.2.0/24""#,
            Query {
                client_subnet: subnet("192.0.2.0", 16),
                ..plain()
            },
            false,
        ),
        (
            r#""query_client_subnet": "192.0.2.0/24""#,
            Query {
                client_subnet: subnet("192.0.3.0", 24),
                ..plain()
            },
            false,
        ),
    ] {
        let rules = compile("[]", &rule(conditions)).unwrap();
        let case = format!(
            "{conditions}: ip_version {}, dnssec {}, subnet {:?}",
            asked.ip_version, asked.dnssec, asked.client_subnet
        );
        assert_eq!(rules.matches(0, &asked, None), matched, "{case}");
    }
}

/// The mode of the rules, or why they cannot run.
fn mode(rule_sets: &str, rules: &str) -> Result<(bool, Vec<String>), String> {
    let compiled = compile(rule_sets, rules)?;
    compiled.mode().map(|mode| (mode.legacy, mode.warnings))
}

#[test]
fn the_mode_follows_the_rules() {
    assert_eq!(
        mode("[]", &rule(r#""domain": "a.example""#)),
        Ok((false, vec![]))
    );
    assert_eq!(
        mode("[]", &rule(r#""ip_cidr": "10.0.0.0/8""#)),
        Ok((true, vec![])),
        "an address filter needs the legacy mode"
    );
    let geoip = format!("[{}]", set("geoip", &[CIDR]));
    assert_eq!(
        mode(&geoip, &rule(r#""rule_set": "geoip""#)),
        Ok((true, vec![])),
        "so does a rule-set with addresses"
    );
    // As in sing-box: matching addresses by source keeps the current mode, whose check turns
    // down a rule-set of addresses only all the same.
    let error = mode(
        &geoip,
        &rule(r#""rule_set": "geoip", "rule_set_ip_cidr_match_source": true"#),
    )
    .unwrap_err();
    assert!(
        error.starts_with("validate dns rule[0]: legacy address filter fields"),
        "{error}"
    );
    let mixed = format!("[{}]", set("mixed", &[CIDR, DOMAIN_GOOGLE]));
    assert_eq!(
        mode(
            &mixed,
            &rule(r#""rule_set": "mixed", "rule_set_ip_cidr_match_source": true"#)
        ),
        Ok((false, vec![]))
    );
    assert_eq!(
        mode(
            "[]",
            r#"[{"domain": "a.example", "server": "s", "strategy": "ipv4_only"}]"#
        ),
        Ok((true, vec![]))
    );

    let error = mode(
        "[]",
        r#"[{"query_type": "A", "server": "s", "strategy": "ipv4_only"}]"#,
    )
    .unwrap_err();
    assert!(
        error.starts_with("legacy `strategy` DNS rule action option is deprecated"),
        "{error}"
    );
    let error = mode(
        "[]",
        r#"[{"query_type": "A", "server": "s"}, {"ip_cidr": "10.0.0.0/8", "server": "s"}]"#,
    )
    .unwrap_err();
    assert!(
        error.starts_with("validate dns rule[1]: address conditions"),
        "{error}"
    );
    let error = mode(
        &geoip,
        r#"[{"query_type": "A", "server": "s"}, {"rule_set": "geoip", "server": "s"}]"#,
    )
    .unwrap_err();
    assert!(
        error.starts_with(
            "validate dns rule[1]: legacy address filter fields in DNS rules are deprecated"
        ),
        "{error}"
    );
    assert_eq!(
        mode(
            "[]",
            r#"[{"domain": "a.example", "server": "s", "speculative": true}]"#
        ),
        Ok((
            false,
            vec!["dns rule[0]: `speculative` has no effect".to_string()]
        ))
    );
}

#[test]
fn rules_that_cannot_compile() {
    let error = |rules: &str| compile("[]", rules).err().unwrap();
    assert!(
        error(r#"[{"domain": "a", "server": "s", "race": true}]"#)
            .starts_with("rules[0].race: unknown field `race`")
    );
    for action in ["evaluate", "respond", "predefined"] {
        assert_eq!(
            error(&format!(r#"[{{"domain": "a", "action": "{action}"}}]"#)),
            format!("rules[0]: unknown DNS rule action: {action}")
        );
    }
    assert_eq!(
        error(r#"[{"match_response": true, "domain": "a", "server": "s"}]"#),
        "parse dns rule[0]: match_response: DNS rules do not match an evaluated answer"
    );
    assert_eq!(
        error(r#"[{"domain": "a", "action": "reject", "method": "reply"}]"#),
        "parse dns rule[0]: reject method `reply` is not supported for DNS rules"
    );
    assert_eq!(
        error(r#"[{"domain": "a", "action": "route"}]"#),
        "parse dns rule[0]: missing server field"
    );
    assert_eq!(
        error(r#"[{"rule_set": "none", "server": "s"}]"#),
        "parse dns rule[0]: rule-set not found: none"
    );
}

#[test]
fn conditions_a_dns_rule_cannot_have_are_named_in_order() {
    const WIFI: &str = "Wi-Fi state is only supported on Android, Apple platforms and Windows";
    let conditions = [
        (
            r#""match_response": true"#,
            "match_response",
            "DNS rules do not match an evaluated answer",
        ),
        (
            r#""clash_mode": "global""#,
            "clash_mode",
            "clash mode is not available until the clash API lands",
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
            r#""interface_address": {"eth0": "192.0.2.0/24"}"#,
            "interface_address",
            "not implemented yet",
        ),
        (
            r#""network_interface_address": {"wifi": "192.0.2.0/24"}"#,
            "network_interface_address",
            "not implemented yet",
        ),
        (
            r#""default_interface_address": "192.0.2.0/24""#,
            "default_interface_address",
            "not implemented yet",
        ),
        (
            r#""preferred_by": "wg""#,
            "preferred_by",
            "not implemented yet",
        ),
    ];
    for (index, (_, name, reason)) in conditions.iter().enumerate() {
        let rest: Vec<_> = conditions[index..]
            .iter()
            .rev()
            .map(|(condition, ..)| *condition)
            .collect();
        assert_eq!(
            compile("[]", &rule(&rest.join(", "))).err().unwrap(),
            format!("parse dns rule[0]: {name}: {reason}")
        );
    }
}

#[test]
fn errors_in_logical_rules_name_the_sub_rule() {
    let error = |rules: &str, mode: &str| {
        let rule = format!(
            r#"[{{"type": "logical", "mode": "{mode}", "rules": {rules}, "server": "s"}}]"#
        );
        compile("[]", &rule).err().unwrap()
    };
    assert_eq!(
        error(r#"[{"port_range": "80"}]"#, "xor"),
        "parse dns rule[0]: unknown logical mode: xor"
    );
    assert_eq!(
        error(
            r#"[{"port": 1}, {"type": "logical", "mode": "and", "rules": [{"port_range": "80"}]}]"#,
            "or"
        ),
        "parse dns rule[0]: sub rule[1]: sub rule[0]: port_range: bad port range: 80"
    );
}

/// sing-box's `TestLocalRuleSetReloadRulesRejectsInvalidUpdateBeforeCommit`, through the rules
/// that refer to the rule-set: an update that would take them out of the mode they run in is
/// turned down, and the rule-set keeps its rules.
#[tokio::test]
async fn an_update_the_rules_cannot_take_is_turned_down() {
    let dir = std::env::temp_dir().join(format!("ours-router-dns-update-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("s1.json");
    std::fs::write(
        &path,
        r#"{"version": 3, "rules": [{"domain": "example.com"}]}"#,
    )
    .unwrap();
    let rule_sets = format!(
        r#"[{{"type": "local", "tag": "s1", "path": "{}"}}]"#,
        path.display()
    );
    let text = format!(
        r#"{{"route": {{"rule_set": {rule_sets}}}, "dns": {{"servers": [{{"type": "local", "tag": "s"}}], "rules": [{{"rule_set": "s1", "ip_cidr": "10.0.0.0/8", "server": "s"}}]}}}}"#
    );
    let written: ours_mod_router::options::RouteRules =
        ours_codec::section(text.as_bytes(), "route").unwrap();
    let dns_options: ours_dns_types::options::DNSOptions =
        ours_codec::section(text.as_bytes(), "dns").unwrap();
    let default: Arc<dyn Outbound> = Arc::new(Unused);
    let outbounds = Outbounds {
        tagged: &HashMap::new(),
        default: &default,
    };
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
    let set =
        ours_mod_router::build_from_options("s1", &written.rule_set[0], &outbounds, &cx).unwrap();
    let updates = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&updates);
    Arc::clone(&set)
        .start(Arc::new(move || {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }))
        .await
        .unwrap();
    let rules = ours_mod_router::compile_dns(
        &dns_options.raw.rules,
        &HashMap::from([("s1".to_string(), set)]),
    )
    .unwrap();
    assert!(rules.mode().unwrap().legacy);

    std::fs::write(&path, r#"{"version": 3, "rules": [{"query_type": "A"}]}"#).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(
        updates.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "turned down"
    );
    assert!(
        pre_match(rules.as_ref(), "example.com"),
        "the old rules stay"
    );

    std::fs::write(
        &path,
        r#"{"version": 3, "rules": [{"domain": "other.example"}]}"#,
    )
    .unwrap();
    for _ in 0..500 {
        if updates.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(updates.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(pre_match(rules.as_ref(), "other.example"));
    std::fs::remove_dir_all(&dir).unwrap();
}
