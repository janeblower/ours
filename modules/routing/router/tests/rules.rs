//! Rules as sing-box 1.14.4 matches them, walked the way a connection is routed.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ours_api::options::ReloadPolicy;
use ours_api::route::{RejectMethod, Rules};
use ours_api::{Destination, Metadata, Network};
use ours_route_api::walk::{Decision, walk};

fn options(json: &str) -> Vec<ours_mod_router::options::Rule> {
    ours_codec::section::<ours_mod_router::options::RouteRules>(
        format!(r#"{{"route": {{"rules": {json}}}}}"#).as_bytes(),
        "route",
    )
    .unwrap()
    .rules
}

fn rules(json: &str) -> Arc<dyn Rules> {
    ours_mod_router::compile(&options(json), &Default::default()).unwrap()
}

fn compile_error(json: &str) -> String {
    ours_mod_router::compile(&options(json), &Default::default())
        .err()
        .unwrap()
}

struct Connection {
    metadata: Metadata,
}

impl Connection {
    fn to(destination: &str) -> Connection {
        let destination = match destination.parse::<SocketAddr>() {
            Ok(addr) => Destination::Socket(addr),
            Err(_) => {
                let (host, port) = destination.rsplit_once(':').unwrap();
                Destination::Domain(host.into(), port.parse().unwrap())
            }
        };
        let source = "192.168.1.10:50000".parse().unwrap();
        Connection {
            metadata: Metadata::new("in".into(), "tproxy", Network::Tcp, source, destination),
        }
    }

    fn udp(mut self) -> Self {
        self.metadata.network = Network::Udp;
        self
    }

    fn from(mut self, source: &str) -> Self {
        self.metadata.source = source.parse().unwrap();
        self
    }

    fn inbound(mut self, tag: &str) -> Self {
        self.metadata.inbound = tag.into();
        self
    }

    fn sniffed(mut self, protocol: &'static str, domain: &str) -> Self {
        let learned = self.metadata.learn();
        learned.protocol = Some(protocol);
        learned.domain = Some(Arc::<str>::from(domain)).filter(|domain| !domain.is_empty());
        self
    }

    fn route(&self, rules: &Arc<dyn Rules>) -> Decision {
        walk(rules.as_ref(), &self.metadata, None).0
    }
}

fn to(tag: &str) -> Decision {
    Decision::Outbound(tag.to_string())
}

#[test]
fn domains_and_addresses_are_one_group_and_ports_another() {
    let rules = rules(
        r#"[{"domain_suffix": "example.com", "ip_cidr": "10.0.0.0/8", "port": 443, "outbound": "a"}]"#,
    );
    assert_eq!(Connection::to("www.example.com:443").route(&rules), to("a"));
    assert_eq!(
        Connection::to("10.1.2.3:443").route(&rules),
        to("a"),
        "an address instead of the domain"
    );
    assert_eq!(
        Connection::to("10.1.2.3:80").route(&rules),
        Decision::Default,
        "the port group fails"
    );
    assert_eq!(
        Connection::to("192.0.2.1:443").route(&rules),
        Decision::Default
    );
    assert_eq!(
        Connection::to("198.51.100.1:443")
            .sniffed("tls", "Img.Example.COM")
            .route(&rules),
        to("a"),
        "sniffed, any case"
    );
}

#[test]
fn source_groups_and_standalone_conditions() {
    let rules = rules(
        r#"[{"inbound": "lan", "network": "udp", "source_ip_cidr": "10.0.0.0/8", "source_ip_is_private": true,
             "source_port_range": "1000:2000", "outbound": "a"}]"#,
    );
    let lan = || Connection::to("192.0.2.1:53").inbound("lan").udp();
    assert_eq!(
        lan().from("172.16.0.1:1500").route(&rules),
        to("a"),
        "private, though not in 10/8"
    );
    assert_eq!(lan().from("8.8.8.8:1500").route(&rules), Decision::Default);
    assert_eq!(
        lan().from("10.0.0.1:3000").route(&rules),
        Decision::Default,
        "outside the port range"
    );
    assert_eq!(
        Connection::to("192.0.2.1:53")
            .inbound("lan")
            .from("10.0.0.1:1500")
            .route(&rules),
        Decision::Default,
        "tcp"
    );
}

#[test]
fn private_destinations_and_ip_versions() {
    let rules = rules(
        r#"[{"ip_is_private": true, "outbound": "lan"}, {"ip_version": 6, "outbound": "v6"}]"#,
    );
    assert_eq!(Connection::to("192.168.0.1:80").route(&rules), to("lan"));
    assert_eq!(Connection::to("[fd00::1]:80").route(&rules), to("lan"));
    assert_eq!(Connection::to("[2001:db8::1]:80").route(&rules), to("v6"));
    assert_eq!(
        Connection::to("example.com:80").route(&rules),
        Decision::Default,
        "a domain has no version"
    );
}

#[test]
fn an_ipv4_mapped_destination_is_its_ipv4_address() {
    let private = rules(r#"[{"ip_is_private": true, "action": "reject"}]"#);
    assert!(
        matches!(
            Connection::to("[::ffff:127.0.0.1]:6379").route(&private),
            Decision::Reject(..)
        ),
        "loopback"
    );
    assert!(
        matches!(
            Connection::to("[::ffff:10.0.0.1]:80").route(&private),
            Decision::Reject(..)
        ),
        "10/8"
    );
    let cidr = rules(r#"[{"ip_cidr": "10.0.0.0/8", "ip_version": 4, "outbound": "a"}]"#);
    assert_eq!(Connection::to("[::ffff:10.1.2.3]:80").route(&cidr), to("a"));
    let source = rules(r#"[{"source_ip_is_private": true, "outbound": "lan"}]"#);
    assert_eq!(
        Connection::to("192.0.2.1:80")
            .from("[::ffff:192.168.1.10]:5000")
            .route(&source),
        to("lan"),
        "source"
    );
}

#[test]
fn suffixes_and_keywords_as_sing_box_reads_them() {
    let rules = rules(
        r#"[{"domain": "exact.example", "domain_suffix": [".sub.example", "Upper.Example"], "outbound": "a"},
            {"domain_keyword": "Tube", "outbound": "b"},
            {"domain_regex": "^ads?\\.", "outbound": "c"}]"#,
    );
    assert_eq!(Connection::to("exact.example:80").route(&rules), to("a"));
    assert_eq!(
        Connection::to("sub.example:80").route(&rules),
        Decision::Default,
        "a dotted suffix wants a subdomain"
    );
    assert_eq!(Connection::to("a.sub.example:80").route(&rules), to("a"));
    assert_eq!(
        Connection::to("upper.example:80").route(&rules),
        to("a"),
        "entries are lowercased, as the name they are matched against"
    );
    assert_eq!(Connection::to("www.YouTube.com:443").route(&rules), to("b"));
    assert_eq!(Connection::to("www.youtube.com:443").route(&rules), to("b"));
    assert_eq!(Connection::to("ad.example:443").route(&rules), to("c"));
}

#[test]
fn a_capital_beyond_ascii_matches_as_the_name() {
    let rules = rules(
        r#"[{"domain_suffix": "ПРИМЕР.рф", "outbound": "a"},
            {"domain_keyword": "ТРУБА", "outbound": "b"}]"#,
    );
    assert_eq!(Connection::to("www.пример.рф:443").route(&rules), to("a"));
    assert_eq!(Connection::to("www.Пример.рф:443").route(&rules), to("a"));
    assert_eq!(Connection::to("труба.example:443").route(&rules), to("b"));
}

#[test]
fn a_fully_qualified_name_matches_as_the_name() {
    let rules = rules(
        r#"[{"domain": "exact.example", "domain_suffix": "sub.example", "outbound": "a"},
            {"domain_keyword": "Tube", "outbound": "b"},
            {"domain_regex": "example$", "outbound": "c"}]"#,
    );
    assert_eq!(Connection::to("exact.example.:80").route(&rules), to("a"));
    assert_eq!(Connection::to("sub.example.:80").route(&rules), to("a"));
    assert_eq!(Connection::to("www.sub.example.:80").route(&rules), to("a"));
    assert_eq!(
        Connection::to("198.51.100.1:443")
            .sniffed("tls", "WWW.Sub.Example.")
            .route(&rules),
        to("a"),
        "sniffed"
    );
    assert_eq!(Connection::to("youtube.com.:443").route(&rules), to("b"));
    assert_eq!(Connection::to("other.example.:443").route(&rules), to("c"));
    assert_eq!(Connection::to(".:443").route(&rules), Decision::Default);
}

#[test]
fn invert_and_logical_rules() {
    let rules = rules(
        r#"[{"port": 443, "invert": true, "outbound": "not443"},
            {"type": "logical", "mode": "and", "rules": [{"domain_suffix": "example.com"}, {"port": 443, "invert": true}],
             "outbound": "never"},
            {"type": "logical", "mode": "or", "rules": [{"domain_suffix": "a.example"}, {"domain_suffix": "b.example"}],
             "invert": true, "outbound": "neither"}]"#,
    );
    assert_eq!(Connection::to("example.com:80").route(&rules), to("not443"));
    assert_eq!(
        Connection::to("example.com:443").route(&rules),
        to("neither")
    );
    assert_eq!(
        Connection::to("b.example:443").route(&rules),
        Decision::Default
    );
}

#[test]
fn route_options_change_what_later_rules_see() {
    let rules = rules(
        r#"[{"port": 8080, "action": "route-options", "override_port": 80, "udp": {"timeout": "5s"}, "reload": "keep"},
            {"port": 80, "outbound": "web"}]"#,
    );
    let connection = Connection::to("192.0.2.1:8080");
    let (decision, evaluation, routed) = walk(rules.as_ref(), &connection.metadata, None);
    assert_eq!(decision, to("web"));
    assert_eq!(
        routed.destination,
        Destination::Socket("192.0.2.1:80".parse().unwrap())
    );
    assert_eq!(
        routed.learned().original_destination,
        Some(connection.metadata.destination)
    );
    assert_eq!(
        (evaluation.udp_timeout, evaluation.reload),
        (Some(Duration::from_secs(5)), Some(ReloadPolicy::Keep))
    );
    assert_eq!(evaluation.rule, Some(1));
    let (again, evaluation, _) = walk(rules.as_ref(), &routed, None);
    assert_eq!(again, to("web"));
    assert_eq!(
        evaluation.reload,
        Some(ReloadPolicy::Keep),
        "a routed connection is walked again from where it came in"
    );
}

#[test]
fn sniff_bypass_and_reject() {
    let rules = rules(
        r#"[{"action": "sniff"},
            {"action": "bypass"},
            {"protocol": "bittorrent", "action": "reject", "method": "drop"},
            {"protocol": "quic", "action": "reject"},
            {"domain_suffix": "example.com", "action": "bypass", "outbound": "a"}]"#,
    );
    assert_eq!(
        Connection::to("192.0.2.1:6881")
            .sniffed("bittorrent", "")
            .route(&rules),
        Decision::Reject(RejectMethod::Drop)
    );
    assert_eq!(
        Connection::to("192.0.2.1:443")
            .udp()
            .sniffed("quic", "x")
            .route(&rules),
        Decision::Reject(RejectMethod::Default)
    );
    assert_eq!(
        Connection::to("192.0.2.1:443")
            .sniffed("tls", "www.example.com")
            .route(&rules),
        to("a")
    );
}

#[test]
fn descriptions_follow_sing_box() {
    let rules = rules(
        r#"[{"port": [80, 443], "source_ip_cidr": "10.0.0.0/8", "domain_suffix": ["a", "b", "c", "d"], "inbound": "in", "network": "tcp", "outbound": "x"},
            {"type": "logical", "mode": "or", "rules": [{"protocol": "dns"}, {"port": 53}], "invert": true, "outbound": "x"},
            {"action": "sniff", "sniffer": ["tls", "quic"], "timeout": "1s"}]"#,
    );
    assert_eq!(
        rules.describe(0),
        "inbound=in network=tcp domain_suffix=[a b c...] source_ip_cidr=10.0.0.0/8 port=[80 443]"
    );
    assert_eq!(rules.action(0).to_string(), "route(x)");
    assert_eq!(rules.describe(1), "!(protocol=dns || port=53)");
    assert_eq!(rules.describe(2), "");
    assert_eq!(rules.action(2).to_string(), "sniff(tls,quic,1s)");
}

#[test]
fn errors_name_the_rule() {
    for (json, error) in [
        (
            r#"[{"type": "logical", "mode": "and", "rules": []}]"#,
            "parse rule[0]: missing conditions",
        ),
        (
            r#"[{"port": 1, "outbound": "a"}, {"ip_cidr": "300.0.0.0/8", "outbound": "a"}]"#,
            "parse rule[1]: ip_cidr: `300.0.0.0/8` is not an IP address or prefix",
        ),
        (
            r#"[{"port_range": "80", "outbound": "a"}]"#,
            "parse rule[0]: port_range: bad port range: 80",
        ),
        (
            r#"[{"ip_version": 5, "outbound": "a"}]"#,
            "parse rule[0]: invalid ip version: 5",
        ),
        (
            r#"[{"type": "logical", "mode": "xor", "rules": [{"port_range": "80"}], "outbound": "a"}]"#,
            "parse rule[0]: unknown logical mode: xor",
        ),
        (
            r#"[{"type": "logical", "mode": "or", "rules": [{"port": 1},
                {"type": "logical", "mode": "and", "rules": [{"port_range": "80"}]}], "outbound": "a"}]"#,
            "parse rule[0]: sub rule[1]: sub rule[0]: port_range: bad port range: 80",
        ),
        (
            r#"[{"action": "sniff", "sniffer": "smtp"}]"#,
            "parse rule[0]: action: unknown sniffer: smtp",
        ),
    ] {
        let got = ours_mod_router::compile(&options(json), &Default::default());
        assert_eq!(
            got.as_ref().err().map(String::as_str),
            Some(error),
            "{json}"
        );
    }
}

#[test]
fn dns_actions_read_as_sing_box_writes_them() {
    let rules = rules(
        r#"[{"protocol": "dns", "action": "hijack-dns"},
            {"domain": "a.example", "action": "resolve"},
            {"domain": "b.example", "action": "resolve", "server": "local", "strategy": "ipv4_only", "disable_cache": true, "rewrite_ttl": 60, "timeout": "2s", "client_subnet": "192.0.2.0/24"}]"#,
    );
    assert_eq!(rules.action(0).to_string(), "hijack-dns");
    assert_eq!(rules.action(1).to_string(), "resolve");
    assert_eq!(
        rules.action(2).to_string(),
        "resolve(local,ipv4_only,disable_cache,rewrite_ttl=60,timeout=2s,client_subnet=192.0.2.0/24)"
    );
    let mut dns = Connection::to("10.0.0.1:53");
    dns.metadata.learn().protocol = Some("dns");
    assert_eq!(
        walk(rules.as_ref(), &dns.metadata, None).0,
        Decision::HijackDns
    );
}

/// A connection from a process, a neighbour and an interface kind, as routing fills them in.
fn learned(
    mut connection: Connection,
    process: ours_api::Process,
    mac: [u8; 6],
    hostname: &str,
) -> Connection {
    let learned = connection.metadata.learn();
    learned.process = Some(Arc::new(process));
    learned.source_mac = Some(mac);
    learned.source_hostname = Some(hostname.into());
    learned.network_type = Some(ours_api::options::InterfaceType::WIFI);
    connection
}

fn curl() -> ours_api::Process {
    ours_api::Process {
        uid: 1000,
        user: Some("alice".into()),
        paths: vec!["/usr/bin/curl".into(), "/usr/bin/wget".into()],
    }
}

#[test]
fn neighbour_conditions_match_the_source() {
    let connection = || {
        learned(
            Connection::to("192.0.2.1:80"),
            curl(),
            [0x02, 0, 0, 0, 0, 1],
            "laptop",
        )
    };
    let compiled = rules(r#"[{"source_mac_address": "02:00:00:00:00:01", "outbound": "a"}]"#);
    assert_eq!(connection().route(&compiled), to("a"));
    let compiled = rules(r#"[{"source_mac_address": "02:00:00:00:00:02", "outbound": "a"}]"#);
    assert_eq!(connection().route(&compiled), Decision::Default);
    let compiled = rules(r#"[{"source_hostname": "laptop", "outbound": "a"}]"#);
    assert_eq!(connection().route(&compiled), to("a"));
    let compiled = rules(r#"[{"source_hostname": "desktop", "outbound": "a"}]"#);
    assert_eq!(connection().route(&compiled), Decision::Default);
}

#[test]
fn network_type_matches_the_default_interface() {
    let compiled = rules(r#"[{"network_type": "wifi", "outbound": "a"}]"#);
    assert_eq!(
        learned(Connection::to("192.0.2.1:80"), curl(), [0; 6], "").route(&compiled),
        to("a")
    );
    let compiled = rules(r#"[{"network_type": ["ethernet", "cellular"], "outbound": "a"}]"#);
    assert_eq!(
        learned(Connection::to("192.0.2.1:80"), curl(), [0; 6], "").route(&compiled),
        Decision::Default
    );
    assert_eq!(
        Connection::to("192.0.2.1:80")
            .route(&rules(r#"[{"network_type": "wifi", "outbound": "a"}]"#)),
        Decision::Default,
        "no interface learned"
    );
}

#[test]
fn an_unavailable_mechanism_is_named_with_its_reason() {
    for (json, error) in [
        (
            r#"[{"clash_mode": "global", "outbound": "a"}]"#,
            "parse rule[0]: clash_mode: clash mode is not available until the clash API lands",
        ),
        (
            r#"[{"preferred_by": "wg", "outbound": "a"}]"#,
            "parse rule[0]: preferred_by: not implemented yet",
        ),
        (
            r#"[{"wifi_ssid": "home", "outbound": "a"}]"#,
            "parse rule[0]: wifi_ssid: Wi-Fi state is only supported on Android, Apple platforms and Windows",
        ),
        (
            r#"[{"network_is_expensive": true, "outbound": "a"}]"#,
            "parse rule[0]: network_is_expensive: the host does not report metered networks",
        ),
    ] {
        assert_eq!(compile_error(json), error, "{json}");
    }
}

#[test]
fn a_rule_needs_only_what_it_matches_on() {
    let metadata = Connection::to("192.0.2.1:80").metadata;
    assert_eq!(
        rules(r#"[{"port": 80, "outbound": "a"}]"#).needs(&metadata),
        ours_api::route::Needs::default()
    );
    assert!(
        rules(r#"[{"source_mac_address": "02:00:00:00:00:01", "outbound": "a"}]"#)
            .needs(&metadata)
            .neighbour
    );
    assert!(
        rules(r#"[{"network_type": "wifi", "outbound": "a"}]"#)
            .needs(&metadata)
            .network_type
    );
}

#[test]
fn a_learned_answer_is_not_looked_up_again() {
    let mut metadata = Connection::to("192.0.2.1:80").metadata;
    metadata.learn().source_mac = Some([0; 6]);
    assert!(
        !rules(r#"[{"source_mac_address": "02:00:00:00:00:01", "outbound": "a"}]"#)
            .needs(&metadata)
            .neighbour
    );
}

#[test]
fn an_interface_address_rule_is_refused_for_now() {
    assert_eq!(
        compile_error(r#"[{"default_interface_address": "192.0.2.0/24", "outbound": "a"}]"#),
        "parse rule[0]: default_interface_address: not implemented yet"
    );
}

#[test]
fn a_route_action_carries_its_network_strategy() {
    let rules = rules(
        r#"[{"port": 1, "outbound": "a", "interfaces": {"strategy": "fallback"}, "fallback_delay": 120}]"#,
    );
    let action = format!("{}", rules.action(0));
    assert!(action.contains("network-strategy=fallback"), "{action}");
    assert!(action.contains("fallback-delay=120ms"), "{action}");
}

#[test]
fn the_conditions_a_host_cannot_back_are_named() {
    // The compiler refuses what no mechanism can answer; the instance probes the ones a host
    // may lack. This is the list a configuration sees.
    for (json, error) in [
        (
            r#"[{"wifi_bssid": "02:00:00:00:00:01", "outbound": "a"}]"#,
            "parse rule[0]: wifi_bssid: Wi-Fi state is only supported on Android, Apple platforms and Windows",
        ),
        (
            r#"[{"network_is_constrained": true, "outbound": "a"}]"#,
            "parse rule[0]: network_is_constrained: the host does not report constrained networks",
        ),
        (
            r#"[{"preferred_by": "wg", "network_interface_address": {"wifi": "192.0.2.0/24"}, "outbound": "a"}]"#,
            "parse rule[0]: network_interface_address: not implemented yet",
        ),
        (
            r#"[{"interface_address": {"eth0": "192.0.2.0/24"}, "outbound": "a"}]"#,
            "parse rule[0]: interface_address: not implemented yet",
        ),
    ] {
        assert_eq!(compile_error(json), error, "{json}");
    }
}

#[test]
fn udp_options_accumulate_across_route_options_and_final_route() {
    let rules = rules(
        r#"[
        {"action":"route-options","udp":{"connect":true}},
        {"action":"route-options","udp":{"connect":false,"disable_domain_unmapping":true}},
        {"outbound":"direct"}
    ]"#,
    );
    let mut metadata = Connection::to("echo.example:9000").udp().metadata;
    let mut evaluation = ours_api::route::Evaluation::default();
    let ours_route_api::walk::Step::Done(decision) =
        ours_route_api::walk::step(&mut evaluation, rules.as_ref(), &mut metadata, None)
    else {
        panic!("unexpected routing step");
    };
    assert_eq!(decision, to("direct"));
    assert_eq!(rules.action(0).to_string(), "route-options(udp-connect)");
    assert!(metadata.udp_connect);
    assert!(metadata.udp_disable_domain_unmapping);
}
