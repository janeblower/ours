//! Measures the route rules' hot path: the time of walking the rules for one connection. Run with `cargo run --release -p ours-mod-router --example rules_walk`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use ours_api::{Destination, Metadata, Network};
use ours_route_api::walk::walk;

/// A configuration of the shape a router runs: a few rules by port and network, lists of domain
/// suffixes and keywords, address lists, a logical rule and inline rule-sets.
/// `extra` is one more rule, before the lists.
fn configuration(extra: &str) -> String {
    let suffixes: Vec<String> = (0..200)
        .map(|index| format!("\"site{index}.example\""))
        .collect();
    let keywords: Vec<String> = (0..20).map(|index| format!("\"track{index}\"")).collect();
    let cidrs: Vec<String> = (0..200)
        .map(|index| format!("\"45.{}.{}.0/24\"", index / 16, index % 16 * 16))
        .collect();
    let set_suffixes: Vec<String> = (0..2000)
        .map(|index| format!("\"cdn{index}.example\""))
        .collect();
    let set_cidrs: Vec<String> = (0..2000)
        .map(|index| format!("\"46.{}.{}.0/24\"", index / 256, index % 256))
        .collect();
    format!(
        r#"{{"outbounds": [{{"type": "direct", "tag": "direct"}}, {{"type": "direct", "tag": "proxy"}}],
            "route": {{
              "rule_set": [
                {{"type": "inline", "tag": "domains", "rules": [{{"domain_suffix": [{}]}}]}},
                {{"type": "inline", "tag": "addresses", "rules": [{{"ip_cidr": [{}]}}]}}],
              "rules": [
                {{"port": 53, "action": "hijack-dns"}},
                {{"network": "udp", "port": 443, "action": "reject"}},
                {{"ip_is_private": true, "outbound": "direct"}},{extra}
                {{"domain_suffix": [{}], "outbound": "proxy"}},
                {{"domain_keyword": [{}], "action": "reject"}},
                {{"ip_cidr": [{}], "outbound": "direct"}},
                {{"type": "logical", "mode": "and", "rules": [{{"network": "tcp"}}, {{"port_range": "8000:9000"}}], "outbound": "direct"}},
                {{"rule_set": "domains", "outbound": "proxy"}},
                {{"rule_set": "addresses", "outbound": "proxy"}},
                {{"source_ip_cidr": "192.168.50.0/24", "outbound": "proxy"}}],
              "final": "direct"}}}}"#,
        set_suffixes.join(","),
        set_cidrs.join(","),
        suffixes.join(","),
        keywords.join(","),
        cidrs.join(","),
    )
}

fn compile(extra: &str) -> Arc<dyn ours_api::route::Rules> {
    let mut written: ours_mod_router::options::RouteRules =
        ours_codec::section(configuration(extra).as_bytes(), "route")
            .expect("the configuration decodes");
    let scope = ours_route_api::rules::Detached(&[&ours_mod_rule_process::MODULE]);
    for rule in &mut written.rules {
        rule.resolve(&scope)
            .expect("the module reads its condition");
    }
    let cell = ours_api::DnsCell::new();
    let direct = ours_mod_direct::build(
        "direct",
        &Default::default(),
        0,
        &cell,
        &ours_mod_dial::Factory,
    )
    .expect("a direct outbound");
    let tagged = HashMap::new();
    let outbounds = ours_api::Outbounds {
        tagged: &tagged,
        default: &direct,
    };
    let tls = ours_tls_options::Tls::new(
        ours_mod_tls::Certificates::new(None).expect("the default certificate store"),
    );
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &cell,
        services: &ours_api::Services::of(Arc::new(tls)),
        host: None,
    };
    let mut rule_sets: HashMap<String, Arc<dyn ours_api::RuleSet>> = HashMap::new();
    for rule_set in &written.rule_set {
        let tag = rule_set
            .tag
            .iter()
            .next()
            .expect("a tagged rule-set")
            .clone();
        rule_sets.insert(
            tag.clone(),
            ours_mod_router::build_from_options(&tag, rule_set, &outbounds, &cx)
                .expect("the rule-set builds"),
        );
    }
    ours_mod_router::compile(&written.rules, &rule_sets).expect("the rules compile")
}

const ROUNDS: u32 = 300_000;

fn measure(name: &str, rules: &dyn ours_api::route::Rules, metadata: &Metadata) {
    for _ in 0..ROUNDS / 10 {
        std::hint::black_box(walk(rules, std::hint::black_box(metadata), None));
    }
    let started = Instant::now();
    for _ in 0..ROUNDS {
        std::hint::black_box(walk(rules, std::hint::black_box(metadata), None));
    }
    let elapsed = started.elapsed();
    println!(
        "{name:<44} {:>10.1}",
        elapsed.as_nanos() as f64 / f64::from(ROUNDS)
    );
}

fn main() {
    let rules = compile("");
    // The same rules and one with a condition another module adds.
    let extended =
        compile(r#"{"extensions": {"process_name": ["curl", "wget"]}, "outbound": "proxy"},"#);

    let source: SocketAddr = "192.0.2.10:40000".parse().expect("an address");
    let domain = |name: &str, port| Destination::Domain(name.into(), port);
    let socket = |text: &str| Destination::Socket(text.parse().expect("an address"));
    let probes = [
        (
            "a suffix of the rules, early",
            Network::Tcp,
            domain("www.site7.example", 443),
        ),
        (
            "a suffix of a rule-set",
            Network::Tcp,
            domain("img.cdn1999.example", 443),
        ),
        (
            "an address of the rules",
            Network::Tcp,
            socket("45.12.0.9:443"),
        ),
        (
            "an address of a rule-set",
            Network::Tcp,
            socket("46.7.200.9:443"),
        ),
        (
            "a domain no rule has",
            Network::Tcp,
            domain("nothing.invalid", 443),
        ),
        (
            "an address no rule has",
            Network::Udp,
            socket("203.0.113.9:5000"),
        ),
    ];
    println!("{:<44} {:>10}", "connection", "ns/walk");
    for (name, network, destination) in probes {
        measure(
            name,
            rules.as_ref(),
            &Metadata::new("in".into(), "mixed", network, source, destination),
        );
    }
    let mut metadata = Metadata::new(
        "in".into(),
        "mixed",
        Network::Tcp,
        source,
        domain("nothing.invalid", 443),
    );
    measure(
        "no rule has; a module's condition, no process",
        extended.as_ref(),
        &metadata,
    );
    metadata.learn().process = Some(Arc::new(ours_api::Process {
        uid: 1000,
        user: None,
        paths: vec!["/usr/bin/ssh".into()],
    }));
    measure(
        "no rule has; a module's condition, a process",
        extended.as_ref(),
        &metadata,
    );
}
