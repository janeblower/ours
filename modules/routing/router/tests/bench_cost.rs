//! The cost of deciding a connection with the new conditions, ignored unless asked for:
//!
//!     cargo test --release -p ours-mod-router --test integration bench_cost:: -- --ignored --nocapture
//!
//! The walk itself is what a connection pays; the host lookups behind process, neighbour and
//! interface conditions are made only when a rule needs them, and their cost is the netlink or
//! `/proc` round trip the crate's own tests measure.
#[test]
#[ignore = "manual timing benchmark"]
fn decision_cost() {
    let written: ours_mod_router::options::RouteRules = ours_codec::section(
        br#"{"route": {"rules": [
        {"action": "sniff"},
        {"domain_suffix": "blocked.example", "action": "reject"},
        {"port": 9999, "action": "route-options", "override_port": 8080},
        {"port": 8081, "action": "reject"},
        {"source_mac_address": "02:00:00:00:00:01", "action": "reject"},
        {"network_type": "wifi", "action": "reject"},
        {"outbound": "direct"}
    ], "final": "direct"}}"#,
        "route",
    )
    .unwrap();
    let rules = ours_mod_router::compile(&written.rules, &Default::default()).unwrap();
    let metadata = ours_api::Metadata::new(
        "in".into(),
        "tproxy",
        ours_api::Network::Tcp,
        "10.200.1.10:40000".parse().unwrap(),
        ours_api::Destination::Socket("203.0.113.10:8080".parse().unwrap()),
    );
    let iterations = 200_000;
    let start = std::time::Instant::now();
    for _ in 0..iterations {
        let _ = ours_route_api::walk::walk(rules.as_ref(), &metadata, None);
    }
    let elapsed = start.elapsed();
    println!(
        "walk of 7 rules: {:.0} ns/connection",
        elapsed.as_nanos() as f64 / f64::from(iterations)
    );
    let start = std::time::Instant::now();
    for _ in 0..iterations {
        let _ = rules.needs(&metadata);
    }
    println!(
        "needs: {:.0} ns/connection",
        start.elapsed().as_nanos() as f64 / f64::from(iterations)
    );
}
