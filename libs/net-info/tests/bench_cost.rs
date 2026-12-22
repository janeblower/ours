//! The cost of the host lookups, ignored unless asked for:
//!
//!     cargo test --release -p ours-net-info --test integration bench_cost:: -- --ignored --nocapture

use std::time::Instant;

#[test]
#[ignore = "manual timing benchmark"]
fn lookup_cost() {
    let network = ours_net_info::Network::new().unwrap();
    let iterations = 50;
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = network.process(
            ours_net_info::Protocol::Tcp,
            "127.0.0.1:1".parse().unwrap(),
            Some("127.0.0.1:2".parse().unwrap()),
        );
    }
    println!(
        "an inet_diag query with a /proc walk: {:.0} us",
        start.elapsed().as_micros() as f64 / f64::from(iterations)
    );
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = ours_net_info::netlink::neighbours();
    }
    println!(
        "the neighbour table: {:.0} us",
        start.elapsed().as_micros() as f64 / f64::from(iterations)
    );
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = ours_net_info::netlink::addresses_of("lo");
    }
    println!(
        "one interface's addresses: {:.0} us",
        start.elapsed().as_micros() as f64 / f64::from(iterations)
    );
}
