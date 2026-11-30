//! The table as the kernel holds it, printed by `nft list table` and compared with the
//! reference in `data/`. These change netfilter state, so they run only inside a network
//! namespace of their own, with `OURS_NETNS_TESTS=1`:
//!
//! `cargo test -p ours-auto-nft --test netns --no-run` and then
//! `unshare -rn sh -c 'ip link set lo up && OURS_NETNS_TESTS=1 "$1" --ignored --test-threads 1' sh /path/to/test-binary`.

use std::net::IpAddr;
use std::process::Command;

use ours_auto_nft::{AutoNft, Element, Plan};
use ours_net_info::conntrack;

fn require_netns_opt_in() {
    assert_eq!(
        std::env::var("OURS_NETNS_TESTS").as_deref(),
        Ok("1"),
        "run only inside an isolated network namespace with OURS_NETNS_TESTS=1"
    );
}

fn nft(args: &[&str]) -> String {
    let output = Command::new("nft").args(args).output().expect("run nft");
    assert!(
        output.status.success(),
        "nft {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn ip(args: &[&str]) -> String {
    let output = Command::new("ip").args(args).output().expect("run ip");
    String::from_utf8(output.stdout).unwrap()
}

fn range(first: &str, last: &str) -> (IpAddr, IpAddr) {
    (first.parse().unwrap(), last.parse().unwrap())
}

fn plan() -> Plan {
    Plan {
        interfaces: vec!["br-lan".into(), "wg0".into()],
        port: 7895,
        router: true,
        dns_port: Some(5353),
        router_dns_port: Some(5353),
        exclude: vec![
            range("192.168.1.50", "192.168.1.50"),
            range("192.168.1.64", "192.168.1.79"),
            range("fd00::5", "fd00::5"),
        ],
        mark: 0x100_0000,
        mask: 0x300_0000,
        route_table: 100,
    }
}

fn elements() -> Vec<Element> {
    let any4 = range("0.0.0.0", "255.255.255.255");
    vec![
        Element {
            source: any4,
            destination: range("198.18.0.0", "198.19.255.255"),
            protocol: 6,
            ports: (0, 65535),
        },
        Element {
            source: any4,
            destination: range("198.18.0.0", "198.19.255.255"),
            protocol: 17,
            ports: (0, 65535),
        },
        Element {
            source: range("192.168.1.10", "192.168.1.10"),
            destination: range("203.0.113.0", "203.0.113.255"),
            protocol: 6,
            ports: (443, 443),
        },
        Element {
            source: range("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            destination: range("fc00::", "fc00:3fff:ffff:ffff:ffff:ffff:ffff:ffff"),
            protocol: 17,
            ports: (1000, 2000),
        },
    ]
}

/// The listing without the handles and counters that differ from run to run.
fn listing() -> String {
    let text = nft(&["list", "table", "inet", "ours"]);
    text.lines()
        .map(|line| {
            let line = match line.find(" counter packets") {
                Some(at) => {
                    let rest = &line[at + 1..];
                    let after = rest.splitn(6, ' ').nth(5).unwrap_or("");
                    format!("{} counter {after}", &line[..at])
                }
                None => line.to_string(),
            };
            line.trim_end().to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn check(name: &str, got: &str) {
    let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("OURS_UPDATE_REFERENCE").is_some() {
        std::fs::write(&path, format!("{got}\n")).unwrap();
    }
    let want = std::fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(got.trim_end(), want.trim_end(), "{name}");
}

#[test]
#[ignore = "changes network state; requires an isolated netns and OURS_NETNS_TESTS=1"]
fn the_kernel_holds_the_table_nft_prints() {
    require_netns_opt_in();
    let auto = AutoNft::new();
    let change = auto.apply(&plan(), elements(), false).unwrap();
    assert!(change.rebuilt);
    check("table.nft", &listing());
    let rules = ip(&["-4", "rule", "list"]);
    assert!(
        rules.contains("104:\tfrom all fwmark 0x1000000/0x3000000 iif lo lookup main"),
        "{rules}"
    );
    assert!(
        rules.contains("105:\tfrom all fwmark 0x1000000/0x1000000 lookup 100"),
        "{rules}"
    );
    assert!(ip(&["-4", "route", "show", "table", "100"]).contains("local default dev lo"));
    assert!(ip(&["-6", "route", "show", "table", "100"]).contains("local default dev lo"));

    // Only the sets change while the plan stays.
    let fewer = elements()[..2].to_vec();
    let change = auto.apply(&plan(), fewer, false).unwrap();
    assert!(change.updated && !change.rebuilt);
    let text = nft(&["list", "set", "inet", "ours", "capture4"]);
    assert!(
        !text.contains("203.0.113.0/24") && text.contains("198.18.0.0/15"),
        "{text}"
    );
    assert!(!nft(&["list", "set", "inet", "ours", "capture6"]).contains("fc00"));

    // Another plan replaces the table and the routing.
    let mut other = plan();
    other.router = false;
    other.dns_port = None;
    other.router_dns_port = None;
    other.route_table = 200;
    auto.apply(&other, elements(), false).unwrap();
    check("table-lan.nft", &listing());
    let rules = ip(&["-4", "rule", "list"]);
    assert!(
        !rules.contains("lookup 100") && rules.contains("lookup 200"),
        "{rules}"
    );

    auto.remove().unwrap();
    assert!(!nft(&["list", "tables"]).contains("ours"));
    assert!(!ip(&["-4", "rule", "list"]).contains("lookup 200"));
}

#[test]
#[ignore = "changes network state; requires an isolated netns and OURS_NETNS_TESTS=1"]
fn a_table_left_behind_is_replaced() {
    require_netns_opt_in();
    nft(&["add", "table", "inet", "ours"]);
    nft(&["add", "chain", "inet", "ours", "stale"]);
    let auto = AutoNft::new();
    auto.apply(&plan(), Vec::new(), false).unwrap();
    assert!(!listing().contains("stale"));
    ours_auto_nft::clean(&plan()).unwrap();
    assert!(!nft(&["list", "tables"]).contains("ours"));
}

#[test]
#[ignore = "changes network state; requires an isolated netns and OURS_NETNS_TESTS=1"]
fn conntrack_entries_are_listed() {
    require_netns_opt_in();
    // Any traffic makes entries once a table uses conntrack.
    let auto = AutoNft::new();
    auto.apply(&plan(), elements(), false).unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.send_to(b"x", "127.0.0.1:9").unwrap();
    let flows = conntrack::flows().unwrap();
    let flow = flows
        .iter()
        .find(|flow| flow.port == 9 && flow.protocol == 17)
        .expect("the entry of the datagram");
    assert_eq!(conntrack::delete(std::slice::from_ref(flow)).unwrap(), 1);
    assert_eq!(conntrack::delete(std::slice::from_ref(flow)).unwrap(), 0);
    auto.remove().unwrap();
}
