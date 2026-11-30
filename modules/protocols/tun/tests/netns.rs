//! What the kernel holds after `auto_route` and `auto_redirect` are applied, printed by `ip` and
//! `nft` and compared with the references in `data/`, which follow sing-box 1.14's listings
//! without its nfqueue pre-matching. These change routing and netfilter state, so they run only
//! inside a network namespace of their own, with `OURS_NETNS_TESTS=1`:
//!
//! `cargo test -p ours-mod-tun --test netns --no-run` and then
//! `unshare -rn sh -c 'ip link set lo up && OURS_NETNS_TESTS=1 "$1" --ignored --test-threads 1' sh /path/to/test-binary`.

use std::process::Command;

use ours_codec::types::{Addr, IpAddr, IpPrefix, Listable, Prefix};
use ours_mod_tun::options::TunInboundOptions;
use ours_mod_tun::{Settings, redirect, route};

fn require_netns_opt_in() {
    assert_eq!(
        std::env::var("OURS_NETNS_TESTS").as_deref(),
        Ok("1"),
        "run only inside an isolated network namespace with OURS_NETNS_TESTS=1"
    );
}

fn run(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().expect("run");
    assert!(
        output.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn prefixes(texts: &[&str]) -> Listable<Prefix> {
    Listable(
        texts
            .iter()
            .map(|text| Prefix(IpPrefix::parse(text).unwrap()))
            .collect(),
    )
}

fn strings(texts: &[&str]) -> Listable<String> {
    Listable(texts.iter().map(|text| text.to_string()).collect())
}

/// The listing without the counters, which differ from run to run.
fn listing() -> String {
    run("nft", &["list", "table", "inet", redirect::TABLE])
        .lines()
        .map(|line| {
            line.replace("counter packets 0 bytes 0 ", "")
                .trim_end()
                .to_string()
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

fn local() -> Vec<(std::net::IpAddr, u8)> {
    [
        "127.0.0.0/8",
        "172.19.0.0/30",
        "192.168.1.0/24",
        "::1/128",
        "fd00:1::/64",
        "fdfe:dcba:9876::/126",
    ]
    .iter()
    .map(|text| {
        let (address, prefix) = text.split_once('/').unwrap();
        (address.parse().unwrap(), prefix.parse().unwrap())
    })
    .collect()
}

/// sing-box's `c5`: both families, include fields, loopback addresses and `exclude_mptcp`.
#[test]
#[ignore = "changes network state; requires an isolated netns and OURS_NETNS_TESTS=1"]
fn auto_redirect_with_include_fields() {
    require_netns_opt_in();
    let options = TunInboundOptions {
        address: prefixes(&["172.19.0.1/30", "fdfe:dcba:9876::1/126"]),
        auto_route: true,
        auto_redirect: true,
        include_interface: strings(&["eth0", "lan1"]),
        include_uid: Listable(vec![1000]),
        include_uid_range: strings(&["2000:2010"]),
        exclude_uid: Listable(vec![2005]),
        include_mac_address: strings(&["00:11:22:33:44:55"]),
        loopback_address: Listable(vec![
            Addr(IpAddr::parse("10.7.0.1").unwrap()),
            Addr(IpAddr::parse("fd00:7::1").unwrap()),
        ]),
        exclude_mptcp: true,
        route_address: prefixes(&["10.0.0.0/8"]),
        route_exclude_address: prefixes(&["10.1.0.0/16"]),
        ..TunInboundOptions::default()
    };
    let settings = Settings::new(&options).unwrap();
    redirect::write(&redirect::table(&redirect::Plan::new(
        &settings,
        "tun0",
        33503,
        local(),
    )))
    .unwrap();
    check("include.nft", &listing());
    redirect::delete_table().unwrap();
    assert!(!run("nft", &["list", "tables"]).contains(redirect::TABLE));
}

/// sing-box's `c6` and `c7`: IPv4 alone under `strict_route`, exclude fields and uid ranges.
#[test]
#[ignore = "changes network state; requires an isolated netns and OURS_NETNS_TESTS=1"]
fn auto_redirect_with_exclude_fields() {
    require_netns_opt_in();
    let options = TunInboundOptions {
        address: prefixes(&["172.19.0.1/30"]),
        auto_route: true,
        auto_redirect: true,
        strict_route: true,
        exclude_interface: strings(&["eth1"]),
        exclude_uid: Listable(vec![1005]),
        exclude_uid_range: strings(&["3000:3010"]),
        exclude_mac_address: strings(&["00:11:22:33:44:66"]),
        dns_mode: "disabled".into(),
        ..TunInboundOptions::default()
    };
    let settings = Settings::new(&options).unwrap();
    redirect::write(&redirect::table(&redirect::Plan::new(
        &settings,
        "tun0",
        34065,
        local(),
    )))
    .unwrap();
    check("exclude.nft", &listing());
    let mut plan = redirect::Plan::new(&settings, "tun0", 34065, local());
    plan.local.retain(|(address, _)| !address.is_loopback());
    redirect::write(&redirect::update_local(&plan)).unwrap();
    let set = run(
        "nft",
        &[
            "list",
            "set",
            "inet",
            redirect::TABLE,
            "inet4_local_address_set",
        ],
    );
    assert!(
        !set.contains("127.0.0.0/8") && set.contains("192.168.1.0/24"),
        "{set}"
    );
    redirect::delete_table().unwrap();
}

#[test]
#[ignore = "changes network state; requires an isolated netns and OURS_NETNS_TESTS=1"]
fn auto_route_writes_its_rules_and_removes_them() {
    require_netns_opt_in();
    run("ip", &["link", "add", "tun0", "type", "dummy"]);
    run("ip", &["link", "set", "tun0", "up"]);
    let index = ours_net_info::link::index("tun0").unwrap();
    let options = TunInboundOptions {
        address: prefixes(&["172.19.0.1/30", "fdfe:dcba:9876::1/126"]),
        auto_route: true,
        strict_route: true,
        exclude_uid: Listable(vec![0]),
        ..TunInboundOptions::default()
    };
    let settings = Settings::new(&options).unwrap();
    // A rule a crash left at a priority auto_route owns goes.
    run("ip", &["rule", "add", "priority", "9005", "lookup", "main"]);
    let applied = route::apply(&settings, "tun0", index).unwrap();
    check("rules4.txt", &run("ip", &["-4", "rule", "list"]));
    check("rules6.txt", &run("ip", &["-6", "rule", "list"]));
    assert!(run("ip", &["route", "show", "table", "2022"]).contains("default dev tun0"));
    route::remove(&applied);
    assert!(!run("ip", &["-4", "rule", "list"]).contains("2022"));
    assert!(!run("ip", &["-6", "rule", "list"]).contains("2022"));
    run("ip", &["link", "del", "tun0"]);
}
