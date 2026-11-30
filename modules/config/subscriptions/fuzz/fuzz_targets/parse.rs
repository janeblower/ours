//! Reads a downloaded subscription of any format: share links, Xray JSON or Clash YAML. Reading
//! twice gives the same result; every server names a host and a port in 1..=65535 (or port
//! ranges), its detour and the group members point at other entries, and everything left out has
//! a label and a reason.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_json::Value;
use ours_mod_subscriptions::{Error, Grouped, Parsed, parse};

fn member<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(members) => members
            .iter()
            .find(|member| member.key == key)
            .map(|member| &member.value.value),
        _ => None,
    }
}

fn check_server(server: &str, ranged: bool) {
    assert!(!server.is_empty());
    let (host, port) = if let Some(rest) = server.strip_prefix('[') {
        let (host, rest) = rest.rsplit_once(']').expect("bracketed host");
        assert!(
            host.split('%')
                .next()
                .unwrap()
                .parse::<std::net::Ipv6Addr>()
                .is_ok(),
            "{server:?}"
        );
        (host, rest.strip_prefix(':'))
    } else {
        match server.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            _ => (server, None),
        }
    };
    assert!(!host.is_empty(), "{server:?}");
    match port {
        Some(port) => {
            let port: u32 = port.parse().unwrap_or(0);
            assert!((1..=65535).contains(&port), "{server:?}");
        }
        None => assert!(ranged, "{server:?} has no port"),
    }
}

fn check(parsed: &Parsed) {
    assert!(!parsed.format.is_empty());
    for (index, server) in parsed.servers.iter().enumerate() {
        let protocol = server.protocol();
        let block = member(&server.outbound, protocol).expect("protocol block");
        if let Some(Value::String(address)) = member(block, "server") {
            let ranged = member(block, "server_ports").is_some();
            check_server(address, ranged);
        }
        if let Some(detour) = server.detour {
            assert!(detour < parsed.servers.len() && detour != index);
        }
    }
    for group in &parsed.groups {
        for member in &group.members {
            match *member {
                Grouped::Server(at) => assert!(at < parsed.servers.len()),
                Grouped::Group(at) => assert!(at < parsed.groups.len()),
            }
        }
    }
    for skipped in &parsed.skipped {
        assert!(!skipped.label.is_empty() && !skipped.reason.is_empty());
    }
}

fuzz_target!(|data: &[u8]| {
    let first = parse(data, &|_| true);
    assert_eq!(first, parse(data, &|_| true));
    match &first {
        Ok(parsed) => {
            assert!(!parsed.servers.is_empty());
            check(parsed);
        }
        Err(Error::NoneImported { skipped, .. }) => {
            assert!(!skipped.is_empty());
            for skipped in skipped {
                assert!(!skipped.label.is_empty() && !skipped.reason.is_empty());
            }
        }
        Err(_) => {}
    }
    if let Ok(narrow) = parse(data, &|kind| kind != "vless") {
        assert!(
            narrow
                .servers
                .iter()
                .all(|server| server.protocol() != "vless")
        );
        check(&narrow);
    }
});
