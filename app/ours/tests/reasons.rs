//! What the Admin API tells of traffic, against the real binary: who refused or failed a
//! connection, what a DNS flow asked for, where a rule is written, what a group lost, and the
//! history that outlives a restart.
#![cfg(all(
    feature = "direct-outbound",
    feature = "http-outbound",
    feature = "vless-outbound",
    feature = "mixed",
    feature = "adblock",
    feature = "dns-udp",
    feature = "group",
    feature = "subscriptions",
    feature = "sub-links",
    feature = "cache",
    feature = "dashboard"
))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use ours_json::Value;

use crate::dashboard::{Running, apply, directory};

const TIMEOUT: Duration = Duration::from_secs(10);

fn get<'a>(value: &'a Value, key: &str) -> &'a Value {
    static NONE: Value = Value::Null;
    let Value::Object(members) = value else {
        return &NONE;
    };
    members
        .iter()
        .find(|member| member.key == key)
        .map_or(&NONE, |member| &member.value.value)
}

fn items(value: &Value) -> Vec<&Value> {
    match value {
        Value::Array(items) => items.iter().map(|item| &item.value).collect(),
        _ => Vec::new(),
    }
}

/// `value` on one line, to compare with what is expected.
fn text(value: &Value) -> String {
    let mut text = String::new();
    ours_json::write_compact(&mut text, value);
    text.trim_matches('"').to_string()
}

/// Checks that the description of the API has every member of `value` in its `schema`.
fn described(value: &Value, schema: &str) {
    let description = include_str!("../../../docs/usage/admin-api.json");
    let description = ours_json::parse(description.as_bytes()).unwrap().value;
    let schema_of = get(get(get(&description, "components"), "schemas"), schema);
    let Value::Object(members) = value else {
        panic!("{schema}: {}", text(value))
    };
    for member in members {
        let known = get(get(schema_of, "properties"), &member.key);
        assert!(
            *known != Value::Null,
            "{schema}: `{}` is not described",
            member.key
        );
    }
}

fn answer(running: &Running, path: &str) -> Value {
    let (status, body) = running.request("GET", path, "");
    assert!(status.contains(" 200 "), "GET {path}: {status} {body}");
    ours_json::parse(body.as_bytes()).unwrap().value
}

/// What `find` makes of an answer, once it makes something.
fn wait<T>(running: &Running, path: &str, find: impl Fn(&Value) -> Option<T>) -> T {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let value = answer(running, path);
        if let Some(found) = find(&value) {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "GET {path}: {}\n{}",
            ours_json::to_string_pretty(&value),
            running.log.lock().unwrap().join("\n")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The log once it has `line`: it is read from a pipe, after the dashboard may have shown what the
/// line tells of.
fn logged(running: &Running, line: &str) -> String {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let log = running.log.lock().unwrap().join("\n");
        if log.contains(line) {
            return log;
        }
        assert!(Instant::now() < deadline, "no `{line}` in {log}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The fields `keys` of the last connection to `destination`, once it is over.
fn over(running: &Running, destination: &str, keys: &[&str]) -> Vec<String> {
    wait(running, "connections", |answer| {
        let connection = items(get(answer, "connections"))
            .into_iter()
            .find(|c| text(get(c, "destination")) == destination)
            .filter(|c| text(get(c, "closed")) == "true")?;
        Some(keys.iter().map(|key| text(get(connection, key))).collect())
    })
}

/// Asks the mixed inbound for `target` and sends a few bytes through, whatever comes of it.
fn open(inbound: SocketAddr, target: &str) -> TcpStream {
    let mut stream = TcpStream::connect(inbound).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    write!(
        stream,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\nping"
    )
    .unwrap();
    stream
}

fn ask(server: SocketAddr, name: &str) -> UdpSocket {
    let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    socket.send_to(&query, server).unwrap();
    socket
}

fn free() -> SocketAddr {
    format!("127.0.0.1:{}", ours_testkit::free_port())
        .parse()
        .unwrap()
}

const REFUSE: &str = "    - match:\n        domain: refused.example\n      to: block\n";

#[test]
fn the_dashboard_tells_who_refused_or_failed_a_connection() {
    let directory = directory("reasons");
    let config = directory.join("config.yaml");
    std::fs::write(directory.join("servers.txt"), "# none\n").unwrap();
    let (inbound, dns, dead) = (free(), free(), free());
    // Takes the client's first bytes and closes, as a server that does not know the key.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = silent.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in silent.incoming() {
            let _ = stream.unwrap().read(&mut [0; 1024]);
        }
    });
    let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
    let source = format!(
        "inbounds:
  in:
    mixed:
      listen: {inbound}
outbounds:
  direct:
    direct:
  silent:
    vless:
      server: {server}
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
  dead:
    http:
      server: {dead}
subscriptions:
  local:
    file: {}
groups:
  main:
    members: [silent, dead]
  provider:
    members:
      match: local/*
adblock:
  enforce_on_route: true
  rules: ['||ads.example^']
dns:
  listen: {dns}
  timeout: 1s
  upstreams:
    isp:
      udp: {}
  rules:
    - match:
        domain: hidden.example
      to: block
    - match:
        domain_suffix: slow.example
      to:
        upstream: isp
  final:
    upstream: isp
route:
  rules:
{REFUSE}    - match:
        domain: empty.example
      to:
        group: provider
    - match:
        domain: dead.example
      to:
        outbound: dead
    - match:
        domain: silent.example
      to:
        group: main
  final:
    outbound: direct
",
        directory.join("servers.txt").display(),
        upstream.local_addr().unwrap(),
    );
    std::fs::write(&config, &source).unwrap();
    let running = Running::start(&config, false);

    let what = ["state", "blame", "warning"];
    let site = free();
    for (target, state, blame, warning) in [
        (
            "refused.example:80",
            "rejected",
            r#"{"by":"rule","index":3}"#.to_string(),
            "null",
        ),
        (
            "ads.example:80",
            "rejected",
            r#"{"by":"adblock","rule":"||ads.example^"}"#.to_string(),
            "null",
        ),
        (
            "empty.example:80",
            "failed",
            r#"{"by":"group","tag":"provider"}"#.to_string(),
            "null",
        ),
        (
            "dead.example:80",
            "failed",
            format!(r#"{{"by":"server","address":"{dead}","tag":"dead"}}"#),
            "null",
        ),
        (
            "silent.example:80",
            "closed",
            format!(r#"{{"by":"server","address":"{server}","tag":"silent"}}"#),
            "key",
        ),
        (
            &site.to_string(),
            "failed",
            format!(r#"{{"by":"site","address":"{site}","tag":"direct"}}"#),
            "null",
        ),
        (
            "www.slow.example:80",
            "failed",
            r#"{"by":"dns","upstream":"isp","rule":null}"#.to_string(),
            "null",
        ),
    ] {
        let _ = open(inbound, target).read_to_end(&mut Vec::new());
        let found = over(&running, target, &what);
        assert_eq!(
            found,
            [state, blame.as_str(), warning],
            "{target}: {:?}",
            over(&running, target, &["reason"])
        );
    }
    assert_eq!(
        over(&running, "empty.example:80", &["chain"]),
        [r#"["provider"]"#],
        "a group with nobody in it is named once"
    );

    // A flow of queries is live from the first one, counts its bytes and names what it asked.
    let hidden = ask(dns, "hidden.example");
    assert!(hidden.recv(&mut [0; 512]).unwrap() > 12);
    let of = |name: &'static str| {
        move |answer: &Value| {
            items(get(answer, "connections"))
                .into_iter()
                .find(|c| text(get(c, "queries")) == format!("[\"{name}\"]"))
                .cloned()
        }
    };
    let flow = wait(&running, "connections", of("hidden.example"));
    assert_eq!(text(get(&flow, "state")), "active");
    assert_ne!(text(get(&flow, "up")), "0");
    assert_ne!(text(get(&flow, "down")), "0");
    for _ in 0..2 {
        ask(dns, "a.slow.example");
    }
    let flow = wait(&running, "connections", |answer| {
        of("a.slow.example")(answer).filter(|c| text(get(c, "closed")) == "true")
    });
    assert_eq!(text(get(&flow, "state")), "error");
    assert_eq!(
        text(get(&flow, "blame")),
        r#"{"by":"dns","upstream":"isp","rule":1}"#
    );
    let events = answer(&running, "events");
    let lines = |level: &str, part: &str| {
        let events = items(&events).into_iter();
        events
            .filter(|e| text(get(e, "level")) == level)
            .filter(|e| text(get(e, "message")).contains(part))
            .count()
    };
    let failed = "dns: A a.slow.example: dns.rules[1], upstream `isp`: timeout after 1s";
    assert_eq!(lines("WARN", failed), 1, "one line for two queries");
    assert_eq!(
        lines("INFO", "dns: A hidden.example: refused by dns.rules[0]"),
        1
    );

    // The place of a rule is the one it had in the configuration that ran it.
    let place = |c: &[String]| (c[0].clone(), c[1].clone());
    let traced = |running: &Running| {
        wait(running, "connections", |answer| {
            let c = items(get(answer, "connections"))
                .into_iter()
                .find(|c| text(get(c, "destination")) == "refused.example:80")?
                .clone();
            let trace = get(&c, "trace");
            let places: Vec<_> = items(trace).iter().map(|t| text(get(t, "yaml"))).collect();
            Some(vec![text(get(&c, "revision")), places.join(" ")])
        })
    };
    assert_eq!(
        place(&traced(&running)),
        ("1".into(), "null null null 0".into())
    );
    let first = "    - match:\n        domain: other.example\n      to: block\n";
    apply(
        &running,
        &source.replace(REFUSE, &format!("{first}{REFUSE}")),
    );
    assert_eq!(
        place(&traced(&running)),
        ("1".into(), "null null null 0".into())
    );
    let _ = open(inbound, "refused.example:80").read_to_end(&mut Vec::new());
    let moved = wait(&running, "connections", |_| {
        Some(place(&traced(&running))).filter(|(revision, _)| revision == "2")
    });
    assert_eq!(moved.1, "null null null 0 1");
    let events = answer(&running, "events");
    let refusals: Vec<_> = items(&events)
        .into_iter()
        .filter(|e| text(get(e, "message")).contains("rejected by rule["))
        .map(|e| text(get(e, "yaml")))
        .collect();
    assert_eq!(refusals, ["1", "0"]);
    let ids: Vec<u64> = items(&events)
        .into_iter()
        .map(|e| text(get(e, "id")).parse().unwrap())
        .collect();
    assert!(ids.windows(2).all(|pair| pair[0] > pair[1]), "{ids:?}");

    for (path, list, schema) in [
        ("connections", "connections", "Connection"),
        ("status", "groups", "Group"),
        ("events", "", "Event"),
        ("traffic", "", "Traffic"),
    ] {
        let found = answer(&running, path);
        let entries = match (items(get(&found, list)), &found) {
            (entries, _) if !entries.is_empty() => entries,
            (_, Value::Array(_)) => items(&found),
            _ => vec![&found],
        };
        entries.iter().for_each(|entry| described(entry, schema));
    }

    // An empty group is listed, and told of once while nothing changes for it.
    let status = answer(&running, "status");
    let provider = items(get(&status, "groups"))
        .into_iter()
        .find(|group| text(get(group, "tag")) == "provider")
        .expect("the empty group is listed");
    assert_eq!(text(get(provider, "members")), "[]");
    assert_eq!(text(get(provider, "tcp")), "");
    let empty = "group `provider` is empty: it refuses new connections";
    let log = logged(&running, empty);
    assert_eq!(log.matches(empty).count(), 1, "{log}");

    let metrics = running.request("GET", "metrics", "").1;
    for line in [
        "ours_outbound_connections_total{outbound=\"main\"} 1",
        "ours_exit_connections_total{outbound=\"silent\"} 1",
        "ours_exit_errors_total{outbound=\"dead\"} 1",
    ] {
        assert!(
            metrics.lines().any(|l| l == line),
            "no `{line}` in {metrics}"
        );
    }
    assert!(!metrics.contains("ours_outbound_connections_total{outbound=\"silent\"}"));
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn a_chosen_server_that_leaves_its_subscription_is_told_of() {
    let directory = directory("gone");
    let config = directory.join("config.yaml");
    let servers = directory.join("servers.txt");
    let write = |names: &[&str]| {
        let lines: Vec<_> = names
            .iter()
            .map(|name| format!("http://127.0.0.1:1#{name}\n"))
            .collect();
        std::fs::write(&servers, lines.concat()).unwrap();
    };
    write(&["Japan", "Germany"]);
    std::fs::write(
        &config,
        format!(
            "outbounds:\n  direct:\n    direct:\nsubscriptions:\n  s:\n    file: {}\ngroups:\n  main:\n    members:\n      match: s/*\nroute:\n  final:\n    group: main\n",
            servers.display()
        ),
    )
    .unwrap();
    let running = Running::start(&config, false);
    let group = |tcp: &str, gone: &str| {
        wait(&running, "status", |status| {
            let group = items(get(status, "groups")).into_iter().next()?.clone();
            (text(get(&group, "tcp")) == tcp && text(get(&group, "gone")) == gone).then_some(())
        });
    };
    let select = |member: &str| {
        let revision = text(get(&answer(&running, "status"), "revision"));
        let body = format!(r#"{{"revision":"{revision}","group":"main","member":"{member}"}}"#);
        let (status, answer) = running.request("POST", "select", &body);
        assert!(status.contains(" 200 "), "{status} {answer}");
    };
    select("s/Germany");
    select("s/Japan");
    write(&["Germany"]);
    group("s/Germany", "s/Japan");
    write(&["Germany", "France"]);
    wait(&running, "status", |status| {
        text(get(status, "groups")).contains("France").then_some(())
    });
    group("s/Germany", "s/Japan");
    write(&["Germany", "Japan"]);
    group("s/Japan", "null");
    let back = "INFO group `main`: the selected `s/Japan` is back";
    let log = logged(&running, back);
    for line in [
        "WARN group `main`: the selected `s/Japan` is gone, `s/Germany` works",
        back,
    ] {
        assert_eq!(log.matches(line).count(), 1, "{log}");
    }
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn the_traffic_history_outlives_a_restart() {
    let directory = directory("traffic");
    let config = directory.join("config.yaml");
    let inbound = free();
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = target.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in target.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read_exact(&mut [0; 4]);
            let _ = stream.write_all(&[7; 5000]);
        }
    });
    std::fs::write(
        &config,
        format!(
            "cache:\n  path: {}\ninbounds:\n  in:\n    mixed:\n      listen: {inbound}\noutbounds:\n  direct:\n    direct:\ngroups:\n  main:\n    members: [direct]\nroute:\n  final:\n    group: main\n",
            directory.join("cache").display()
        ),
    )
    .unwrap();
    let mut running = Running::start(&config, false);
    let mut reply = Vec::new();
    open(inbound, &address.to_string())
        .read_to_end(&mut reply)
        .unwrap();
    over(&running, &address.to_string(), &["state"]);
    let today = |running: &Running, by: &str| {
        let traffic = answer(running, &format!("traffic?range=30d&by={by}"));
        assert_eq!(items(get(&traffic, "series")).len(), 30);
        assert_eq!(text(get(&traffic, "stored")), "true");
        text(get(&traffic, "names")) + &text(get(&traffic, "today"))
    };
    assert_eq!(today(&running, "client"), r#"["127.0.0.1"][4,5000]"#);
    assert_eq!(today(&running, "outbound"), r#"["direct"][4,5000]"#);
    let (status, error) = running.request("GET", "traffic?range=1h", "");
    assert!(
        status.contains(" 400 ") && error.contains("range: expected 24h, 7d or 30d"),
        "{status} {error}"
    );
    let pid = running.child.id().to_string();
    let killed = std::process::Command::new("kill").arg(&pid).status();
    assert!(killed.unwrap().success());
    running.child.wait().unwrap();
    drop(running);
    let running = Running::start(&config, false);
    assert_eq!(today(&running, "client"), r#"["127.0.0.1"][4,5000]"#);
    let _ = std::fs::remove_dir_all(&directory);
}
