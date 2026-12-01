//! Counts the heap allocations of fixed scenarios and checks them against `allocs.toml`.
//!
//!     cargo run -p ours-allocs [-- --update]
//!
//! Counts must match exactly; bytes and peak growth may move by the larger of 1 % and 4 KiB.
//! `--update` rewrites the snapshot. Every scenario runs on this thread with fixed inputs, once
//! to warm up and twice measured; the two measurements must agree.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt::Write as _;
use std::hint::black_box;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use ours_api::{Destination, Metadata, Network};
use ours_dns_wire::{Message, Name, Question, Record};
use ours_mod_adblock::engine::{self, Active, Engine};
use ours_mod_adblock::list::Compiled;
use ours_mod_adblock::syntax::Options;
use ours_sniff::{PacketState, Sniffed, Sniffer};

struct Counting;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static REALLOCS: AtomicUsize = AtomicUsize::new(0);
static DEALLOCS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grow(bytes: usize) {
    BYTES.fetch_add(bytes, Relaxed);
    let live = LIVE.fetch_add(bytes, Relaxed) + bytes;
    PEAK.fetch_max(live, Relaxed);
}

// SAFETY: every call goes to `System` with the caller's arguments; the counters only observe.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        grow(layout.size());
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        grow(layout.size());
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOCS.fetch_add(1, Relaxed);
        LIVE.fetch_sub(layout.size(), Relaxed);
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        REALLOCS.fetch_add(1, Relaxed);
        if new_size >= layout.size() {
            grow(new_size - layout.size());
        } else {
            LIVE.fetch_sub(layout.size() - new_size, Relaxed);
        }
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Counts {
    allocs: usize,
    reallocs: usize,
    deallocs: usize,
    bytes: usize,
    /// The most bytes live at once above what was live at the start.
    peak: usize,
}

fn measure(run: &dyn Fn()) -> Counts {
    let live = LIVE.load(Relaxed);
    PEAK.store(live, Relaxed);
    let (allocs, reallocs, deallocs, bytes) = (
        ALLOCS.load(Relaxed),
        REALLOCS.load(Relaxed),
        DEALLOCS.load(Relaxed),
        BYTES.load(Relaxed),
    );
    run();
    Counts {
        allocs: ALLOCS.load(Relaxed) - allocs,
        reallocs: REALLOCS.load(Relaxed) - reallocs,
        deallocs: DEALLOCS.load(Relaxed) - deallocs,
        bytes: BYTES.load(Relaxed) - bytes,
        peak: PEAK.load(Relaxed) - live,
    }
}

/// Lookups, walks and sniffs per measured run.
const N: usize = 1000;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn dns_response() -> Message {
    let name = Name::parse("www.example.com").unwrap();
    let target = Name::parse("www.example.com.cdn.example.net").unwrap();
    let mut query = Message::query(Question::new(name.clone(), ours_dns_wire::TYPE_A));
    query.id = 0x1234;
    let mut response = query;
    response.set_response(true);
    response.answers.push(Record {
        name,
        rtype: ours_dns_wire::TYPE_CNAME,
        class: ours_dns_wire::CLASS_INET,
        ttl: 300,
        data: target.wire().to_vec(),
    });
    for last in 1..=4 {
        response.answers.push(Record {
            name: target.clone(),
            rtype: ours_dns_wire::TYPE_A,
            class: ours_dns_wire::CLASS_INET,
            ttl: 60,
            data: vec![203, 0, 113, last],
        });
    }
    response.additionals.push(Record::opt(1232));
    response
}

/// AdGuard, hosts and plain-domain rules in the proportions of a large blocklist, with some
/// exceptions, `$important` and `$dnstype` rules and a few regular expressions.
fn blocklist(rules: usize) -> Vec<u8> {
    let mut list = String::from("! Title: synthetic\n");
    for i in 0..rules {
        match i % 10 {
            0..=5 => writeln!(list, "||ads{i}.example^"),
            6 => writeln!(list, "0.0.0.0 tracker{i}.example"),
            7 => writeln!(list, "plain{i}.example"),
            8 if i % 100 == 8 => writeln!(list, "/^ad[0-9]+\\.r{i}\\.example$/"),
            8 => writeln!(list, "@@||ok{i}.example^"),
            _ if i % 20 == 9 => writeln!(list, "||imp{i}.example^$important"),
            _ => writeln!(list, "||six{i}.example^$dnstype=AAAA"),
        }
        .unwrap();
    }
    list.into_bytes()
}

fn adblock() -> Engine {
    Engine::new(
        Arc::new(Options::default()),
        vec![Active {
            name: "synthetic".into(),
            allow: false,
            compiled: Arc::new(Compiled::compile(blocklist(10_000), false)),
        }],
    )
}

/// Names asked of the adblock engine and the router: a tenth listed, the rest not.
fn names() -> Vec<String> {
    (0..N)
        .map(|i| match i % 10 {
            0 => format!("ads{}.example", i * 10),
            1 => format!("sub.tracker{}.example", i * 10 + 6),
            _ => format!("www.site{i}.example.org"),
        })
        .collect()
}

fn route_rules() -> Arc<dyn ours_api::route::Rules> {
    let suffixes: Vec<String> = (0..1000).map(|i| format!("\"site{i}.example\"")).collect();
    let cidrs: Vec<String> = (0..256).map(|i| format!("\"10.{i}.0.0/16\"")).collect();
    let json = format!(
        r#"{{"route": {{"rules": [
            {{"action": "sniff"}},
            {{"domain_suffix": "blocked.example", "action": "reject"}},
            {{"domain_suffix": [{}], "outbound": "proxy"}},
            {{"ip_cidr": [{}], "outbound": "direct"}},
            {{"domain_keyword": "tube", "outbound": "proxy"}},
            {{"port": [25, 465], "action": "reject"}},
            {{"outbound": "direct"}}
        ], "final": "direct"}}}}"#,
        suffixes.join(","),
        cidrs.join(",")
    );
    let written: ours_mod_router::options::RouteRules =
        ours_codec::section(json.as_bytes(), "route").unwrap();
    ours_mod_router::compile_with(&written.rules, &Default::default(), None).unwrap()
}

fn connections(names: &[String]) -> Vec<Metadata> {
    let source: SocketAddr = "192.168.1.10:50000".parse().unwrap();
    names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let destination = if i % 4 == 0 {
                Destination::Socket(SocketAddr::new(
                    IpAddr::from([10, (i % 300) as u8, 1, 1]),
                    443,
                ))
            } else {
                Destination::Domain(name.as_str().into(), 443)
            };
            Metadata::new("lan".into(), "tproxy", Network::Tcp, source, destination)
        })
        .collect()
}

/// The configuration of docs/usage/examples/router.md, kept here so that a change of the docs
/// does not move the snapshot.
const CONFIG: &str = r#"
inbounds:
  lan:
    tproxy:
      listen: ":7895"
      auto_nft:
        interfaces: [br-lan]
        router: true
        dns: true

outbounds:
  direct:
    direct:

subscriptions:
  provider:
    remote:
      url: https://panel.example.com/sub/abc
      update: 6h
    group:
      rank:
        delay:
          probe:
            interval: 5m

rule_sets:
  domestic:
    inline:
      - domain_suffix: [ru, su, рф]

dns:
  listen: ":53"
  upstreams:
    isp:
      udp: 77.88.8.8
    remote:
      https: 1.1.1.1
      via: provider
  fakeip:
    inet4: 198.18.0.0/15
  rules:
    - match:
        rule_set: domestic
      to:
        upstream: isp
    - match:
        query_type: [A, AAAA]
      do: fakeip
  final:
    upstream: remote

route:
  rules:
    - match:
        ip_is_private: true
      to:
        outbound: direct
    - match:
        rule_set: domestic
      to:
        outbound: direct
  final:
    group: provider
"#;

/// OpenSSL's ClientHello for `www.example.com`, from sing-box's sniffer tests.
const TLS_HELLO: &str = "1603010200010001fc030360a572cd9da6aab2a353e3ce871f0770ebe2f5292a907b9ba70add3a1a49384c20d0a22695599b871dfe2db6e5dd1452c1b6cf124c018a065fd6c00012b2d62e95003e130213031301c02cc030009fcca9cca8ccaac02bc02f009ec024c028006bc023c0270067c00ac0140039c009c0130033009d009c003d003c0035002f00ff0100017500000014001200000f7777772e6578616d706c652e636f6d000b000403000102000a00160014001d0017001e0019001801000101010201030104002300000016000000170000000d002a0028040305030603080708080809080a080b080408050806040105010601030303010302040205020602002b00050403040303002d00020101003300260024001d002095b05fac915c15453d54c0958fce3162d9611e1ac6a53395726cf6674ce5c02b001500c400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

/// Firefox's QUIC Initial for `www.google.com`, from sing-box's sniffer tests.
const QUIC_INITIAL: &str = "c8000000010867f174d7ebfe1b0803cd9c20004286de068f7963cf1736349ee6ebe0ddcd3e4cd0041a51ced3f7ce9eea1fb595458e74bdb4b792b16449bd8cae71419862c4fcbe766eaec7d1af65cd298e1dd46f8bd94a77ab4ca28c54b8e9773de3f02d7cb2463c9f7dcacfb311f024b0266ec6ab7bfb615b4148333fb4d4ece7c4cd90029ca30c2cbae2216b428499ec873fa125797e71c5a5da85087760ad37ca610020f71b76e82651c47576e20bf33cf676cb2d400b8c09d3c8cb4e21c47d2b21f6b68732bef30c8cefd5c723fc23eb29e6f7f65a5e52aad9055c1fb3d8b1811f0380b38d7e2eee8eb37dd5bd5d4ca4b66540175d916289d88a9df7c161964d713999c5057d27edb298ef5164352568b0d4bac3c15d90456e8fd460e41b81d0ec1b1e94b87d3333cc6908b018e0914ae1f214d73e75398da3d55a0106161d3a75897b4eb66e98c59010fae75f0d367d38be48c3a5c58bc8a30773c3fff50690ac9d487822f85d4f5713d626baa92d36e858dd21259cf814bce0b90d18da88a1ade40113e5a088cdb304a2558879152a8cf15c1839e056378aa41acba6fcb9974dee54bd50b5d4eb2c475654e06c0ec06b7f18f4462c808684843a1071041b9bfb2688324e0120144944416e30e83eedbbbcbc275b1f53762d3db18f0998ce54f0e1c512946b4098f07781d49264fa148f4c8220a3b02e73d7f15554aa370aafeff73cb75c52c494edf90f0261abfdd32a4d670f729de50266162687aa8efe14b8506f313b058b02aaaab5825428f5f4510b8e49451fdcb7b5a4af4b59c831afcb89fb4f64dba78e3b38387e87e9e8cdaa1f3b700a87c7d442388863b8950296e5773b38f308d62f52548c0bbf308e40540747cca5bf99b1345bc0d70b8f0e69a83b85a8d69f795b87f93e2bfccf52b529afea4ff6fd456957000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

struct Scenario {
    name: &'static str,
    /// What one operation of the scenario is, and how many a run makes; none for a one-off.
    op: Option<&'static str>,
    run: Box<dyn Fn()>,
}

fn scenarios() -> Vec<Scenario> {
    let query = {
        let mut query = Message::query(Question::new(
            Name::parse("www.example.com").unwrap(),
            ours_dns_wire::TYPE_A,
        ));
        query.additionals.push(Record::opt(1232));
        query.write()
    };
    let response = dns_response().write();
    let engine = Arc::new(adblock());
    let names = Arc::new(names());
    let rules = route_rules();
    let connections = connections(&names);
    let tls = hex(TLS_HELLO);
    let quic = hex(QUIC_INITIAL);
    let http =
        b"GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n";
    let config_json = ours_json::to_string_pretty(&ours_yaml::parse(CONFIG).unwrap().value);
    let client: Option<IpAddr> = Some([192, 168, 1, 10].into());

    vec![
        Scenario {
            name: "dns_query",
            op: Some("query parsed and written"),
            run: Box::new(move || {
                for _ in 0..N {
                    black_box(Message::parse(&query).unwrap().write());
                }
            }),
        },
        Scenario {
            name: "dns_response",
            op: Some("response of a CNAME and 4 A parsed and written"),
            run: Box::new(move || {
                for _ in 0..N {
                    black_box(Message::parse(&response).unwrap().write());
                }
            }),
        },
        Scenario {
            name: "dns_answer_targets",
            op: Some("answer's CNAME and addresses listed"),
            run: Box::new({
                let response = dns_response();
                move || {
                    for _ in 0..N {
                        black_box(engine::answer_targets(&response));
                    }
                }
            }),
        },
        Scenario {
            name: "adblock_compile",
            op: None,
            run: Box::new(|| {
                black_box(adblock());
            }),
        },
        Scenario {
            name: "adblock_verdict",
            op: Some("name decided"),
            run: Box::new({
                let names = Arc::clone(&names);
                move || {
                    for name in names.iter() {
                        black_box(engine.verdict(name, ours_dns_wire::TYPE_A, client, None));
                    }
                }
            }),
        },
        Scenario {
            name: "router_compile",
            op: None,
            run: Box::new(|| {
                black_box(route_rules());
            }),
        },
        Scenario {
            name: "router_walk",
            op: Some("connection walked"),
            run: Box::new(move || {
                for metadata in &connections {
                    black_box(ours_route_api::walk::walk(rules.as_ref(), metadata, None));
                }
            }),
        },
        Scenario {
            name: "sniff_tls",
            op: Some("ClientHello sniffed"),
            run: Box::new(move || {
                for _ in 0..N {
                    let mut sniffed = Sniffed::default();
                    ours_sniff::stream(&tls, &[Sniffer::Tls], &mut sniffed).unwrap();
                    black_box(sniffed);
                }
            }),
        },
        Scenario {
            name: "sniff_http",
            op: Some("request sniffed"),
            run: Box::new(move || {
                for _ in 0..N {
                    let mut sniffed = Sniffed::default();
                    ours_sniff::stream(http, &[Sniffer::Http], &mut sniffed).unwrap();
                    black_box(sniffed);
                }
            }),
        },
        Scenario {
            name: "sniff_quic",
            op: Some("Initial sniffed"),
            run: Box::new(move || {
                for _ in 0..N {
                    let mut sniffed = Sniffed::default();
                    ours_sniff::packet(
                        &quic,
                        &[Sniffer::Quic],
                        &mut PacketState::default(),
                        &mut sniffed,
                    )
                    .unwrap();
                    black_box(sniffed);
                }
            }),
        },
        Scenario {
            name: "config_yaml",
            op: None,
            run: Box::new(|| {
                black_box(ours_yaml::parse(CONFIG).unwrap());
            }),
        },
        Scenario {
            name: "config_json",
            op: None,
            run: Box::new(move || {
                black_box(ours_json::parse(config_json.as_bytes()).unwrap());
            }),
        },
    ]
}

const SNAPSHOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/allocs.toml");

fn render(results: &[(&str, Counts)]) -> String {
    let mut out = String::from("# Written by `cargo run -p ours-allocs -- --update`.\n");
    for (name, counts) in results {
        let Counts {
            allocs,
            reallocs,
            deallocs,
            bytes,
            peak,
        } = counts;
        write!(
            out,
            "\n[{name}]\nallocs = {allocs}\nreallocs = {reallocs}\ndeallocs = {deallocs}\nbytes = {bytes}\npeak = {peak}\n"
        )
        .unwrap();
    }
    out
}

/// The snapshot's values as (`scenario.key`, value), in the order written.
fn parse(text: &str) -> Vec<(String, usize)> {
    let mut section = "";
    let mut values = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            section = name;
        } else if let Some((key, value)) = line.split_once(" = ") {
            values.push((
                format!("{section}.{key}"),
                value.parse().unwrap_or(usize::MAX),
            ));
        }
    }
    values
}

/// Bytes vary with the toolchain's collections more than counts do.
fn within(key: &str, expected: usize, actual: usize) -> bool {
    if key.ends_with(".bytes") || key.ends_with(".peak") {
        expected.abs_diff(actual) <= (expected / 100).max(4096)
    } else {
        expected == actual
    }
}

fn main() -> ExitCode {
    let update = match std::env::args().nth(1).as_deref() {
        None => false,
        Some("--update") => true,
        Some(_) => {
            eprintln!("usage: ours-allocs [--update]");
            return ExitCode::from(2);
        }
    };
    let mut results = Vec::new();
    for scenario in scenarios() {
        (scenario.run)();
        let first = measure(&scenario.run);
        let second = measure(&scenario.run);
        assert_eq!(
            first, second,
            "{}: two runs allocate differently",
            scenario.name
        );
        let per = match scenario.op {
            Some(op) => format!("  {:.1} allocs per {op}", first.allocs as f64 / N as f64),
            None => String::new(),
        };
        println!(
            "{:<20} {:>8} allocs {:>6} reallocs {:>10} bytes {:>10} peak{per}",
            scenario.name, first.allocs, first.reallocs, first.bytes, first.peak
        );
        results.push((scenario.name, first));
    }
    let text = render(&results);
    if update {
        std::fs::write(SNAPSHOT, text).unwrap();
        return ExitCode::SUCCESS;
    }
    let expected = std::fs::read_to_string(Path::new(SNAPSHOT)).unwrap_or_default();
    let (expected, actual) = (parse(&expected), parse(&text));
    let mut differ = expected.len() != actual.len();
    for ((key, old), (new_key, new)) in expected.iter().zip(&actual) {
        if key != new_key || !within(key, *old, *new) {
            eprintln!("{new_key}: {old} in the snapshot, {new} now");
            differ = true;
        }
    }
    if differ {
        eprintln!(
            "allocations differ from {SNAPSHOT}; if intended, run `cargo run -p ours-allocs -- --update`"
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
