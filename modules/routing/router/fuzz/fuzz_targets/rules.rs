//! Compiles route rules built from fuzzed conditions and matches fuzzed connections against them.
//! Matching is deterministic; `invert` flips a rule's answer, `and`/`or` are the conjunction and
//! disjunction of their members; a `domain_suffix` made from a domain matches that domain and its
//! subdomains, a `domain` its own name, and an `ip_cidr` made from an address and a prefix matches
//! the address itself.

#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::route::Rules;
use ours_api::{Destination, Metadata, Network};

#[derive(Arbitrary, Debug)]
enum Addr {
    V4(u32),
    V6(u128),
}

impl Addr {
    fn ip(&self) -> IpAddr {
        match *self {
            Addr::V4(bits) => IpAddr::V4(Ipv4Addr::from(bits)),
            Addr::V6(bits) => IpAddr::V6(Ipv6Addr::from(bits)),
        }
    }
}

#[derive(Arbitrary, Debug)]
enum Leaf {
    Domain(String),
    Suffix(String),
    Keyword(String),
    Regex(String),
    Cidr(Addr, u8),
    SourceCidr(Addr, u8),
    Port(u16),
    PortRange(u16, u16),
    Network(bool),
    Inbound(String),
    Protocol(String),
}

#[derive(Arbitrary, Debug)]
enum Rule {
    Leaf(Leaf, bool),
    Logical(bool, Vec<Rule>, bool),
}

#[derive(Arbitrary, Debug)]
enum Target {
    Domain(String, u16),
    Socket(Addr, u16),
}

#[derive(Arbitrary, Debug)]
struct Connection {
    inbound: String,
    udp: bool,
    source: Addr,
    source_port: u16,
    target: Target,
    sniffed: Option<String>,
}

#[derive(Arbitrary, Debug)]
struct Input {
    rules: Vec<Rule>,
    connections: Vec<Connection>,
    domain: Vec<u8>,
    prefix: u8,
    address: Addr,
    port: u16,
}

fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn cidr(addr: &Addr, prefix: u8) -> String {
    let max = if matches!(addr, Addr::V4(_)) { 32 } else { 128 };
    format!("{}/{}", addr.ip(), prefix % (max + 1))
}

fn leaf(leaf: &Leaf) -> String {
    match leaf {
        Leaf::Domain(text) => format!("\"domain\": {}", quote(text)),
        Leaf::Suffix(text) => format!("\"domain_suffix\": {}", quote(text)),
        Leaf::Keyword(text) => format!("\"domain_keyword\": {}", quote(text)),
        Leaf::Regex(text) => {
            let short: String = text.chars().take(24).collect();
            format!("\"domain_regex\": {}", quote(&short))
        }
        Leaf::Cidr(addr, prefix) => format!("\"ip_cidr\": \"{}\"", cidr(addr, *prefix)),
        Leaf::SourceCidr(addr, prefix) => {
            format!("\"source_ip_cidr\": \"{}\"", cidr(addr, *prefix))
        }
        Leaf::Port(port) => format!("\"port\": {port}"),
        Leaf::PortRange(from, to) => format!("\"port_range\": \"{from}:{to}\""),
        Leaf::Network(udp) => format!("\"network\": \"{}\"", if *udp { "udp" } else { "tcp" }),
        Leaf::Inbound(text) => format!("\"inbound\": {}", quote(text)),
        Leaf::Protocol(text) => format!("\"protocol\": {}", quote(text)),
    }
}

/// A rule as JSON without its action, ending in `"invert": <bool>}`.
fn json(rule: &Rule, depth: usize) -> Option<String> {
    match rule {
        Rule::Leaf(item, invert) => Some(format!("{{{}, \"invert\": {invert}}}", leaf(item))),
        Rule::Logical(and, members, invert) => {
            if depth >= 3 || members.len() > 4 {
                return None;
            }
            let members: Option<Vec<String>> =
                members.iter().map(|m| json(m, depth + 1)).collect();
            Some(format!(
                "{{\"type\": \"logical\", \"mode\": \"{}\", \"rules\": [{}], \"invert\": {invert}}}",
                if *and { "and" } else { "or" },
                members?.join(", ")
            ))
        }
    }
}

fn metadata(connection: &Connection) -> Metadata {
    let destination = match &connection.target {
        Target::Domain(name, port) => Destination::Domain(name.as_str().into(), *port),
        Target::Socket(addr, port) => Destination::Socket(SocketAddr::new(addr.ip(), *port)),
    };
    let network = if connection.udp { Network::Udp } else { Network::Tcp };
    let source = SocketAddr::new(connection.source.ip(), connection.source_port);
    let mut metadata = Metadata::new(
        connection.inbound.as_str().into(),
        "tproxy",
        network,
        source,
        destination,
    );
    if let Some(domain) = &connection.sniffed {
        let learned = metadata.learn();
        learned.protocol = Some("tls");
        learned.domain = Some(Arc::<str>::from(domain.as_str())).filter(|d| !d.is_empty());
    }
    metadata
}

fn build(bodies: &[String]) -> Option<Arc<dyn Rules>> {
    let rules: Vec<String> = bodies
        .iter()
        .map(|body| {
            let at = body.rfind('}').unwrap();
            format!("{}, \"outbound\": \"o\"}}", &body[..at])
        })
        .collect();
    let text = format!("{{\"route\": {{\"rules\": [{}]}}}}", rules.join(", "));
    let options =
        ours_codec::section::<ours_mod_router::options::RouteRules>(text.as_bytes(), "route")
            .ok()?;
    ours_mod_router::compile_with(&options.rules, &Default::default(), None).ok()
}

fn answers(rules: &Arc<dyn Rules>, metadata: &Metadata) -> Vec<bool> {
    (0..rules.len())
        .map(|i| rules.matches(i, metadata, None))
        .collect()
}

fn to(target: Target) -> Metadata {
    metadata(&Connection {
        inbound: "in".into(),
        udp: false,
        source: Addr::V4(0x0a00_0001),
        source_port: 1,
        target,
        sniffed: None,
    })
}

fuzz_target!(|input: Input| {
    let bodies: Vec<String> = input
        .rules
        .iter()
        .take(8)
        .filter_map(|r| json(r, 0))
        .collect();
    let connections: Vec<Metadata> = input.connections.iter().take(8).map(metadata).collect();
    if let Some(rules) = build(&bodies) {
        for metadata in &connections {
            assert_eq!(answers(&rules, metadata), answers(&rules, metadata));
        }
    }

    let single: Vec<(String, Arc<dyn Rules>)> = bodies
        .iter()
        .filter_map(|body| Some((body.clone(), build(std::slice::from_ref(body))?)))
        .take(4)
        .collect();
    for (body, rules) in &single {
        let flipped = if let Some(rest) = body.strip_suffix(", \"invert\": true}") {
            format!("{rest}, \"invert\": false}}")
        } else if let Some(rest) = body.strip_suffix(", \"invert\": false}") {
            format!("{rest}, \"invert\": true}}")
        } else {
            continue;
        };
        let flipped = build(&[flipped]).expect("a rule compiles with its invert flipped");
        for metadata in &connections {
            assert_ne!(
                rules.matches(0, metadata, None),
                flipped.matches(0, metadata, None),
                "{body}"
            );
        }
    }
    if let [(a, ra), (b, rb), ..] = single.as_slice() {
        for (mode, both) in [("and", true), ("or", false)] {
            let logical = format!(
                "{{\"type\": \"logical\", \"mode\": \"{mode}\", \"rules\": [{a}, {b}], \"invert\": false}}"
            );
            let Some(rules) = build(std::slice::from_ref(&logical)) else {
                panic!("two compiled rules do not compile as {mode}: {logical}");
            };
            for metadata in &connections {
                let (x, y) = (ra.matches(0, metadata, None), rb.matches(0, metadata, None));
                let want = if both { x && y } else { x || y };
                assert_eq!(rules.matches(0, metadata, None), want, "{logical}");
            }
        }
    }

    let labels: Vec<String> = input
        .domain
        .chunks(3)
        .take(4)
        .map(|c| c.iter().map(|b| (b'a' + b % 26) as char).collect())
        .collect();
    if !labels.is_empty() {
        let name = labels.join(".");
        for (kind, host) in [
            ("domain_suffix", name.clone()),
            ("domain_suffix", format!("www.{name}")),
            ("domain", name.clone()),
        ] {
            let rules = build(&[format!("{{\"{kind}\": \"{name}\"}}")])
                .expect("a domain rule compiles");
            let metadata = to(Target::Domain(host.as_str().into(), input.port));
            assert!(rules.matches(0, &metadata, None), "{kind} {name} vs {host}");
        }
    }

    let mapped = matches!(input.address, Addr::V6(bits) if Ipv6Addr::from(bits).to_ipv4_mapped().is_some());
    if !mapped {
        let max = if matches!(input.address, Addr::V4(_)) { 32 } else { 128 };
        let network = format!("{}/{}", input.address.ip(), input.prefix % (max + 1));
        let rules = build(&[format!("{{\"ip_cidr\": \"{network}\"}}")])
            .expect("a network compiles");
        let address = match input.address {
            Addr::V4(bits) => Addr::V4(bits),
            Addr::V6(bits) => Addr::V6(bits),
        };
        let metadata = to(Target::Socket(address, input.port));
        assert!(rules.matches(0, &metadata, None), "{network} lacks its own address");
    }
});
