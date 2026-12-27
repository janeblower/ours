//! The `mdns` server (`dns/transport/mdns` in sing-box 1.14.4): one-shot multicast DNS queries
//! (RFC 6762 §5.1) on every usable interface, the answers of all of them merged. `local` sends
//! the link-local zones here too.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use ours_api::BoxFuture;
use ours_dns_types::options::MDNSDNSServerOptions;
use ours_net_info::netlink::MulticastInterface;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tracing::{trace, warn};

use crate::message::{Message, Question, RCODE_SUCCESS, Record, TYPE_CNAME};

const PORT: u16 = 5353;
const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
/// The unicast-response bit of a question's class and the cache-flush bit of a record's.
const CLASS_TOP_BIT: u16 = 1 << 15;
const TYPE_ANY: u16 = 255;
/// How long answers are collected. sing-box collects until the query's deadline, which is the
/// whole DNS timeout; responders answer within a few hundred milliseconds (RFC 6762 §6), so
/// waiting longer only delays the reply.
const WINDOW: Duration = Duration::from_secs(1);
#[cfg(feature = "local")]
const LOCAL_ZONES: [&str; 6] = [
    "local.",
    "254.169.in-addr.arpa.",
    "8.e.f.ip6.arpa.",
    "9.e.f.ip6.arpa.",
    "a.e.f.ip6.arpa.",
    "b.e.f.ip6.arpa.",
];

/// Whether a name is in one of the zones mDNS answers for.
#[cfg(feature = "local")]
pub fn is_local_domain(name: &str) -> bool {
    let mut name = name.to_ascii_lowercase();
    if !name.ends_with('.') {
        name.push('.');
    }
    LOCAL_ZONES.iter().any(|zone| {
        name == *zone
            || name
                .strip_suffix(zone)
                .is_some_and(|rest| rest.ends_with('.'))
    })
}

pub struct Mdns {
    tag: String,
    /// The interfaces to ask on; every usable one when empty.
    interfaces: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

struct Target {
    interface: MulticastInterface,
    family: Family,
}

impl Mdns {
    pub fn new(tag: &str, options: &MDNSDNSServerOptions) -> Result<Mdns, String> {
        Ok(Mdns {
            tag: tag.to_string(),
            interfaces: options.interface.to_vec(),
        })
    }

    /// The one `local` keeps for the link-local zones.
    #[cfg(feature = "local")]
    pub(crate) fn implicit(tag: &str) -> Mdns {
        Mdns {
            tag: tag.to_string(),
            interfaces: Vec::new(),
        }
    }

    fn targets(&self) -> Result<Vec<Target>, String> {
        let usable = ours_net_info::netlink::multicast_interfaces()
            .map_err(|error| format!("mdns: prepare interfaces: {error}"))?;
        let interfaces: Vec<MulticastInterface> = if self.interfaces.is_empty() {
            usable
        } else {
            let mut chosen = Vec::new();
            for name in &self.interfaces {
                match usable.iter().find(|interface| &interface.name == name) {
                    Some(interface) => chosen.push(interface.clone()),
                    None => warn!("mdns: interface {name} is not usable"),
                }
            }
            chosen
        };
        let mut targets = Vec::new();
        for interface in interfaces {
            let has = |family: Family| {
                interface
                    .addresses
                    .iter()
                    .any(|(address, _)| match address {
                        IpAddr::V4(v4) => family == Family::V4 && !v4.is_loopback(),
                        IpAddr::V6(v6) => {
                            family == Family::V6
                                && !v6.is_loopback()
                                && v6.to_ipv4_mapped().is_none()
                        }
                    })
            };
            for family in [Family::V4, Family::V6] {
                if has(family) {
                    targets.push(Target {
                        interface: interface.clone(),
                        family,
                    });
                }
            }
        }
        if targets.is_empty() {
            return Err("mdns: prepare interfaces: missing usable mDNS interfaces".to_string());
        }
        Ok(targets)
    }

    pub(crate) async fn query(&self, query: &Message) -> Result<Message, String> {
        let targets = self.targets()?;
        let question = stripped(&query.questions[0]);
        let request = Arc::new(
            Message {
                questions: vec![question.clone()],
                ..Message::default()
            }
            .write(),
        );
        let mut tasks = tokio::task::JoinSet::new();
        for target in targets {
            let request = Arc::clone(&request);
            let question = question.clone();
            ours_api::task::spawn_in(&mut tasks, async move {
                exchange(&target, &request, &question).await
            });
        }
        let mut response = answer(query.id, question);
        let mut last = None;
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(Ok(Some(found))) => merge(&mut response, found),
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    trace!("[{}] {error}", self.tag);
                    last = Some(error);
                }
                Err(error) => last = Some(format!("mdns: {error}")),
            }
        }
        if !response.answers.is_empty()
            || !response.authorities.is_empty()
            || !response.additionals.is_empty()
        {
            return Ok(response);
        }
        Err(last.unwrap_or_else(|| "mdns: query timeout".to_string()))
    }
}

fn stripped(question: &Question) -> Question {
    Question {
        qclass: question.qclass & !CLASS_TOP_BIT,
        ..question.clone()
    }
}

fn answer(id: u16, question: Question) -> Message {
    let mut response = Message {
        id,
        questions: vec![question],
        ..Message::default()
    };
    response.set_response(true);
    response.set_authoritative(true);
    response
}

/// Adds the records `response` lacks; the same record from two interfaces is kept once.
fn merge(response: &mut Message, found: Message) {
    let Message {
        answers,
        authorities,
        additionals,
        ..
    } = found;
    for (into, from) in [(0, answers), (1, authorities), (2, additionals)] {
        for record in from {
            let seen = response
                .answers
                .iter()
                .chain(&response.authorities)
                .chain(&response.additionals)
                .any(|kept| kept == &record);
            if !seen {
                match into {
                    0 => response.answers.push(record),
                    1 => response.authorities.push(record),
                    _ => response.additionals.push(record),
                }
            }
        }
    }
}

fn socket(target: &Target) -> Result<(UdpSocket, SocketAddr), String> {
    let interface = &target.interface;
    let context = |what: &str, error: std::io::Error| {
        let family = if target.family == Family::V4 {
            "udp4"
        } else {
            "udp6"
        };
        format!("mdns: {what} on {} {family}: {error}", interface.name)
    };
    let (domain, local, destination) = match target.family {
        Family::V4 => (
            Domain::IPV4,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::from((GROUP_V4, PORT)),
        ),
        Family::V6 => (
            Domain::IPV6,
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(SocketAddrV6::new(GROUP_V6, PORT, 0, interface.index)),
        ),
    };
    let socket = Socket::new(
        domain,
        Type::DGRAM.nonblocking().cloexec(),
        Some(Protocol::UDP),
    )
    .map_err(|error| context("listen", error))?;
    socket
        .bind_device(Some(interface.name.as_bytes()))
        .map_err(|error| context("listen", error))?;
    match target.family {
        Family::V4 => {
            let address = interface
                .addresses
                .iter()
                .find_map(|(address, _)| match address {
                    IpAddr::V4(v4) if !v4.is_loopback() => Some(*v4),
                    _ => None,
                })
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
            socket
                .set_multicast_if_v4(&address)
                .map_err(|error| context("set multicast interface", error))?;
            let _ = socket.set_multicast_ttl_v4(255);
        }
        Family::V6 => {
            socket
                .set_only_v6(true)
                .map_err(|error| context("listen", error))?;
            socket
                .set_multicast_if_v6(interface.index)
                .map_err(|error| context("set multicast interface", error))?;
            let _ = socket.set_multicast_hops_v6(255);
        }
    }
    socket
        .bind(&local.into())
        .map_err(|error| context("listen", error))?;
    let socket = UdpSocket::from_std(socket.into()).map_err(|error| context("listen", error))?;
    Ok((socket, destination))
}

/// Asks on one interface and family and collects what answers until the window closes.
async fn exchange(
    target: &Target,
    request: &[u8],
    question: &Question,
) -> Result<Option<Message>, String> {
    let (socket, destination) = socket(target)?;
    let family = if target.family == Family::V4 {
        "udp4"
    } else {
        "udp6"
    };
    let name = &target.interface.name;
    socket
        .send_to(request, destination)
        .await
        .map_err(|error| format!("mdns: write request on {name} {family}: {error}"))?;
    let deadline = tokio::time::Instant::now() + WINDOW;
    let mut response = answer(0, question.clone());
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let (length, source) =
            match tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await {
                Err(_) => break,
                Ok(Err(error)) => {
                    return Err(format!("mdns: read response on {name} {family}: {error}"));
                }
                Ok(Ok(received)) => received,
            };
        if !valid_source(source, target) {
            continue;
        }
        let candidate = match Message::parse(&buffer[..length]) {
            Ok(candidate) => candidate,
            Err(error) => {
                trace!("mdns: unpack response: {}", error.0);
                continue;
            }
        };
        if !valid_response(&candidate, question) {
            continue;
        }
        merge(&mut response, normalized(candidate));
    }
    if response.answers.is_empty()
        && response.authorities.is_empty()
        && response.additionals.is_empty()
    {
        return Ok(None);
    }
    Ok(Some(response))
}

/// A responder answers from port 5353 and from an address of the link asked on.
fn valid_source(source: SocketAddr, target: &Target) -> bool {
    if source.port() != PORT {
        return false;
    }
    let address = source.ip().to_canonical();
    if (target.family == Family::V4) != address.is_ipv4() {
        return false;
    }
    target
        .interface
        .addresses
        .iter()
        .any(|&(network, prefix)| contains(network, prefix, address))
}

fn contains(network: IpAddr, prefix: u8, address: IpAddr) -> bool {
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(prefix.min(32)))
                .unwrap_or(0);
            u32::from(network) & mask == u32::from(address) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(address)) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(prefix.min(128)))
                .unwrap_or(0);
            u128::from(network) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

fn valid_response(response: &Message, question: &Question) -> bool {
    if !response.response() || response.opcode() != 0 || response.rcode() != RCODE_SUCCESS {
        return false;
    }
    if response.questions.iter().any(|asked| {
        let asked = stripped(asked);
        asked.qtype == question.qtype
            && asked.qclass == question.qclass
            && asked.name.eq_ignore_case(&question.name)
    }) {
        return true;
    }
    response
        .records()
        .any(|record| record_matches(record, question))
}

fn record_matches(record: &Record, question: &Question) -> bool {
    record.name.eq_ignore_case(&question.name)
        && (question.qtype == TYPE_ANY
            || record.rtype == question.qtype
            || record.rtype == TYPE_CNAME)
}

/// Reads `data` as a LAN answer to each question it carries: the check holds, and the answer as
/// handed on has no record with the cache-flush bit.
#[cfg(feature = "fuzzing")]
pub fn fuzz(data: &[u8]) {
    let Ok(response) = Message::parse(data) else {
        return;
    };
    for question in &response.questions {
        valid_response(&response, &stripped(question));
    }
    let handed = normalized(response);
    assert!(
        handed
            .answers
            .iter()
            .chain(&handed.authorities)
            .chain(&handed.additionals)
            .all(|record| record.class & CLASS_TOP_BIT == 0)
    );
}

fn normalized(mut response: Message) -> Message {
    for record in response
        .answers
        .iter_mut()
        .chain(&mut response.authorities)
        .chain(&mut response.additionals)
    {
        record.class &= !CLASS_TOP_BIT;
    }
    response
}

impl crate::transport::Transport for Mdns {
    fn kind(&self) -> &'static str {
        "mdns"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(self.query(query))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Name, TYPE_A};

    #[test]
    #[cfg(feature = "local")]
    fn link_local_zones_are_local() {
        for name in [
            "printer.local",
            "printer.LOCAL.",
            "local.",
            "1.0.254.169.in-addr.arpa.",
            "x.8.e.f.ip6.arpa",
        ] {
            assert!(is_local_domain(name), "{name}");
        }
        for name in [
            "local.example.",
            "notlocal.",
            "example.com.",
            "1.0.168.192.in-addr.arpa.",
        ] {
            assert!(!is_local_domain(name), "{name}");
        }
    }

    #[test]
    fn a_source_must_be_on_the_link_asked() {
        let target = Target {
            interface: MulticastInterface {
                index: 2,
                name: "eth0".into(),
                addresses: vec![
                    ("192.0.2.10".parse().unwrap(), 24),
                    ("fe80::1".parse().unwrap(), 64),
                ],
            },
            family: Family::V4,
        };
        assert!(valid_source("192.0.2.77:5353".parse().unwrap(), &target));
        assert!(!valid_source("192.0.2.77:5300".parse().unwrap(), &target));
        assert!(!valid_source("198.51.100.1:5353".parse().unwrap(), &target));
        assert!(!valid_source("[fe80::2]:5353".parse().unwrap(), &target));
        let target = Target {
            family: Family::V6,
            ..target
        };
        assert!(valid_source("[fe80::2]:5353".parse().unwrap(), &target));
    }

    #[test]
    fn answers_are_merged_once_without_the_cache_flush_bit() {
        let name = Name::parse("printer.local").unwrap();
        let question = Question::new(name.clone(), TYPE_A);
        let record = Record {
            name,
            rtype: TYPE_A,
            class: 0x8001,
            ttl: 120,
            data: vec![192, 0, 2, 7],
        };
        let mut found = answer(0, question.clone());
        found.answers.push(record.clone());
        assert!(valid_response(&found, &question));
        let mut response = answer(9, question.clone());
        merge(&mut response, normalized(found.clone()));
        merge(&mut response, normalized(found));
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].class, 1);
        let other = Question::new(Name::parse("other.local").unwrap(), TYPE_A);
        let mut unrelated = answer(0, other);
        unrelated.answers.push(Record {
            name: Name::parse("other.local").unwrap(),
            ..record
        });
        assert!(!valid_response(&unrelated, &question));
    }

    #[test]
    fn only_a_successful_response_to_the_question_is_taken() {
        let question = |name: &str| Question::new(Name::parse(name).unwrap(), TYPE_A);
        let asked = question("printer.local");
        // One without records echoes the question, whose class may ask for a unicast answer.
        let echo = Question {
            qclass: 0x8001,
            ..question("Printer.local")
        };
        assert_eq!(stripped(&echo).qclass, 1);
        let taken = |response: &Message| valid_response(response, &asked);
        assert!(taken(&answer(0, echo.clone())));
        assert!(!taken(&answer(0, question("other.local"))));
        let mut query = answer(0, echo.clone());
        query.set_response(false);
        assert!(!taken(&query), "a query is no response");
        let mut failed = answer(0, echo);
        failed.set_rcode(crate::message::RCODE_NAME_ERROR);
        assert!(!taken(&failed));
    }

    #[test]
    fn a_link_is_told_by_its_prefix() {
        let on = |network: &str, prefix, address: &str| {
            contains(network.parse().unwrap(), prefix, address.parse().unwrap())
        };
        for (network, prefix, address, inside) in [
            ("192.0.2.10", 24, "192.0.2.255", true),
            ("192.0.2.10", 24, "192.0.3.1", false),
            ("192.0.2.10", 32, "192.0.2.10", true),
            ("192.0.2.10", 32, "192.0.2.11", false),
            ("192.0.2.10", 0, "8.8.8.8", true),
            ("fe80::1", 64, "fe80::ffff", true),
            ("fe80::1", 64, "fe80:0:0:1::1", false),
            ("fe80::1", 128, "fe80::2", false),
            ("fe80::1", 0, "2001:db8::1", true),
            ("fe80::1", 0, "192.0.2.1", false),
        ] {
            assert_eq!(
                on(network, prefix, address),
                inside,
                "{address} in {network}/{prefix}"
            );
        }
    }
}
