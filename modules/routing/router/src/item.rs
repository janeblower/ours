//! The conditions of a rule, each compiled into what it matches fast: domains into a succinct
//! trie, addresses into sorted ranges, ports into a bitmap. Each mirrors a sing-box 1.14.4 rule
//! item, with its name in logs.

#[cfg(feature = "rule-domain")]
use std::borrow::Cow;
#[cfg(any(
    feature = "rule-metadata",
    feature = "rule-dns",
    feature = "rule-neighbor"
))]
use std::collections::HashSet;
#[cfg(any(feature = "rule-ip", feature = "rule-dns"))]
use std::net::IpAddr;

#[cfg(feature = "rule-domain")]
use aho_corasick::AhoCorasick;
#[cfg(any(feature = "rule-ip", feature = "rule-domain", feature = "rule-dns"))]
use ours_api::Destination;
use ours_api::Metadata;
use ours_api::options::{DNSQueryType, InterfaceType};
use ours_dns_types::client::Subnet;
#[cfg(feature = "rule-dns")]
use ours_dns_types::client::{rcode_name, record_string};
use ours_dns_types::rules::{Query, Responses};
use ours_dns_types::{Message, Record};
#[cfg(all(
    feature = "rule-set-binary",
    any(feature = "rule-set-local", feature = "rule-set-remote")
))]
use ours_srs::AdGuardMatcher;
#[cfg(any(
    feature = "rule-ip",
    all(
        feature = "rule-set-binary",
        any(feature = "rule-set-local", feature = "rule-set-remote")
    )
))]
use ours_srs::IpSet;
#[cfg(any(
    feature = "rule-domain",
    all(
        feature = "rule-set-binary",
        any(feature = "rule-set-local", feature = "rule-set-remote")
    )
))]
use ours_srs::Matcher;
#[cfg(feature = "rule-domain")]
use regex::Regex;

/// What a rule is matched against: a connection, or a DNS query with the answer its rule looks
/// at.
#[derive(Clone, Copy)]
pub(crate) enum Subject<'a> {
    Connection(&'a Metadata),
    Query(Asked<'a>),
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Subject<'static>>() == 40);

#[derive(Clone, Copy)]
pub(crate) struct Asked<'a> {
    pub query: &'a Query<'a>,
    /// The answer the answer conditions look at.
    #[cfg_attr(
        not(any(feature = "rule-dns", feature = "rule-ip")),
        allow(dead_code, reason = "only the answer and address conditions read it")
    )]
    pub response: Option<&'a Message>,
    /// The answers rules with `match_response` pick theirs from.
    pub responses: Responses<'a>,
    /// The destination address conditions look at the answer's addresses.
    #[cfg_attr(
        not(any(feature = "rule-ip", feature = "rule-dns")),
        allow(dead_code, reason = "only the address conditions read it")
    )]
    pub from_response: bool,
    /// Legacy pre-matching: the destination address conditions are left for the answer.
    pub ignore_destination_ip: bool,
}

impl<'a> Subject<'a> {
    fn metadata(&self) -> Option<&'a Metadata> {
        match self {
            Subject::Connection(metadata) => Some(metadata),
            Subject::Query(asked) => asked.query.metadata,
        }
    }

    /// What a module's condition sees of it.
    fn open(&self) -> ours_api::rules::Subject<'a> {
        match self {
            Subject::Connection(metadata) => ours_api::rules::Subject {
                metadata: Some(metadata),
                query: None,
            },
            Subject::Query(asked) => ours_api::rules::Subject {
                metadata: asked.query.metadata,
                query: Some(ours_api::rules::Asked {
                    name: &asked.query.domain,
                    query_type: asked.query.query_type,
                }),
            },
        }
    }

    pub fn ignores_destination_ip(&self) -> bool {
        matches!(self, Subject::Query(asked) if asked.ignore_destination_ip)
    }
}

/// What the rules around an item change about it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Scope {
    /// Inside a rule-set a rule matches with `rule_set_ip_cidr_match_source`: its `ip_cidr`
    /// looks at the source address.
    pub match_source: bool,
    /// Legacy `rule_set_ip_cidr_accept_empty`: `ip_cidr` matches an answer without addresses.
    #[cfg_attr(
        not(feature = "rule-ip"),
        allow(dead_code, reason = "only `ip_cidr` reads it")
    )]
    pub accept_empty: bool,
}

pub(crate) struct Item {
    pub description: String,
    kind: Kind,
}

enum Kind {
    #[cfg(feature = "rule-metadata")]
    Inbound(HashSet<String>),
    #[cfg(feature = "rule-ip")]
    IpVersion6(bool),
    #[cfg(feature = "rule-metadata")]
    Network { tcp: bool, udp: bool },
    #[cfg(feature = "rule-metadata")]
    AuthUser(HashSet<String>),
    #[cfg(feature = "rule-metadata")]
    Protocol(HashSet<String>),
    #[cfg(feature = "rule-metadata")]
    Client(HashSet<String>),
    #[cfg(feature = "rule-dns")]
    QueryType(Box<[u16]>),
    #[cfg(feature = "rule-dns")]
    QueryClientSubnet(Vec<Subnet>),
    #[cfg(feature = "rule-dns")]
    QueryDnssec,
    #[cfg(feature = "rule-domain")]
    Domain(Matcher),
    #[cfg(all(
        feature = "rule-set-binary",
        any(feature = "rule-set-local", feature = "rule-set-remote")
    ))]
    #[cfg(feature = "rule-domain")]
    AdGuard(AdGuardMatcher),
    #[cfg(feature = "rule-domain")]
    DomainKeyword(AhoCorasick),
    #[cfg(feature = "rule-domain")]
    DomainRegex(Vec<Regex>),
    #[cfg(feature = "rule-ip")]
    Cidr { source: bool, set: IpSet },
    #[cfg(feature = "rule-ip")]
    IsPrivate { source: bool },
    #[cfg(feature = "rule-dns")]
    AcceptAny,
    #[cfg(feature = "rule-dns")]
    ResponseRcode(u16),
    #[cfg(feature = "rule-dns")]
    ResponseRecords {
        section: Section,
        records: Vec<Record>,
    },
    #[cfg(feature = "rule-port")]
    Ports { source: bool, set: Box<[u64; 1024]> },
    #[cfg(feature = "rule-port")]
    PortRanges {
        source: bool,
        ranges: Vec<(u16, u16)>,
    },
    #[cfg(feature = "rule-dns")]
    Outbound { tags: HashSet<String>, any: bool },
    /// `network_type`: the kind of the default interface.
    #[cfg(feature = "rule-network")]
    NetworkType(Vec<InterfaceType>),
    /// `source_mac_address`.
    #[cfg(feature = "rule-neighbor")]
    SourceMac(HashSet<[u8; 6]>),
    /// `source_hostname`.
    #[cfg(feature = "rule-neighbor")]
    SourceHostname(HashSet<String>),
    /// A condition of another module.
    Extension(std::sync::Arc<dyn ours_api::rules::Condition>),
}

#[derive(Clone, Copy)]
pub(crate) enum Section {
    Answer,
    Ns,
    Extra,
}

/// sing-box shortens some long lists in descriptions to their first three entries.
#[cfg(any(
    feature = "rule-metadata",
    feature = "rule-ip",
    feature = "rule-domain",
    feature = "rule-dns",
    feature = "rule-port",
    feature = "rule-network",
    feature = "rule-neighbor"
))]
fn list<T: std::fmt::Display>(name: &str, values: &[T], ellipsis: bool) -> String {
    let joined = |values: &[T]| {
        values
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    };
    match values.len() {
        1 => format!("{name}={}", values[0]),
        n if n > 3 && ellipsis => format!("{name}=[{}...]", joined(&values[..3])),
        _ => format!("{name}=[{}]", joined(values)),
    }
}

// Each entry keeps the checked factory API in every build and compiles its matcher only
// when selected. Route, DNS and binary rule-set compilers all go through these factories.
macro_rules! condition {
    ($feature:literal, fn $name:ident($($arg:ident: $ty:ty),*) -> Item $body:block) => {
        condition!(@factory $feature, $name($($arg: $ty),*), { Ok($body) });
    };
    ($feature:literal, fn $name:ident($($arg:ident: $ty:ty),*) -> Result<Item, String> $body:block) => {
        condition!(@factory $feature, $name($($arg: $ty),*), $body);
    };
    (@factory $feature:literal, $name:ident($($arg:ident: $ty:ty),*), $body:block) => {
        pub fn $name($($arg: $ty),*) -> Result<Item, String> {
            #[cfg(feature = $feature)]
            $body
            #[cfg(not(feature = $feature))]
            { let _ = ($($arg,)*); Err(unavailable($feature)) }
        }
    };
}

impl Item {
    condition!(
        "rule-metadata",
        fn inbound(tags: &[String]) -> Item {
            Item {
                description: list("inbound", tags, false),
                kind: Kind::Inbound(tags.iter().cloned().collect()),
            }
        }
    );

    condition!(
        "rule-ip",
        fn ip_version(version: i64) -> Result<Item, String> {
            match version {
                4 | 6 => Ok(Item {
                    description: format!("ip_version={version}"),
                    kind: Kind::IpVersion6(version == 6),
                }),
                _ => Err(format!("invalid ip version: {version}")),
            }
        }
    );

    condition!(
        "rule-metadata",
        fn network(networks: &[String]) -> Item {
            Item {
                description: list("network", networks, false),
                kind: Kind::Network {
                    tcp: networks.iter().any(|network| network == "tcp"),
                    udp: networks.iter().any(|network| network == "udp"),
                },
            }
        }
    );

    condition!(
        "rule-metadata",
        fn protocol(protocols: &[String]) -> Item {
            Item {
                description: list("protocol", protocols, false),
                kind: Kind::Protocol(protocols.iter().cloned().collect()),
            }
        }
    );

    condition!(
        "rule-metadata",
        fn client(clients: &[String]) -> Item {
            Item {
                description: list("client", clients, false),
                kind: Kind::Client(clients.iter().cloned().collect()),
            }
        }
    );

    condition!(
        "rule-domain",
        fn domain(domains: &[String], suffixes: &[String]) -> Result<Item, String> {
            if domains.iter().any(String::is_empty) {
                return Err("domain: empty item is not allowed".to_string());
            }
            if suffixes.iter().any(String::is_empty) {
                return Err("domain_suffix: empty item is not allowed".to_string());
            }
            let mut description = Vec::new();
            if !domains.is_empty() {
                description.push(list("domain", domains, true));
            }
            if !suffixes.is_empty() {
                description.push(list("domain_suffix", suffixes, true));
            }
            Ok(Item {
                description: description.join(" "),
                kind: Kind::Domain(Matcher::new(domains, suffixes)),
            })
        }
    );

    // Domains from a binary rule-set, which only has them as a matcher.
    #[cfg(all(
        feature = "rule-set-binary",
        any(feature = "rule-set-local", feature = "rule-set-remote")
    ))]
    condition!(
        "rule-domain",
        fn domain_matcher(matcher: Matcher) -> Item {
            Item {
                description: "domain/domain_suffix=<binary>".to_string(),
                kind: Kind::Domain(matcher),
            }
        }
    );

    #[cfg(all(
        feature = "rule-set-binary",
        any(feature = "rule-set-local", feature = "rule-set-remote")
    ))]
    condition!(
        "rule-domain",
        fn adguard(matcher: AdGuardMatcher) -> Item {
            Item {
                description: "!adguard_domain_rules=<binary>".to_string(),
                kind: Kind::AdGuard(matcher),
            }
        }
    );

    condition!(
        "rule-dns",
        fn query_type(types: &[DNSQueryType]) -> Item {
            Item {
                description: list("query_type", types, false),
                kind: Kind::QueryType(types.iter().map(|value| value.0).collect()),
            }
        }
    );

    condition!(
        "rule-dns",
        fn query_client_subnet(subnets: Vec<Subnet>) -> Item {
            Item {
                description: list("query_client_subnet", &subnets, false),
                kind: Kind::QueryClientSubnet(subnets),
            }
        }
    );

    condition!(
        "rule-dns",
        fn query_dnssec() -> Item {
            Item {
                description: "query_dnssec=true".to_string(),
                kind: Kind::QueryDnssec,
            }
        }
    );

    condition!(
        "rule-domain",
        fn domain_keyword(keywords: &[String]) -> Result<Item, String> {
            let automaton =
                AhoCorasick::new(keywords).map_err(|error| format!("domain_keyword: {error}"))?;
            Ok(Item {
                description: list("domain_keyword", keywords, true),
                kind: Kind::DomainKeyword(automaton),
            })
        }
    );

    condition!(
        "rule-domain",
        fn domain_regex(expressions: &[String]) -> Result<Item, String> {
            let regexes = expressions
                .iter()
                .map(|expression| {
                    Regex::new(expression).map_err(|error| {
                        format!("`{expression}` is not a regular expression: {error}")
                    })
                })
                .collect::<Result<_, _>>()?;
            // sing-box leaves the ellipsis out of this one.
            let description = match expressions.len() {
                1 => format!("domain_regex={}", expressions[0]),
                n if n > 3 => format!("domain_regex=[{}]", expressions[..3].join(" ")),
                _ => format!("domain_regex=[{}]", expressions.join(" ")),
            };
            Ok(Item {
                description,
                kind: Kind::DomainRegex(regexes),
            })
        }
    );

    condition!(
        "rule-ip",
        fn cidr(source: bool, prefixes: &[String]) -> Result<Item, String> {
            let set = IpSet::parse(prefixes)?;
            let name = if source { "source_ip_cidr" } else { "ip_cidr" };
            Ok(Item {
                description: list(name, prefixes, true),
                kind: Kind::Cidr { source, set },
            })
        }
    );

    // Addresses from a binary rule-set, which only has them as ranges.
    #[cfg(all(
        feature = "rule-set-binary",
        any(feature = "rule-set-local", feature = "rule-set-remote")
    ))]
    condition!(
        "rule-ip",
        fn cidr_set(source: bool, set: IpSet) -> Item {
            let name = if source { "source_ip_cidr" } else { "ip_cidr" };
            Item {
                description: format!("{name}=<binary>"),
                kind: Kind::Cidr { source, set },
            }
        }
    );

    condition!(
        "rule-ip",
        fn is_private(source: bool) -> Item {
            let description = if source {
                "source_ip_is_private=true"
            } else {
                "ip_is_private=true"
            };
            Item {
                description: description.to_string(),
                kind: Kind::IsPrivate { source },
            }
        }
    );

    condition!(
        "rule-dns",
        fn accept_any() -> Item {
            Item {
                description: "ip_accept_any=true".to_string(),
                kind: Kind::AcceptAny,
            }
        }
    );

    condition!(
        "rule-dns",
        fn response_rcode(rcode: u16) -> Item {
            Item {
                description: format!("response_rcode={}", rcode_name(rcode)),
                kind: Kind::ResponseRcode(rcode),
            }
        }
    );

    condition!(
        "rule-dns",
        fn response_records(name: &str, section: Section, records: Vec<Record>) -> Item {
            let texts: Vec<String> = records.iter().map(record_string).collect();
            Item {
                description: format!("{name}=[{}]", texts.join(" ")),
                kind: Kind::ResponseRecords { section, records },
            }
        }
    );

    condition!(
        "rule-port",
        fn ports(source: bool, ports: &[u16]) -> Item {
            let mut set = Box::new([0u64; 1024]);
            for &port in ports {
                set[usize::from(port) / 64] |= 1 << (port % 64);
            }
            let name = if source { "source_port" } else { "port" };
            Item {
                description: list(name, ports, false),
                kind: Kind::Ports { source, set },
            }
        }
    );

    condition!(
        "rule-port",
        fn port_ranges(source: bool, ranges: &[String]) -> Result<Item, String> {
            let parsed = ranges
                .iter()
                .map(|range| parse_port_range(range))
                .collect::<Result<_, _>>()?;
            let name = if source {
                "source_port_range"
            } else {
                "port_range"
            };
            Ok(Item {
                description: list(name, ranges, false),
                kind: Kind::PortRanges {
                    source,
                    ranges: parsed,
                },
            })
        }
    );

    condition!(
        "rule-metadata",
        fn auth_user(users: &[String]) -> Item {
            Item {
                description: list("auth_user", users, false),
                kind: Kind::AuthUser(users.iter().cloned().collect()),
            }
        }
    );

    condition!(
        "rule-dns",
        fn outbound(tags: &[String]) -> Item {
            let any = tags.iter().any(|tag| tag == "any");
            let description = list("outbound", tags, false);
            Item {
                description,
                kind: Kind::Outbound {
                    tags: tags.iter().filter(|tag| *tag != "any").cloned().collect(),
                    any,
                },
            }
        }
    );

    condition!(
        "rule-network",
        fn network_type(kinds: &[InterfaceType]) -> Item {
            let names: Vec<&str> = kinds.iter().map(InterfaceType::as_str).collect();
            Item {
                description: list("network_type", &names, false),
                kind: Kind::NetworkType(kinds.to_vec()),
            }
        }
    );

    condition!(
        "rule-neighbor",
        fn source_mac_address(addresses: &[String]) -> Result<Item, String> {
            let parsed: Vec<([u8; 6], String)> = addresses
                .iter()
                .map(|address| {
                    ours_net_info::lease::parse_mac(address)
                        .map(|mac| (mac, format_mac(mac)))
                        .ok_or_else(|| format!("invalid MAC address: {address}"))
                })
                .collect::<Result<_, _>>()?;
            let texts: Vec<String> = parsed.iter().map(|(_, text)| text.clone()).collect();
            Ok(Item {
                description: list("source_mac_address", &texts, false),
                kind: Kind::SourceMac(parsed.into_iter().map(|(mac, _)| mac).collect()),
            })
        }
    );

    condition!(
        "rule-neighbor",
        fn source_hostname(hostnames: &[String]) -> Item {
            Item {
                description: list("source_hostname", hostnames, false),
                kind: Kind::SourceHostname(hostnames.iter().cloned().collect()),
            }
        }
    );

    pub fn extension(condition: std::sync::Arc<dyn ours_api::rules::Condition>) -> Item {
        Item {
            description: condition.describe().to_string(),
            kind: Kind::Extension(condition),
        }
    }

    /// Whether this item matches on what routing must look up before the walk.
    pub fn needs(&self) -> ours_api::route::Needs {
        match &self.kind {
            Kind::Extension(condition) => condition.needs(),
            #[cfg(feature = "rule-neighbor")]
            Kind::SourceMac(_) | Kind::SourceHostname(_) => ours_api::route::Needs {
                neighbour: true,
                ..ours_api::route::Needs::default()
            },
            #[cfg(feature = "rule-network")]
            Kind::NetworkType(_) => ours_api::route::Needs {
                network_type: true,
                ..ours_api::route::Needs::default()
            },
            #[cfg(any(
                feature = "rule-metadata",
                feature = "rule-ip",
                feature = "rule-domain",
                feature = "rule-dns",
                feature = "rule-port"
            ))]
            _ => ours_api::route::Needs::default(),
        }
    }

    #[cfg(any(
        feature = "rule-set-inline",
        feature = "rule-set-local",
        feature = "rule-set-remote"
    ))]
    pub fn is_query_type(&self) -> bool {
        #[cfg(feature = "rule-dns")]
        {
            matches!(self.kind, Kind::QueryType(_))
        }
        #[cfg(not(feature = "rule-dns"))]
        {
            false
        }
    }

    pub fn matches(&self, subject: &Subject<'_>, scope: Scope) -> bool {
        let metadata = subject.metadata();
        let _ = (metadata, scope);
        match &self.kind {
            Kind::Extension(condition) => condition.matches(&subject.open()),
            #[cfg(feature = "rule-metadata")]
            Kind::Inbound(tags) => {
                tags.contains(metadata.map_or("", |metadata| &*metadata.inbound))
            }
            #[cfg(feature = "rule-ip")]
            Kind::IpVersion6(v6) => match subject {
                Subject::Connection(metadata) => {
                    let version = |destination: &Destination| match destination {
                        Destination::Socket(addr) => Some(addr.is_ipv6()),
                        Destination::Domain(..) => None,
                    };
                    version(metadata.inbound_destination()) == Some(*v6)
                        || version(&metadata.destination) == Some(*v6)
                }
                Subject::Query(asked) => {
                    asked.query.ip_version != 0 && (asked.query.ip_version == 6) == *v6
                }
            },
            #[cfg(feature = "rule-metadata")]
            Kind::Network { tcp, udp } => metadata.is_some_and(|metadata| match metadata.network {
                ours_api::Network::Tcp => *tcp,
                ours_api::Network::Udp => *udp,
            }),
            #[cfg(feature = "rule-metadata")]
            Kind::AuthUser(users) => {
                users.contains(metadata.and_then(Metadata::user).unwrap_or(""))
            }
            #[cfg(feature = "rule-metadata")]
            Kind::Protocol(protocols) => metadata
                .and_then(Metadata::protocol)
                .is_some_and(|protocol| protocols.contains(protocol)),
            #[cfg(feature = "rule-metadata")]
            Kind::Client(clients) => metadata
                .and_then(Metadata::client)
                .is_some_and(|client| clients.contains(client)),
            #[cfg(feature = "rule-dns")]
            Kind::QueryType(types) => match subject {
                Subject::Query(asked) => {
                    asked.query.query_type != 0 && types.contains(&asked.query.query_type)
                }
                Subject::Connection(_) => false,
            },
            #[cfg(feature = "rule-dns")]
            Kind::QueryClientSubnet(subnets) => match subject {
                Subject::Query(Asked {
                    query:
                        Query {
                            client_subnet: Some(subnet),
                            ..
                        },
                    ..
                }) => subnets.iter().any(|prefix| {
                    subnet.bits >= prefix.bits && prefix_contains(prefix, subnet.addr)
                }),
                _ => false,
            },
            #[cfg(feature = "rule-dns")]
            Kind::QueryDnssec => matches!(subject, Subject::Query(asked) if asked.query.dnssec),
            #[cfg(feature = "rule-domain")]
            Kind::Domain(matcher) => {
                domain_host(subject).is_some_and(|host| matcher.matches(&host))
            }
            #[cfg(all(
                feature = "rule-set-binary",
                any(feature = "rule-set-local", feature = "rule-set-remote")
            ))]
            #[cfg(feature = "rule-domain")]
            Kind::AdGuard(matcher) => {
                domain_host(subject).is_some_and(|host| matcher.matches(&host))
            }
            #[cfg(feature = "rule-domain")]
            Kind::DomainKeyword(keywords) => {
                domain_host(subject).is_some_and(|host| keywords.is_match(&*host))
            }
            #[cfg(feature = "rule-domain")]
            Kind::DomainRegex(regexes) => domain_host(subject)
                .is_some_and(|host| regexes.iter().any(|regex| regex.is_match(&host))),
            #[cfg(feature = "rule-ip")]
            Kind::Cidr { source, set } if *source || scope.match_source => {
                source_ip(subject).is_some_and(|ip| set.contains(ip))
            }
            #[cfg(feature = "rule-ip")]
            Kind::Cidr { set, .. } => {
                let mut addresses = destination_ips(subject);
                match addresses.next() {
                    Some(first) => set.contains(first) || addresses.any(|ip| set.contains(ip)),
                    None => scope.accept_empty,
                }
            }
            #[cfg(feature = "rule-ip")]
            Kind::IsPrivate { source: true } => source_ip(subject).is_some_and(|ip| !is_public(ip)),
            #[cfg(feature = "rule-ip")]
            Kind::IsPrivate { source: false } => destination_ips(subject).any(|ip| !is_public(ip)),
            #[cfg(feature = "rule-dns")]
            Kind::AcceptAny => destination_ips(subject).next().is_some(),
            #[cfg(feature = "rule-dns")]
            Kind::ResponseRcode(rcode) => {
                response(subject).is_some_and(|response| response.rcode() == *rcode)
            }
            #[cfg(feature = "rule-dns")]
            Kind::ResponseRecords { section, records } => {
                response(subject).is_some_and(|response| {
                    let found = match section {
                        Section::Answer => &response.answers,
                        Section::Ns => &response.authorities,
                        Section::Extra => &response.additionals,
                    };
                    records
                        .iter()
                        .any(|expected| found.iter().any(|record| expected.same_as(record)))
                })
            }
            #[cfg(feature = "rule-port")]
            Kind::Ports { source, set } => {
                let port = usize::from(port(subject, *source));
                set[port / 64] & (1 << (port % 64)) != 0
            }
            #[cfg(feature = "rule-port")]
            Kind::PortRanges { source, ranges } => {
                let port = port(subject, *source);
                ranges
                    .iter()
                    .any(|&(start, end)| (start..=end).contains(&port))
            }
            #[cfg(feature = "rule-dns")]
            Kind::Outbound { tags, any } => {
                let outbound = match subject {
                    Subject::Query(asked) => asked.query.outbound.unwrap_or_default(),
                    Subject::Connection(_) => "",
                };
                if *any {
                    !outbound.is_empty()
                } else {
                    tags.contains(outbound)
                }
            }
            #[cfg(feature = "rule-network")]
            Kind::NetworkType(kinds) => subject
                .metadata()
                .and_then(|metadata| metadata.learned().network_type)
                .is_some_and(|kind| kinds.contains(&kind)),
            #[cfg(feature = "rule-neighbor")]
            Kind::SourceMac(addresses) => subject
                .metadata()
                .and_then(|metadata| metadata.learned().source_mac)
                .is_some_and(|mac| addresses.contains(&mac)),
            #[cfg(feature = "rule-neighbor")]
            Kind::SourceHostname(hostnames) => subject
                .metadata()
                .and_then(|metadata| metadata.learned().source_hostname.as_deref())
                .is_some_and(|hostname| hostnames.contains(hostname)),
        }
    }
}

impl Item {
    /// The item on what `probe` knows of a connection: decided where that decides it, unknown
    /// otherwise.
    pub(crate) fn decide(
        &self,
        probe: &crate::bypass::Probe<'_>,
        scope: Scope,
    ) -> crate::bypass::Truth {
        use crate::bypass::DomainProbe;
        #[cfg(any(
            feature = "rule-metadata",
            feature = "rule-ip",
            feature = "rule-domain",
            feature = "rule-dns",
            feature = "rule-port",
            feature = "rule-network",
            feature = "rule-neighbor"
        ))]
        use crate::bypass::Truth;
        let _ = (probe, scope);
        #[cfg(any(
            feature = "rule-ip",
            feature = "rule-port",
            feature = "rule-metadata",
            feature = "rule-domain"
        ))]
        let known = |value: Option<bool>| match value {
            Some(true) => Truth::True,
            Some(false) => Truth::False,
            None => Truth::Unknown,
        };
        #[cfg(feature = "rule-domain")]
        let domain = |matches: &dyn Fn(&str) -> bool| match probe.domain {
            DomainProbe::Unknown => Truth::Unknown,
            DomainProbe::Absent => Truth::False,
            DomainProbe::Known(domain) => known(Some(matches(domain))),
        };
        #[cfg(not(feature = "rule-domain"))]
        let _ = DomainProbe::Unknown;
        match &self.kind {
            Kind::Extension(condition) => condition.decide(probe),
            #[cfg(feature = "rule-metadata")]
            Kind::Inbound(tags) => known(probe.inbound.map(|inbound| tags.contains(inbound))),
            #[cfg(feature = "rule-ip")]
            Kind::IpVersion6(v6) => known(probe.address.map(|address| address.is_ipv6() == *v6)),
            #[cfg(feature = "rule-metadata")]
            Kind::Network { tcp, udp } => {
                known(probe.tcp.map(|is_tcp| if is_tcp { *tcp } else { *udp }))
            }
            #[cfg(feature = "rule-domain")]
            Kind::Domain(matcher) => domain(&|host| matcher.matches(host)),
            #[cfg(all(
                feature = "rule-set-binary",
                any(feature = "rule-set-local", feature = "rule-set-remote")
            ))]
            #[cfg(feature = "rule-domain")]
            Kind::AdGuard(matcher) => domain(&|host| matcher.matches(host)),
            #[cfg(feature = "rule-domain")]
            Kind::DomainKeyword(keywords) => domain(&|host| keywords.is_match(host)),
            #[cfg(feature = "rule-domain")]
            Kind::DomainRegex(regexes) => {
                domain(&|host| regexes.iter().any(|regex| regex.is_match(host)))
            }
            #[cfg(feature = "rule-ip")]
            Kind::Cidr { source, set } if *source || scope.match_source => {
                known(probe.source.map(|ip| set.contains(ip)))
            }
            #[cfg(feature = "rule-ip")]
            Kind::Cidr { set, .. } => known(probe.address.map(|ip| set.contains(ip))),
            #[cfg(feature = "rule-ip")]
            Kind::IsPrivate { source: true } => known(probe.source.map(|ip| !is_public(ip))),
            #[cfg(feature = "rule-ip")]
            Kind::IsPrivate { source: false } => known(probe.address.map(|ip| !is_public(ip))),
            #[cfg(feature = "rule-port")]
            Kind::Ports { source: false, set } => known(
                probe
                    .port
                    .map(|port| set[usize::from(port) / 64] & (1 << (usize::from(port) % 64)) != 0),
            ),
            #[cfg(feature = "rule-port")]
            Kind::PortRanges {
                source: false,
                ranges,
            } => known(probe.port.map(|port| {
                ranges
                    .iter()
                    .any(|&(start, end)| (start..=end).contains(&port))
            })),
            #[cfg(any(
                feature = "rule-metadata",
                feature = "rule-dns",
                feature = "rule-port",
                feature = "rule-network",
                feature = "rule-neighbor"
            ))]
            _ => Truth::Unknown,
        }
    }

    /// Where the item's answer may change: the first address or port of each range it
    /// decides, and the one after its end.
    pub(crate) fn bounds(&self, scope: Scope, bounds: &mut crate::bypass::Bounds) {
        let _ = (&scope, &bounds);
        match &self.kind {
            #[cfg(feature = "rule-ip")]
            Kind::Cidr { source, set } if *source || scope.match_source => {
                bounds
                    .sources
                    .extend(set.ranges().map(|(start, end)| (start, Some(end))));
            }
            #[cfg(feature = "rule-ip")]
            Kind::Cidr { set, .. } => bounds
                .destinations
                .extend(set.ranges().map(|(start, end)| (start, Some(end)))),
            #[cfg(feature = "rule-ip")]
            Kind::IsPrivate { source: true } => bounds.sources.extend(private_ranges()),
            #[cfg(feature = "rule-ip")]
            Kind::IsPrivate { source: false } => bounds.destinations.extend(private_ranges()),
            #[cfg(feature = "rule-port")]
            Kind::Ports { source: false, set } => {
                let mut inside = false;
                for port in 0..=u32::from(u16::MAX) {
                    let bit = set[port as usize / 64] & (1 << (port % 64)) != 0;
                    if bit != inside {
                        bounds.ports.push(port);
                        inside = bit;
                    }
                }
            }
            #[cfg(feature = "rule-port")]
            Kind::PortRanges {
                source: false,
                ranges,
            } => {
                for &(start, end) in ranges {
                    bounds.ports.push(u32::from(start));
                    bounds.ports.push(u32::from(end) + 1);
                }
            }
            _ => {}
        }
    }
}

/// The ranges `is_public` says are not public, as (first, last).
#[cfg(feature = "rule-ip")]
pub(crate) fn private_ranges() -> Vec<(IpAddr, Option<IpAddr>)> {
    let prefixes: [(&str, u8); 12] = [
        ("10.0.0.0", 8),
        ("172.16.0.0", 12),
        ("192.168.0.0", 16),
        ("127.0.0.0", 8),
        ("224.0.0.0", 4),
        ("169.254.0.0", 16),
        ("0.0.0.0", 32),
        ("fc00::", 7),
        ("::1", 128),
        ("ff00::", 8),
        ("fe80::", 10),
        ("::", 128),
    ];
    prefixes
        .iter()
        .map(|&(address, length)| {
            let address: IpAddr = address.parse().expect("a literal address");
            let last = match address {
                IpAddr::V4(v4) => IpAddr::V4(
                    (u32::from(v4) | (u32::MAX.checked_shr(u32::from(length)).unwrap_or(0))).into(),
                ),
                IpAddr::V6(v6) => IpAddr::V6(
                    (u128::from(v6) | (u128::MAX.checked_shr(u32::from(length)).unwrap_or(0)))
                        .into(),
                ),
            };
            (address, Some(last))
        })
        .collect()
}

/// A MAC address as sing-box prints it, lowercase and with leading zeros.
#[cfg(feature = "rule-neighbor")]
pub(crate) fn format_mac(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(feature = "rule-dns")]
fn prefix_contains(prefix: &Subnet, ip: IpAddr) -> bool {
    let (net, addr, width) = match (prefix.addr, ip) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            (u128::from(u32::from(net)), u128::from(u32::from(addr)), 32)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => (u128::from(net), u128::from(addr), 128),
        _ => return false,
    };
    let bits = u32::from(prefix.bits).min(width);
    if bits == 0 {
        return true;
    }
    let shift = width - bits;
    (net >> shift) == (addr >> shift)
}

/// The answer a DNS condition looks at.
#[cfg(feature = "rule-dns")]
fn response<'a>(subject: &Subject<'a>) -> Option<&'a Message> {
    match subject {
        Subject::Query(asked) => asked.response,
        Subject::Connection(_) => None,
    }
}

/// The domain the domain items look at: of a query its name, of a connection the sniffed
/// one, else the destination's; lowercased, without the final dot of a fully qualified name.
#[cfg(feature = "rule-domain")]
fn domain_host<'a>(subject: &Subject<'a>) -> Option<Cow<'a, str>> {
    let host = match subject {
        Subject::Query(asked) => asked.query.domain.as_str(),
        Subject::Connection(metadata) => match (metadata.domain(), &metadata.destination) {
            (Some(domain), _) => domain,
            (None, Destination::Domain(domain, _)) => &**domain,
            (None, Destination::Socket(_)) => return None,
        },
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    if host
        .bytes()
        .all(|byte| byte.is_ascii() && !byte.is_ascii_uppercase())
    {
        Some(Cow::Borrowed(host))
    } else {
        Some(Cow::Owned(host.to_lowercase()))
    }
}

#[cfg(feature = "rule-ip")]
fn source_ip(subject: &Subject<'_>) -> Option<IpAddr> {
    subject.metadata().map(|metadata| metadata.source.ip())
}

/// The addresses the destination address items look at: of a connection the destination's
/// own, else what a `resolve` action found for its domain; of a query matched on its answer,
/// the answer's. A query otherwise has no destination.
#[cfg(any(feature = "rule-ip", feature = "rule-dns"))]
fn destination_ips<'a>(subject: &Subject<'a>) -> impl Iterator<Item = IpAddr> + 'a {
    let (socket, resolved, response) = match subject {
        Subject::Connection(metadata) => match &metadata.destination {
            Destination::Socket(addr) => (Some(addr.ip()), &[][..], None),
            Destination::Domain(..) => (None, metadata.learned().resolved.as_slice(), None),
        },
        Subject::Query(asked) if asked.from_response => (None, &[][..], asked.response),
        Subject::Query(_) => (None, &[][..], None),
    };
    socket
        .into_iter()
        .chain(resolved.iter().copied())
        .chain(response.map(Message::addresses).into_iter().flatten())
}

#[cfg(feature = "rule-port")]
fn port(subject: &Subject<'_>, source: bool) -> u16 {
    match (subject, source) {
        (Subject::Connection(metadata), false) => metadata.destination.port(),
        (_, true) => subject
            .metadata()
            .map_or(0, |metadata| metadata.source.port()),
        // sing-box clears a query's destination.
        (Subject::Query(_), false) => 0,
    }
}

/// sing's `N.IsPublicAddr`.
#[cfg(feature = "rule-ip")]
fn is_public(ip: IpAddr) -> bool {
    // Go's `netip.Addr` predicates unmap first.
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_unspecified())
        }
        IpAddr::V6(v6) => {
            let interface_local_multicast = v6.segments()[0] & 0xff0f == 0xff01;
            !(v6.is_unique_local()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || interface_local_multicast
                || v6.is_unspecified())
        }
    }
}

/// `start:end`, `start:` or `:end`.
#[cfg(feature = "rule-port")]
fn parse_port_range(range: &str) -> Result<(u16, u16), String> {
    let bad = || format!("bad port range: {range}");
    let (start, end) = range.split_once(':').ok_or_else(bad)?;
    let parse = |text: &str| {
        text.parse::<u16>()
            .map_err(|error| format!("{}: {error}", bad()))
    };
    let start = if start.is_empty() { 0 } else { parse(start)? };
    let end = if end.is_empty() {
        u16::MAX
    } else {
        parse(end)?
    };
    Ok((start, end))
}

#[cfg(all(test, any(feature = "rule-port", feature = "rule-domain")))]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "rule-port")]
    fn port_ranges_open_at_either_end() {
        assert_eq!(parse_port_range("1000:2000"), Ok((1000, 2000)));
        assert_eq!(parse_port_range(":3000"), Ok((0, 3000)));
        assert_eq!(parse_port_range("4000:"), Ok((4000, 65535)));
        assert_eq!(parse_port_range("80").unwrap_err(), "bad port range: 80");
    }

    /// Go's RE2 has these classes, so the `regex` features the workspace keeps must too.
    #[test]
    #[cfg(feature = "rule-domain")]
    fn domain_regex_takes_the_classes_of_re2() {
        for expression in [r"^\pL+$", r"\p{Greek}", r"(?i)пример", r"^\w+\.\d$"] {
            assert!(
                Item::domain_regex(&[expression.to_string()]).is_ok(),
                "{expression}"
            );
        }
    }
}

/// Condition families present in this router build.
pub const AVAILABLE: &[&str] = &[
    #[cfg(feature = "rule-metadata")]
    "rule-metadata",
    #[cfg(feature = "rule-ip")]
    "rule-ip",
    #[cfg(feature = "rule-domain")]
    "rule-domain",
    #[cfg(feature = "rule-dns")]
    "rule-dns",
    #[cfg(feature = "rule-port")]
    "rule-port",
    #[cfg(feature = "rule-network")]
    "rule-network",
    #[cfg(feature = "rule-neighbor")]
    "rule-neighbor",
];

#[cfg(any(
    not(feature = "rule-metadata"),
    not(feature = "rule-ip"),
    not(feature = "rule-domain"),
    not(feature = "rule-dns"),
    not(feature = "rule-port"),
    not(feature = "rule-network"),
    not(feature = "rule-neighbor")
))]
fn unavailable(feature: &str) -> String {
    format!(
        "rule condition is not built in (feature `{feature}`); available: {}",
        if AVAILABLE.is_empty() {
            "(none)".into()
        } else {
            AVAILABLE.join(", ")
        }
    )
}
