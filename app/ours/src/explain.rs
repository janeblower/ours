//! `explain`: where a connection would go, and which rules said so; with `--dns`, where a DNS
//! query would go.
//!
//! The rules are walked as for a live connection, through the same matching code and the same
//! rule-sets, but on a connection described by flags. What sniffing would find is given as flags
//! too, and so are the addresses a `resolve` action would find. No server is asked: DNS rules
//! that match on an answer are shown undecided.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ours_api::config::Config;
#[cfg(feature = "dns")]
use ours_api::options::DNSQueryType;
use ours_api::route::{Evaluation, RejectMethod};
use ours_api::{Destination, Metadata, Network};
use ours_kernel::graph::effective_tag;
use ours_kernel::{Instance, Runtime};
#[cfg(feature = "dns")]
use ours_mod_dns::rules::Query;
use ours_route_api::walk::{Decision, Step, step};

/// The protocols sniffing reports, which `--protocol` takes.
const PROTOCOLS: &[&str] = &[
    "tls",
    "http",
    "quic",
    "dns",
    "stun",
    "bittorrent",
    "dtls",
    "ssh",
    "rdp",
    "ntp",
];

pub(crate) fn destination(text: &str) -> Result<Destination, String> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(Destination::Socket(addr));
    }
    let (host, port) = text
        .rsplit_once(':')
        .ok_or_else(|| format!("destination without a port: {text}"))?;
    let port = port
        .parse()
        .map_err(|_| format!("invalid port in destination: {text}"))?;
    Ok(Destination::Domain(host.into(), port))
}

pub(crate) fn connection(
    options: &Config,
    flags: &HashMap<String, String>,
) -> Result<Metadata, String> {
    let flag = |name: &str| flags.get(name).map(String::as_str);
    let inbound = flag("inbound").ok_or("explain needs --inbound")?;
    let inbound_type = options
        .inbounds
        .iter()
        .enumerate()
        .find_map(|(index, (name, blocks))| {
            if effective_tag(name, index) == inbound {
                blocks.kind()
            } else {
                None
            }
        })
        .and_then(|kind| crate::modules::get().key("inbounds", kind))
        .ok_or_else(|| format!("inbound not found: {inbound}"))?;
    let network = match flag("network").unwrap_or("tcp") {
        "tcp" => Network::Tcp,
        "udp" => Network::Udp,
        other => return Err(format!("unknown network: {other}")),
    };
    let source = flag("source")
        .unwrap_or("0.0.0.0:0")
        .parse()
        .map_err(|_| "--source takes an address and a port")?;
    let destination = destination(flag("destination").ok_or("explain needs --destination")?)?;
    let mut metadata = Metadata::new(inbound.into(), inbound_type, network, source, destination);
    if let Some(protocol) = flag("protocol") {
        let known = PROTOCOLS
            .iter()
            .find(|known| **known == protocol)
            .ok_or_else(|| format!("unknown protocol: {protocol}"))?;
        metadata.learn().protocol = Some(known);
    }
    if let Some(domain) = flag("domain") {
        metadata.learn().domain = Some(Arc::from(domain));
    }
    if let Some(client) = flag("client") {
        metadata.learn().client = Some(Arc::from(client));
    }
    if let Some(user) = flag("user") {
        metadata.learn().user = Some(Arc::from(user));
    }
    Ok(metadata)
}

pub fn run(options: &Config, flags: &HashMap<String, String>) -> Result<(), String> {
    if flags.contains_key("dns") {
        return run_dns(options, flags);
    }
    let metadata = connection(options, flags)?;
    let resolved = flags
        .get("resolved")
        .map(|list| {
            list.split(',')
                .map(|ip| ip.trim().parse::<IpAddr>())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "--resolved takes IP addresses, separated by commas".to_string())
        })
        .transpose()?;
    let instance = started(options)?;
    let rules = instance.rules();
    let mut trace = Vec::new();
    let mut evaluation = Evaluation::default();
    let mut routed = metadata.clone();
    routed.restore_destination();
    let mut notes = Vec::new();
    let decision = loop {
        match step(
            &mut evaluation,
            rules.as_ref(),
            &mut routed,
            Some(&mut trace),
        ) {
            Step::Done(decision) => break decision,
            Step::Sniff(_) => {}
            Step::Resolve(_) => {
                let note = match (&resolved, &routed.destination) {
                    (_, Destination::Socket(_)) => {
                        "    nothing to resolve: the destination is an address"
                    }
                    (Some(addresses), _) => {
                        routed.learn().resolved = addresses.clone();
                        "    resolved to the addresses of --resolved"
                    }
                    (None, _) => {
                        "    not resolved: explain asks no server; give the addresses with --resolved"
                    }
                };
                notes.push((trace.len(), note));
            }
        }
    };
    for (at, traced) in trace.iter().enumerate() {
        let rule = if traced.rule.is_empty() {
            "(any connection)"
        } else {
            &traced.rule
        };
        let verdict = if traced.matched {
            "matched"
        } else {
            "no match"
        };
        println!(
            "rule[{}] {rule} => {}: {verdict}",
            traced.index, traced.action
        );
        if !traced.why.is_empty() {
            println!("    {}", traced.why);
        }
        for (_, note) in notes.iter().filter(|(after, _)| *after == at + 1) {
            println!("{note}");
        }
    }
    let rule = evaluation
        .rule
        .map(|index| format!(" (rule[{index}])"))
        .unwrap_or_default();
    match decision {
        Decision::Outbound(tag) => println!("=> outbound {tag}{rule}"),
        Decision::Default => {
            println!(
                "=> outbound {} (route.final: no rule decided)",
                instance.default_outbound().tag()
            );
        }
        Decision::Reject(method) => {
            let method = match method {
                RejectMethod::Default => "",
                RejectMethod::Drop => " (drop)",
                RejectMethod::Reply => " (reply)",
            };
            println!("=> reject{method}{rule}");
        }
        Decision::HijackDns => println!("=> hijack-dns{rule}"),
    }
    if routed.destination != metadata.destination {
        println!("   to {}", routed.destination);
    }
    Ok(())
}

/// The configuration built for a command, which may run beside the instance that holds its cache.
pub(crate) fn built(options: &Config) -> Result<Instance, String> {
    let mut options = options.clone();
    ours_config::options::read_cache_only(&mut options.sections);
    Instance::new(&options, crate::modules::get())
}

/// The configuration built, its rule-sets loaded and DNS started, nothing opened.
fn started(options: &Config) -> Result<Instance, String> {
    let instance = built(options)?;
    let runtime = Runtime::new(&[]).map_err(|error| format!("start runtime: {error}"))?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("start runtime: {error}"))?
        .block_on(instance.start_rule_sets(&runtime))?;
    instance.dns().start()?;
    Ok(instance)
}

/// The connection a query of `flags` comes with, if they tell of one.
#[cfg(feature = "dns")]
fn dns_connection(
    options: &Config,
    flags: &HashMap<String, String>,
) -> Result<Option<Metadata>, String> {
    if !flags.contains_key("inbound") {
        return Ok(None);
    }
    let mut flags = flags.clone();
    flags
        .entry("destination".to_string())
        .or_insert_with(|| "0.0.0.0:53".to_string());
    flags
        .entry("network".to_string())
        .or_insert_with(|| "udp".to_string());
    connection(options, &flags).map(Some)
}

/// Walks the DNS rules of `instance` for the query of `flags`.
#[cfg(feature = "dns")]
fn walk_dns(
    instance: &Instance,
    metadata: Option<&Metadata>,
    flags: &HashMap<String, String>,
) -> Result<(DNSQueryType, ours_mod_dns::router::Explained), String> {
    let query_type = match flags.get("type") {
        None => DNSQueryType(1),
        Some(name) => DNSQueryType::from_name(name)
            .or_else(|| name.parse().ok().map(DNSQueryType))
            .ok_or_else(|| format!("unknown query type: {name}"))?,
    };
    let module = Arc::clone(instance.dns())
        .as_any()
        .downcast::<ours_mod_dns::module::Module>()
        .map_err(|_| "DNS is not built in".to_string())?;
    let ip_version = match query_type.0 {
        1 => 4,
        28 => 6,
        _ => 0,
    };
    let domain = flags.get("dns").map_or("", String::as_str);
    let query = Query {
        metadata,
        domain: domain.trim_end_matches('.').to_string(),
        query_type: query_type.0,
        ip_version,
        ..Query::default()
    };
    Ok((query_type, module.router().explain(&query)))
}

/// Where the query of `flags` would go in the instance that runs, for the Admin API.
#[cfg(feature = "dns")]
pub(crate) fn dns(
    instance: &Instance,
    options: &Config,
    flags: &HashMap<String, String>,
) -> Result<ui::Explained, String> {
    let dns = options
        .sections
        .get::<ours_dns_types::options::DNSOptions>("dns")
        .ok_or("there is no dns section")?;
    let mut flags = flags.clone();
    let source = match flags.get("source") {
        None => None,
        Some(source) => {
            let ip: IpAddr = source
                .parse()
                .map_err(|_| format!("source: `{source}` is not an IP address"))?;
            Some(SocketAddr::new(ip, 0))
        }
    };
    if let Some(source) = source {
        flags.insert("source".to_string(), source.to_string());
    }
    let metadata = match (dns_connection(options, &flags)?, source) {
        (None, Some(source)) => Some(Metadata::new(
            "".into(),
            "",
            Network::Udp,
            source,
            Destination::Socket(SocketAddr::from(([0, 0, 0, 0], 53))),
        )),
        (metadata, _) => metadata,
    };
    let (query_type, explained) = walk_dns(instance, metadata.as_ref(), &flags)?;
    let rule = explained
        .steps
        .last()
        .filter(|step| step.matched && !explained.decision.ends_with("no rule decided)"))
        .map(|step| step.index);
    let upstream = explained
        .decision
        .strip_prefix("server ")
        .and_then(|server| server.rsplit_once(" ("))
        .map(|(tag, _)| tag.to_string());
    let skip = &dns.skip_filter;
    Ok(ui::Explained {
        query_type: query_type.to_string(),
        skip_adblock: rule.is_some_and(|rule| skip.rules.contains(&rule))
            || upstream
                .as_ref()
                .is_some_and(|upstream| skip.upstreams.contains(upstream)),
        trace: explained
            .steps
            .into_iter()
            .map(|step| ours_api::route::Traced {
                index: step.index,
                rule: step.rule,
                matched: step.matched,
                why: step.why,
                action: step.action,
            })
            .collect(),
        rule,
        upstream,
    })
}

#[cfg(not(feature = "dns"))]
pub(crate) fn dns(
    _instance: &Instance,
    _options: &Config,
    _flags: &HashMap<String, String>,
) -> Result<ui::Explained, String> {
    Err("DNS is not built in (feature `dns`)".into())
}

#[cfg(feature = "dns")]
fn run_dns(options: &Config, flags: &HashMap<String, String>) -> Result<(), String> {
    let metadata = dns_connection(options, flags)?;
    let instance = started(options)?;
    let (_, explained) = walk_dns(&instance, metadata.as_ref(), flags)?;
    if explained.legacy {
        println!("legacy mode: address conditions filter the answers of a rule's server");
    }
    for step in &explained.steps {
        let rule = if step.rule.is_empty() {
            "(any query)"
        } else {
            &step.rule
        };
        let verdict = if step.matched { "matched" } else { "no match" };
        println!(
            "dns rule[{}] {rule} => {}: {verdict}",
            step.index, step.action
        );
        if !step.why.is_empty() {
            println!("    {}", step.why);
        }
    }
    println!("=> {}", explained.decision);
    Ok(())
}

#[cfg(not(feature = "dns"))]
fn run_dns(_options: &Config, _flags: &HashMap<String, String>) -> Result<(), String> {
    Err("DNS is not built in (feature `dns`)".into())
}
