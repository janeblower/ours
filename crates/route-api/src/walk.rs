//! The walk through the rules, as sing-box does it: `route-options` and `sniff` change what later
//! rules see and the walk goes on, `route` and `reject` end it, and without a final rule the
//! connection takes the default outbound. The walk stops for sniffing, the one step that needs the
//! connection's data; a reload or an explanation walks again without it, from what sniffing found
//! the first time.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ours_api::dns::Resolver;
use ours_api::route::{Action, Evaluation, Override, RejectMethod, RouteOptions, Rules, Sniff};
use ours_api::session::{Destination, Metadata};
use tracing::debug;

/// One rule as an explanation saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Traced {
    pub index: usize,
    pub rule: String,
    pub matched: bool,
    pub why: String,
    pub action: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// `route.final`, or the first outbound.
    Default,
    Outbound(String),
    Reject(RejectMethod),
    HijackDns,
}

pub enum Step<'a> {
    /// A `sniff` action matched: sniff, then walk on.
    Sniff(&'a Sniff),
    /// A `resolve` action matched: look the domain up, then walk on.
    Resolve(&'a Resolver),
    Done(Decision),
}

/// Walks on to the next action that needs the connection's data, or to the decision.
pub fn step<'a>(
    evaluation: &mut Evaluation,
    rules: &'a dyn Rules,
    metadata: &mut Metadata,
    trace: Option<&mut Vec<Traced>>,
) -> Step<'a> {
    step_limited(evaluation, rules, metadata, trace, usize::MAX)
}

pub fn step_limited<'a>(
    evaluation: &mut Evaluation,
    rules: &'a dyn Rules,
    metadata: &mut Metadata,
    mut trace: Option<&mut Vec<Traced>>,
    limit: usize,
) -> Step<'a> {
    while evaluation.next < rules.len() {
        let index = evaluation.next;
        evaluation.next += 1;
        let mut why = String::new();
        let recording = trace.as_ref().is_some_and(|trace| trace.len() < limit);
        let matched = rules.matches(index, metadata, recording.then_some(&mut why));
        let action = rules.action(index);
        if recording && let Some(trace) = trace.as_deref_mut() {
            let rule = rules.describe(index).to_string();
            trace.push(Traced {
                index,
                rule,
                matched,
                why,
                action: action.to_string(),
            });
        }
        if !matched {
            continue;
        }
        match rules.describe(index) {
            "" => debug!("[{}] match[{index}] => {action}", metadata.id),
            rule => debug!("[{}] match[{index}] {rule} => {action}", metadata.id),
        }
        match action {
            Action::RouteOptions(options) => apply(evaluation, options, metadata),
            Action::Route { outbound, options }
            | Action::Bypass {
                outbound: Some(outbound),
                options,
            } => {
                apply(evaluation, options, metadata);
                evaluation.rule = Some(index);
                return Step::Done(Decision::Outbound(outbound.clone()));
            }
            Action::Bypass { outbound: None, .. } => {}
            Action::Reject(reject) => {
                evaluation.rule = Some(index);
                return Step::Done(Decision::Reject(reject.method));
            }
            Action::Sniff(sniff) => return Step::Sniff(sniff),
            Action::Resolve(resolver) => return Step::Resolve(resolver),
            Action::HijackDns => {
                evaluation.rule = Some(index);
                return Step::Done(Decision::HijackDns);
            }
        }
    }
    debug!("[{}] no rule matched => final", metadata.id);
    Step::Done(Decision::Default)
}

fn apply(evaluation: &mut Evaluation, options: &RouteOptions, metadata: &mut Metadata) {
    if (options.override_address.is_some() || options.override_port.is_some())
        && metadata.learned().original_destination.is_none()
    {
        let original = metadata.destination.clone();
        metadata.learn().original_destination = Some(original);
    }
    let port = options.override_port.unwrap_or(metadata.destination.port());
    // The tracker and every outbound read the metadata, so the override is kept there and
    // reflected in the destination it replaced.
    metadata.override_address = options.override_address.clone();
    metadata.override_port = options.override_port;
    if let Some(address) = &options.override_address {
        metadata.destination = match address {
            Override::Ip(ip) => Destination::Socket(SocketAddr::new(*ip, port)),
            Override::Domain(domain) => Destination::Domain(Arc::clone(domain), port),
        };
        if !metadata.learned().resolved.is_empty() {
            metadata.learn().resolved.clear();
        }
    } else if options.override_port.is_some() {
        metadata.destination = match &metadata.destination {
            Destination::Socket(addr) => Destination::Socket(SocketAddr::new(addr.ip(), port)),
            Destination::Domain(domain, _) => Destination::Domain(Arc::clone(domain), port),
        };
    }
    metadata.udp_connect |= options.udp_connect;
    metadata.udp_disable_domain_unmapping |= options.udp_disable_domain_unmapping;
    if options.udp_timeout.is_some() {
        evaluation.udp_timeout = options.udp_timeout;
    }
    if options.reload.is_some() {
        evaluation.reload = options.reload;
    }
    if !options.network.is_empty() {
        metadata.set_network_options(options.network.clone());
    }
}

/// Walks the rules without the connection's data: sniffing and resolving actions take what
/// they found already. Starts from the destination the inbound saw, so it can walk a routed connection
/// again.
pub fn walk(
    rules: &dyn Rules,
    metadata: &Metadata,
    trace: Option<&mut Vec<Traced>>,
) -> (Decision, Evaluation, Metadata) {
    walk_limited(rules, metadata, trace, usize::MAX)
}

pub fn walk_limited(
    rules: &dyn Rules,
    metadata: &Metadata,
    mut trace: Option<&mut Vec<Traced>>,
    limit: usize,
) -> (Decision, Evaluation, Metadata) {
    let mut metadata = metadata.clone();
    metadata.restore_destination();
    let mut evaluation = Evaluation::default();
    loop {
        if let Step::Done(decision) = step_limited(
            &mut evaluation,
            rules,
            &mut metadata,
            trace.as_deref_mut(),
            limit,
        ) {
            return (decision, evaluation, metadata);
        }
    }
}

/// How long a packet flow may stay idle by what routing knows of it: an explicit `udp_timeout`,
/// else sing-box's timeout for its protocol, sniffed or guessed from the port.
pub fn udp_timeout(evaluation: &Evaluation, metadata: &Metadata) -> Option<Duration> {
    if evaluation.udp_timeout.is_some() {
        return evaluation.udp_timeout;
    }
    let protocol = metadata.protocol().or(match metadata.destination.port() {
        53 => Some("dns"),
        123 => Some("ntp"),
        3478 => Some("stun"),
        443 => Some("quic"),
        _ => None,
    });
    match protocol? {
        "dns" | "ntp" | "stun" => Some(Duration::from_secs(10)),
        "quic" | "dtls" => Some(Duration::from_secs(30)),
        _ => None,
    }
}
