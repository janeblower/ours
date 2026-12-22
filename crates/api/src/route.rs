//! Rule actions, and where a walk through the rules stands.
//!
//! The rules themselves are matched elsewhere, behind [`Rules`]; `ours-route-api` walks them.

use std::any::Any;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::options::ReloadPolicy;

use crate::dns::Resolver;
use crate::session::Metadata;

// A `route-options` override, kept with the metadata it changes; named here where the rules that
// set it are compiled.
pub use crate::session::Override;

#[derive(Debug)]
pub enum Action {
    Route {
        outbound: String,
        options: RouteOptions,
    },
    RouteOptions(RouteOptions),
    /// Without tun to bypass, routes to its outbound like `route`, or does nothing without one.
    Bypass {
        outbound: Option<String>,
        options: RouteOptions,
    },
    Reject(Reject),
    Sniff(Sniff),
    /// Looks the destination domain up, for later rules to match on its addresses.
    Resolve(Resolver),
    /// Answers the DNS queries the connection carries itself.
    HijackDns,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RouteOptions {
    pub override_address: Option<Override>,
    pub override_port: Option<u16>,
    pub udp_timeout: Option<Duration>,
    pub udp_connect: bool,
    pub udp_disable_domain_unmapping: bool,
    pub reload: Option<ReloadPolicy>,
    /// `network_strategy`, `network_type`, `fallback_network_type` and `fallback_delay`: the
    /// interfaces the connection's dial may leave by.
    pub network: crate::network::NetworkOptions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectMethod {
    Default,
    Drop,
    Reply,
}

impl RejectMethod {
    /// The `method` of the reject action, `default` when it has none.
    pub fn name(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Drop => "drop",
            Self::Reply => "reply",
        }
    }
}

#[derive(Debug)]
pub struct Reject {
    pub method: RejectMethod,
    pub no_drop: bool,
}

pub struct Sniff {
    /// As configured, which also tells one sniff action from another.
    pub names: Vec<String>,
    /// The sniffers `names` selected, in the type the router and the dispatcher share; the contract
    /// stays out of `ours-sniff`.
    pub selected: Arc<dyn Any + Send + Sync>,
    pub timeout: Option<Duration>,
}

impl fmt::Debug for Sniff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sniff")
            .field("names", &self.names)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Sniff {
    /// sing-box's `C.ReadPayloadTimeout`.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(300);
}

/// Go's `time.Duration.String`, for the action descriptions in logs.
pub fn go_duration(duration: Duration) -> String {
    let nanos = duration.as_nanos();
    if nanos == 0 {
        return "0s".to_string();
    }
    if nanos < 1_000 {
        return format!("{nanos}ns");
    }
    if nanos < 1_000_000 {
        return format!("{}µs", trim(nanos as f64 / 1e3));
    }
    if nanos < 1_000_000_000 {
        return format!("{}ms", trim(nanos as f64 / 1e6));
    }
    let total = duration.as_secs_f64();
    let (hours, minutes) = ((total / 3600.0) as u64, ((total % 3600.0) / 60.0) as u64);
    let seconds = trim(total % 60.0);
    match (hours, minutes) {
        (0, 0) => format!("{seconds}s"),
        (0, _) => format!("{minutes}m{seconds}s"),
        _ => format!("{hours}h{minutes}m{seconds}s"),
    }
}

fn trim(value: f64) -> String {
    let text = format!("{value:.9}");
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

impl RouteOptions {
    fn descriptions(&self) -> Vec<String> {
        let mut out = Vec::new();
        match &self.override_address {
            Some(Override::Ip(ip)) => out.push(format!("override-address={ip}")),
            Some(Override::Domain(domain)) => out.push(format!("override-address={domain}")),
            None => {}
        }
        if let Some(port) = self.override_port {
            out.push(format!("override-port={port}"));
        }
        if let Some(policy) = self.reload {
            out.push(format!("reload={}", policy.as_str()));
        }
        if let Some(strategy) = self.network.strategy {
            out.push(format!("network-strategy={}", strategy.as_str()));
        }
        if !self.network.network_type.is_empty() {
            let kinds: Vec<&str> = self
                .network
                .network_type
                .iter()
                .map(crate::options::InterfaceType::as_str)
                .collect();
            out.push(format!("network-type={}", kinds.join(",")));
        }
        if !self.network.fallback_network_type.is_empty() {
            let kinds: Vec<&str> = self
                .network
                .fallback_network_type
                .iter()
                .map(crate::options::InterfaceType::as_str)
                .collect();
            out.push(format!("fallback-network-type={}", kinds.join(",")));
        }
        if let Some(delay) = self.network.fallback_delay {
            out.push(format!("fallback-delay={}", go_duration(delay)));
        }
        if self.udp_disable_domain_unmapping {
            out.push("udp-disable-domain-unmapping".to_string());
        }
        if self.udp_connect {
            out.push("udp-connect".to_string());
        }
        if self.udp_timeout.is_some() {
            out.push("udp-timeout".to_string());
        }
        out
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Action::Route { outbound, options } => {
                let mut parts = vec![outbound.clone()];
                parts.extend(options.descriptions());
                write!(f, "route({})", parts.join(","))
            }
            Action::RouteOptions(options) => {
                write!(f, "route-options({})", options.descriptions().join(","))
            }
            Action::Bypass { outbound: None, .. } => f.write_str("bypass()"),
            Action::Bypass {
                outbound: Some(outbound),
                options,
            } => {
                let mut parts = vec![outbound.clone()];
                parts.extend(options.descriptions());
                write!(f, "bypass({})", parts.join(","))
            }
            Action::Reject(reject) => match reject.method {
                RejectMethod::Default => f.write_str("reject"),
                RejectMethod::Drop => f.write_str("reject(drop)"),
                RejectMethod::Reply => f.write_str("reject(reply)"),
            },
            Action::Resolve(resolver) => {
                let mut options = Vec::new();
                if !resolver.server.is_empty() {
                    options.push(resolver.server.clone());
                }
                if resolver.strategy != crate::options::DomainStrategy::AsIs {
                    options.push(resolver.strategy.as_str().to_string());
                }
                if resolver.disable_cache {
                    options.push("disable_cache".to_string());
                }
                if resolver.disable_optimistic_cache {
                    options.push("disable_optimistic_cache".to_string());
                }
                if let Some(ttl) = resolver.rewrite_ttl {
                    options.push(format!("rewrite_ttl={ttl}"));
                }
                if let Some(timeout) = resolver.timeout {
                    options.push(format!("timeout={}", go_duration(timeout)));
                }
                if let Some((addr, bits)) = resolver.client_subnet {
                    options.push(format!("client_subnet={addr}/{bits}"));
                }
                if options.is_empty() {
                    f.write_str("resolve")
                } else {
                    write!(f, "resolve({})", options.join(","))
                }
            }
            Action::HijackDns => f.write_str("hijack-dns"),
            Action::Sniff(sniff) => match (sniff.names.is_empty(), sniff.timeout) {
                (true, None) => f.write_str("sniff"),
                (false, None) => write!(f, "sniff({})", sniff.names.join(",")),
                (true, Some(timeout)) => write!(f, "sniff({})", go_duration(timeout)),
                (false, Some(timeout)) => write!(
                    f,
                    "sniff({},{})",
                    sniff.names.join(","),
                    go_duration(timeout)
                ),
            },
        }
    }
}

/// Compiled rules, in order.
pub trait Rules: Send + Sync {
    fn len(&self) -> usize;

    /// The rules as the router that compiled them knows them, for analyses of its own.
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether rule `index` matches the connection. With `why`, also says on what it matched or
    /// failed.
    fn matches(&self, index: usize, metadata: &Metadata, why: Option<&mut String>) -> bool;

    fn action(&self, index: usize) -> &Action;

    /// The rule's conditions, as sing-box writes them in its logs.
    fn describe(&self, index: usize) -> &str;

    /// Whether rule `index` matches against the rule-set `tag`, so an update of the rule-set
    /// may change what it matches.
    fn uses_rule_set(&self, _index: usize, _tag: &str) -> bool {
        false
    }

    /// What the rules need looked up before they are walked: the process behind the connection,
    /// its neighbour's MAC and hostname, the default interface's type. A router answers with the
    /// conditions it has; one whose conditions need none says so.
    fn needs(&self, _metadata: &Metadata) -> Needs {
        Needs::default()
    }

    /// What its conditions need at all, whatever a connection has learned: the instance probes
    /// the host with this, so a configuration that matches on a mechanism the host cannot offer
    /// fails at start rather than matching nothing.
    fn dependencies(&self) -> Needs {
        Needs::default()
    }
}

/// What the rules of a configuration look up before matching. A lookup costs a netlink round
/// trip or a walk of `/proc`, so one is made only when some rule matches on it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Needs {
    pub process: bool,
    pub neighbour: bool,
    pub network_type: bool,
}

impl Needs {
    /// What either needs.
    pub fn or(self, other: Needs) -> Needs {
        Needs {
            process: self.process | other.process,
            neighbour: self.neighbour | other.neighbour,
            network_type: self.network_type | other.network_type,
        }
    }
}

/// One rule as an explanation saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Traced {
    pub index: usize,
    pub rule: String,
    pub matched: bool,
    pub why: String,
    pub action: String,
}

/// Where a walk through the rules stands.
#[derive(Clone, Debug, Default)]
pub struct Evaluation {
    /// The rule to look at next.
    pub next: usize,
    /// The rule that decided, if one did.
    pub rule: Option<usize>,
    pub udp_timeout: Option<Duration>,
    pub reload: Option<ReloadPolicy>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_as_go_prints_them() {
        assert_eq!(go_duration(Duration::from_millis(300)), "300ms");
        assert_eq!(go_duration(Duration::from_secs(1)), "1s");
        assert_eq!(go_duration(Duration::from_millis(1500)), "1.5s");
        assert_eq!(go_duration(Duration::from_secs(90)), "1m30s");
        assert_eq!(go_duration(Duration::from_secs(3600)), "1h0m0s");
    }
}
