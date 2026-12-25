//! What DNS is to the rest of the process: lookups for connections and the outbounds that
//! open them, answers to the queries connections carry, and the domains behind fake
//! addresses. The DNS module itself sits behind [`Dns`].

use crate::{read, write};
use std::any::Any;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use std::collections::HashMap;

use crate::options::DomainStrategy;

use crate::BoxFuture;
use crate::adapter::{Outbounds, RuleSet};
use crate::plan::Plan;
use crate::session::Metadata;

/// How a domain is looked up (`domain_resolver`, the `resolve` action): by the rules, or by
/// one server, with these options.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Resolver {
    /// The server to ask; empty to go by the rules.
    pub server: String,
    pub strategy: DomainStrategy,
    pub disable_cache: bool,
    pub disable_optimistic_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub timeout: Option<Duration>,
    /// An address, not masked, and its prefix length.
    pub client_subnet: Option<(IpAddr, u8)>,
}

/// Who a lookup is for.
#[derive(Clone, Copy, Default)]
pub struct Lookup<'a> {
    /// Ties log lines to the connection.
    pub id: usize,
    pub metadata: Option<&'a Metadata>,
    /// The outbound that looks the domain up, for DNS rules that match on it.
    pub outbound: Option<&'a str>,
    pub resolver: Option<&'a Resolver>,
}

/// A lookup or a query an upstream failed, as its error tells: lookups pass through dialers as
/// text, so what decided them is read back from it.
#[derive(Debug, PartialEq, Eq)]
pub struct Failure<'a> {
    /// The rule of `dns.rules` that chose the upstream; `None` for `dns.final` or a resolver.
    pub rule: Option<usize>,
    pub upstream: &'a str,
    pub error: &'a str,
}

impl<'a> Failure<'a> {
    /// `None` when the error names no upstream, such as a name that does not exist.
    pub fn of(error: &'a str) -> Option<Failure<'a>> {
        let (rule, rest) = match error.split_once("dns rule[") {
            Some((_, rest)) => {
                let (index, rest) = rest.split_once("]: ")?;
                (Some(index.parse().ok()?), rest)
            }
            None => {
                let start = error
                    .find("dns.final: ")
                    .or_else(|| error.find("dns resolver"))?;
                (None, &error[start..])
            }
        };
        let (_, server) = rest
            .split_once(": dns/")
            .or_else(|| rest.split_once("dns/"))?;
        let (upstream, error) = server.split_once('[')?.1.split_once("]: ")?;
        Some(Failure {
            rule,
            upstream,
            error,
        })
    }
}

/// What a destination address stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FakeIp {
    /// A real address.
    Real,
    /// A fake address given out for this domain.
    Domain(String),
    /// A fake address nobody is known to have been given.
    Missing,
}

/// What a flow to a fake address keeps for as long as it runs.
pub type FakeHold = Box<dyn std::any::Any + Send + Sync>;

/// How an answer labeled `fakeip` reaches a client while `auto_nft` lets the kernel carry what
/// the rules send to it (`fakeip_for_direct: false`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealAnswer {
    Refuse,
    Drop,
    Fake,
    /// The domain's real addresses, if each passes [`RealAnswers::address`].
    Real,
}

/// What the route rules and the capture set say of a domain before it is answered.
pub trait RealAnswers: Send + Sync {
    /// Where the rules may take connections to `domain` from `source`, when it is known, before
    /// its addresses are looked at.
    fn domain(&self, domain: &str, source: Option<IpAddr>) -> RealAnswer;

    /// Whether every connection to `address` for `domain` goes to the kernel past the capture.
    fn address(&self, domain: &str, address: IpAddr, source: Option<IpAddr>) -> bool;
}

/// The ranges fake addresses come from, as (first, last), which the DNS module publishes: they
/// only mean something to the proxy.
pub struct FakeRanges(pub Vec<(IpAddr, IpAddr)>);

pub trait Dns: Send + Sync {
    /// For the DNS module that built it, to take over parts of it on a reload.
    fn as_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync>;

    /// Decides what needs the rule-sets loaded: called once they are.
    fn start(&self) -> Result<(), String> {
        Ok(())
    }

    fn lookup<'a>(
        &'a self,
        domain: &'a str,
        lookup: Lookup<'a>,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>>;

    /// Answers a query a connection carried, cut to fit a datagram when `udp`. An error, a
    /// dropped query among them, closes the connection.
    fn exchange<'a>(
        &'a self,
        query: &'a [u8],
        metadata: &'a Metadata,
        udp: bool,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>>;

    fn fake_ip(&self, _ip: IpAddr) -> FakeIp {
        FakeIp::Real
    }

    /// Keeps a fake address from going to another domain while the returned value lives.
    fn hold_fake_ip(&self, _ip: IpAddr) -> Option<FakeHold> {
        None
    }

    /// The domain an address was last answered for, with `reverse_mapping`.
    fn reverse(&self, _ip: IpAddr) -> Option<String> {
        None
    }

    /// Hands over the services of the configuration that runs, the cache file among them, to
    /// keep what outlives a restart.
    fn attach_services(&self, _services: &crate::Services) {}

    /// Lets answers labeled `fakeip` be real where `answers` says so; `None` fakes them all.
    fn set_real_answers(&self, _answers: Option<Arc<dyn RealAnswers>>) {}
}

/// The DNS of the running configuration, for components built before it: outbounds look up
/// domains through whichever DNS is current.
#[derive(Default)]
pub struct DnsCell {
    current: RwLock<Option<Arc<dyn Dns>>>,
    /// `route.default_domain_resolver`.
    default_resolver: RwLock<Option<Resolver>>,
}

impl DnsCell {
    pub fn new() -> Arc<DnsCell> {
        Arc::new(DnsCell::default())
    }

    pub fn get(&self) -> Option<Arc<dyn Dns>> {
        read(&self.current).clone()
    }

    pub fn set(&self, dns: Arc<dyn Dns>, default_resolver: Option<Resolver>) {
        *write(&self.current) = Some(dns);
        *write(&self.default_resolver) = default_resolver;
    }

    /// Looks a domain up for an outbound by its own resolver, else the configuration's default.
    pub async fn lookup(
        &self,
        domain: &str,
        mut lookup: Lookup<'_>,
    ) -> Result<Vec<IpAddr>, String> {
        let dns = self.get().ok_or_else(|| "DNS is not ready".to_string())?;
        let default = read(&self.default_resolver).clone();
        if lookup.resolver.is_none() {
            lookup.resolver = default.as_ref();
        }
        dns.lookup(domain, lookup).await
    }
}

/// What DNS transports reach beyond their own options.
#[derive(Clone, Default)]
pub struct DnsContext {
    /// The DNS that runs; weak, since DNS holds the transports.
    pub dns: std::sync::Weak<DnsCell>,
    /// The host's neighbours, for `neighbor_domain`.
    pub host: Option<Arc<dyn crate::host::Host>>,
    /// The services of the configuration that runs, the certificate store among them.
    pub services: crate::Services,
}

/// No DNS: for builds without it. A configuration with DNS servers or rules fails, lookups do.
pub fn no_dns(
    sections: &crate::config::Blocks,
    _outbounds: &Outbounds<'_>,
    _rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
    _previous: Option<&Arc<dyn Dns>>,
    _plan: &Plan,
    _context: &DnsContext,
) -> Result<Arc<dyn Dns>, String> {
    // A section that sets nothing needs no implementation.
    if sections.sets("dns") {
        Err("DNS is not built in".to_string())
    } else {
        Ok(Arc::new(NoDns))
    }
}

struct NoDns;

impl Dns for NoDns {
    fn as_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    fn lookup<'a>(
        &'a self,
        domain: &'a str,
        _lookup: Lookup<'a>,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(async move { Err(format!("lookup {domain}: DNS is not built in")) })
    }

    fn exchange<'a>(
        &'a self,
        _query: &'a [u8],
        _metadata: &'a Metadata,
        _udp: bool,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async { Err("DNS is not built in".to_string()) })
    }
}
