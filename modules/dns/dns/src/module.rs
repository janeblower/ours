//! The DNS of a configuration as the process runs it: its servers, the cache and the router,
//! built from the `dns` section. A reload keeps the servers it leaves unchanged, with their
//! sockets, the fake address table and what the cache holds of them.

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use ours_api::component::effective_tag;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::{BoxFuture, FakeIp, Lookup, Metadata, Outbounds, Plan, RuleSet};
#[cfg(feature = "local")]
use ours_dns_types::options::LocalDNSServerOptions;
use ours_dns_types::options::{DNSClientOptions, DNSOptions};

use crate::client::{Client, ClientOptions, QueryOptions, Server, Subnet};
use crate::message::Message;
use crate::router::Router;
use crate::rules::{Action, LookupOptions};
use crate::transport;

pub use crate::rules::Compile;

/// sing-box's default `optimistic.timeout`.
const OPTIMISTIC_TIMEOUT: Duration = Duration::from_secs(3 * 24 * 60 * 60);
/// The tag of the server added when the configuration has none.
#[cfg(feature = "local")]
const IMPLICIT: &str = "local";

pub struct Module {
    router: Router,
    servers: HashMap<String, Server>,
    client: Arc<Client>,
    client_options: DNSClientOptions,
    /// The servers whose stored answers a new client may take: those a reload kept, or every
    /// one at start (`None`).
    restorable: Option<HashSet<String>>,
}

fn duration(value: &ours_codec::types::Duration) -> Option<Duration> {
    u64::try_from(value.as_nanos())
        .ok()
        .filter(|&nanos| nanos > 0)
        .map(Duration::from_nanos)
}

/// Builds DNS from a `dns` section, with the running instance's resolver link and certificate
/// store: what tests that write the section use.
pub fn build_with_context(
    options: &DNSOptions,
    outbounds: &Outbounds<'_>,
    rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
    previous: Option<&Arc<dyn ours_api::Dns>>,
    plan: &Plan,
    compile: Compile,
    context: &ours_api::DnsContext,
) -> Result<Arc<dyn ours_api::Dns>, String> {
    build_dns(
        options.clone(),
        &Default::default(),
        outbounds,
        rule_sets,
        previous,
        plan,
        compile,
        context,
    )
}

/// Builds DNS from the `dns` section this module decoded.
pub fn build_with_sections(
    sections: &ours_api::config::Blocks,
    outbounds: &Outbounds<'_>,
    rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
    previous: Option<&Arc<dyn ours_api::Dns>>,
    plan: &Plan,
    compile: Compile,
    context: &ours_api::DnsContext,
) -> Result<Arc<dyn ours_api::Dns>, String> {
    let dns = sections
        .get::<ours_dns_types::options::DNSOptions>("dns")
        .cloned()
        .unwrap_or_default();
    build_dns(
        dns,
        &ours_config::dial::namespaces(&context.services),
        outbounds,
        rule_sets,
        previous,
        plan,
        compile,
        context,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "the parts of one configuration the DNS is built from"
)]
fn build_dns(
    dns: ours_dns_types::options::DNSOptions,
    namespaces: &ours_net_sys::netns::Namespaces,
    outbounds: &Outbounds<'_>,
    rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
    previous: Option<&Arc<dyn ours_api::Dns>>,
    plan: &Plan,
    compile: Compile,
    context: &ours_api::DnsContext,
) -> Result<Arc<dyn ours_api::Dns>, String> {
    let previous: Option<Arc<Module>> =
        previous.and_then(|previous| Arc::clone(previous).as_any().downcast().ok());
    if let Some(previous) = previous.as_ref().filter(|_| unchanged(plan)) {
        return Ok(Arc::clone(previous) as Arc<dyn ours_api::Dns>);
    }
    let skip_filter = dns.skip_filter;
    let dns = dns.raw;
    validate_bootstrap(&dns.servers)?;
    let client_options = &dns.client;
    let optimistic = match client_options
        .optimistic
        .as_ref()
        .filter(|optimistic| optimistic.enabled)
    {
        Some(_) if client_options.disable_cache => {
            return Err(
                "`dns.cache.optimistic` requires the DNS cache. Set `dns.cache.disabled` to false."
                    .to_string(),
            );
        }
        Some(_) if client_options.disable_expire => {
            return Err(
                "`dns.cache.optimistic` requires DNS cache entries to expire. Set `dns.cache.disable_expire` to false."
                    .to_string(),
            );
        }
        Some(optimistic) => Some(duration(&optimistic.timeout).unwrap_or(OPTIMISTIC_TIMEOUT)),
        None => None,
    };

    let mut servers = HashMap::new();
    let mut kept_servers = HashSet::new();
    let mut first = None;
    for (index, server_options) in dns.servers.iter().enumerate() {
        let tag = effective_tag(&server_options.tag, index);
        let id = ComponentId::new(ComponentKind::DnsServer, tag.as_str());
        let kept = previous
            .as_ref()
            .filter(|_| plan.unchanged.contains(&id))
            .and_then(|previous| previous.servers.get(&tag))
            .cloned();
        let server = match kept {
            Some(server) => {
                kept_servers.insert(tag.clone());
                server
            }
            None => Server::new(
                transport::build_with_context(&tag, server_options, outbounds, namespaces, context)
                    .map_err(|error| format!("DNS server `{tag}`: {error}"))?,
            ),
        };
        first.get_or_insert_with(|| tag.clone());
        servers.insert(tag, server);
    }
    let default = match (dns.r#final.as_str(), first) {
        ("", Some(first)) => servers[&first].clone(),
        #[cfg(feature = "local")]
        ("", None) => {
            let kept = previous
                .as_ref()
                .and_then(|previous| previous.servers.get(IMPLICIT))
                .filter(|server| server.transport.kind() == "local")
                .cloned();
            let server = match kept {
                Some(server) => server,
                None => Server::new(Arc::new(crate::local::Local::new(
                    IMPLICIT,
                    &LocalDNSServerOptions::default(),
                    outbounds,
                    namespaces,
                    context,
                )?)),
            };
            servers.insert(IMPLICIT.to_string(), server.clone());
            server
        }
        #[cfg(not(feature = "local"))]
        ("", None) => {
            return ours_api::dns::no_dns(
                &ours_api::config::Blocks::new(),
                outbounds,
                rule_sets,
                None,
                plan,
                context,
            );
        }
        (tag, _) => servers
            .get(tag)
            .cloned()
            .ok_or_else(|| format!("default DNS server not found: {tag}"))?,
    };

    let client = match previous
        .as_ref()
        .filter(|previous| previous.client_options == *client_options)
    {
        Some(previous) => {
            for tag in previous
                .servers
                .keys()
                .filter(|tag| !kept_servers.contains(*tag))
            {
                previous.client.forget_rejections(tag);
            }
            Arc::clone(&previous.client)
        }
        None => Client::new(ClientOptions {
            timeout: duration(&client_options.timeout),
            disable_cache: client_options.disable_cache,
            disable_expire: client_options.disable_expire,
            optimistic,
            cache_capacity: client_options.cache_capacity,
            client_subnet: client_options
                .client_subnet
                .as_ref()
                .and_then(|prefix| Subnet::from_config(&prefix.0)),
        }),
    };

    let rules = compile(&dns.rules, rule_sets)?;
    for index in 0..rules.len() {
        if let Action::Evaluate { server, .. } = &rules.rule(index).action
            && servers
                .get(server)
                .is_some_and(|server| server.transport.fake_ip().is_some())
        {
            return Err(format!(
                "dns rule[{index}]: evaluate action cannot use fakeip server: {server}"
            ));
        }
    }
    let router = Router::new(
        servers.clone(),
        default,
        Arc::clone(&client),
        rules,
        client_options.strategy,
        dns.reverse_mapping,
        skip_filter,
    );
    let restorable = previous.is_some().then_some(kept_servers);
    Ok(Arc::new(Module {
        router,
        servers,
        client,
        client_options: client_options.clone(),
        restorable,
    }))
}

/// Whether a reload leaves every server and the router as they were: the DNS stays, with what it
/// learned at run time.
fn unchanged(plan: &Plan) -> bool {
    plan.unchanged
        .contains(&ComponentId::singleton(ComponentKind::Dns))
        && !plan
            .changes
            .keys()
            .any(|id| matches!(id.kind, ComponentKind::Dns | ComponentKind::DnsServer))
}

impl Module {
    pub fn router(&self) -> &Router {
        &self.router
    }

    /// A lookup's options: the resolver's server and options, or, without a resolver, the one
    /// server when there is only one (sing-box's `NewDNSQueryOptions`).
    fn lookup_options(&self, resolver: Option<&ours_api::Resolver>) -> LookupOptions {
        let Some(resolver) = resolver else {
            let server =
                (self.servers.len() < 2).then(|| self.router.default_server().tag().to_string());
            return LookupOptions {
                server,
                query: QueryOptions::default(),
            };
        };
        LookupOptions {
            server: Some(resolver.server.clone()).filter(|server| !server.is_empty()),
            query: QueryOptions {
                strategy: resolver.strategy,
                disable_cache: resolver.disable_cache,
                disable_optimistic_cache: resolver.disable_optimistic_cache,
                rewrite_ttl: resolver.rewrite_ttl,
                timeout: resolver.timeout,
                client_subnet: resolver
                    .client_subnet
                    .map(|(addr, bits)| Subnet { addr, bits }),
                remove_client_subnet: false,
            },
        }
    }
}

impl ours_api::Dns for Module {
    fn as_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    fn start(&self) -> Result<(), String> {
        self.router.start()
    }

    fn lookup<'a>(
        &'a self,
        domain: &'a str,
        lookup: Lookup<'a>,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(async move {
            let options = self.lookup_options(lookup.resolver);
            self.router
                .lookup(
                    lookup.id,
                    domain,
                    lookup.metadata,
                    lookup.outbound,
                    &options,
                )
                .await
        })
    }

    fn exchange<'a>(
        &'a self,
        query: &'a [u8],
        metadata: &'a Metadata,
        udp: bool,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let message =
                Message::parse(query).map_err(|error| format!("unpack request: {error}"))?;
            let mut response = self
                .router
                .exchange(metadata.id, &message, Some(metadata))
                .await?
                .ok_or_else(|| "rejected".to_string())?;
            if udp {
                response.truncate(
                    message
                        .edns()
                        .map_or(512, |opt| usize::from(opt.udp_size())),
                );
            }
            Ok(response.write())
        })
    }

    fn fake_ip(&self, ip: IpAddr) -> FakeIp {
        self.router.fake_ip_lookup(ip)
    }

    fn hold_fake_ip(&self, ip: IpAddr) -> Option<ours_api::dns::FakeHold> {
        self.router
            .hold_fake_ip(ip)
            .map(|hold| Box::new(hold) as ours_api::dns::FakeHold)
    }

    fn reverse(&self, ip: IpAddr) -> Option<String> {
        self.router.reverse_lookup(ip)
    }

    fn set_real_answers(&self, answers: Option<Arc<dyn ours_api::dns::RealAnswers>>) {
        self.router.set_real_answers(answers);
    }

    fn attach_services(&self, services: &ours_api::Services) {
        let cache = ours_api::cache::of(services);
        let cache = cache.as_ref();
        for (tag, server) in &self.servers {
            if let Some(store) = server.transport.fake_ip() {
                store.attach(tag, cache);
            }
        }
        let restorable = |tag: &str| {
            self.restorable
                .as_ref()
                .is_none_or(|kept| kept.contains(tag))
        };
        self.client.attach_cache(cache, &self.servers, &restorable);
        self.router.set_filter(
            services
                .get::<ours_dns_types::filter::Hook>()
                .map(|hook| Arc::clone(&hook.0)),
        );
    }
}

/// The fake-ip ranges, as (first, last): their addresses only mean something to the proxy.
pub fn fake_ranges(dns: &ours_dns_types::options::DNSOptions) -> Vec<(IpAddr, IpAddr)> {
    let servers = dns.raw.servers.as_slice();
    let mut ranges = Vec::new();
    for server in servers {
        let Some(ours_dns_types::options::DNSTransportOptions::FakeIP(fake)) = &server.options
        else {
            continue;
        };
        for prefix in [&fake.inet4_range, &fake.inet6_range].into_iter().flatten() {
            let Some(address) = prefix.0.addr.to_std() else {
                continue;
            };
            ranges.push(match address {
                IpAddr::V4(v4) => {
                    let host = u32::MAX.checked_shr(u32::from(prefix.0.bits)).unwrap_or(0);
                    (
                        IpAddr::V4((u32::from(v4) & !host).into()),
                        IpAddr::V4((u32::from(v4) | host).into()),
                    )
                }
                IpAddr::V6(v6) => {
                    let host = u128::MAX.checked_shr(u32::from(prefix.0.bits)).unwrap_or(0);
                    (
                        IpAddr::V6((u128::from(v6) & !host).into()),
                        IpAddr::V6((u128::from(v6) | host).into()),
                    )
                }
            });
        }
    }
    ranges
}

/// Publishes the fake-ip ranges of each configuration for what tells them from real addresses.
pub struct Ranges;

impl ours_api::Unit for Ranges {
    fn build(&self, build: &mut ours_api::Build<'_>) -> Result<Box<dyn ours_api::Stage>, String> {
        let ranges = build
            .section::<ours_dns_types::options::DNSOptions>("dns")
            .map(fake_ranges)
            .unwrap_or_default();
        build
            .services
            .insert(Arc::new(ours_api::dns::FakeRanges(ranges)));
        Ok(Box::new(ours_api::Done))
    }
}

/// Bootstrap cannot ask a server that is missing or depends on the same bootstrap chain.
fn validate_bootstrap(servers: &[ours_dns_types::options::DNSServerOptions]) -> Result<(), String> {
    use ours_dns_types::options::DNSTransportOptions as T;
    let tags: HashSet<_> = servers
        .iter()
        .enumerate()
        .map(|(i, s)| effective_tag(&s.tag, i))
        .collect();
    let mut edges = std::collections::BTreeMap::new();
    for (index, server) in servers.iter().enumerate() {
        let remote = match &server.options {
            Some(T::UDP(v) | T::TCP(v)) => v,
            Some(T::TLS(v) | T::QUIC(v)) => &v.remote,
            Some(T::HTTPS(v) | T::HTTP3(v)) => &v.remote.remote,
            _ => continue,
        };
        if remote
            .address
            .server
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok()
        {
            continue;
        }
        if let Some(resolver) = &remote.local.dialer.dialer.domain_resolver
            && !resolver.server.is_empty()
        {
            if !tags.contains(&resolver.server) {
                return Err(format!(
                    "DNS bootstrap server not found: {}",
                    resolver.server
                ));
            }
            edges.insert(effective_tag(&server.tag, index), resolver.server.clone());
        }
    }
    let mut done = HashSet::new();
    for start in edges.keys() {
        let mut chain = Vec::new();
        let mut current = start;
        while !done.contains(current) {
            if let Some(at) = chain.iter().position(|tag| tag == current) {
                chain.push(current.clone());
                return Err(format!("DNS bootstrap cycle: {}", chain[at..].join(" -> ")));
            }
            chain.push(current.clone());
            let Some(next) = edges.get(current) else {
                break;
            };
            current = next;
        }
        done.extend(chain);
    }
    Ok(())
}

/// Builds DNS with the rule compiler the router module publishes in the services.
pub fn build_with_services(
    sections: &ours_api::config::Blocks,
    outbounds: &Outbounds<'_>,
    rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
    previous: Option<&Arc<dyn ours_api::Dns>>,
    plan: &Plan,
    context: &ours_api::DnsContext,
) -> Result<Arc<dyn ours_api::Dns>, String> {
    let compiler = context.services.require::<crate::rules::Compiler>()?;
    build_with_sections(
        sections, outbounds, rule_sets, previous, plan, compiler.0, context,
    )
}
