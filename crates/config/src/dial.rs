//! What a dialer is built from: [`DialOptions`] lowered from a component's `dial` block, and the
//! [`Dialers`] the `dial` module publishes to turn them into a [`Dialer`].

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ours_api::adapter::{Context, Outbound};
use ours_api::config::Blocks;
use ours_api::dial::Dialer;
use ours_api::dial_table::DialTable;
use ours_api::dns::{DnsCell, Resolver};
use ours_api::network::NetworkOptions;
use ours_api::options::DomainStrategy;
use ours_api::services::Services;
use ours_net_sys::SocketOptions;
use ours_net_sys::netns::Namespaces;

use crate::options::{AbstractDialerOptions, DialerOptions, DomainResolveOptions};

/// Everything a dial needs beyond the destination: the same fields sing-box's `DialerOptions`
/// carries, resolved once when the outbound is built.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DialOptions {
    /// `detour`: the outbound to dial through; empty to dial directly.
    pub detour: String,
    /// The namespace to open sockets in, resolved to a path; `None` for the process's own.
    pub netns: Option<PathBuf>,
    pub socket: SocketOptions,
    pub connect_timeout: Option<Duration>,
    /// Its own `domain_resolver`; without one, the configuration's default.
    pub resolver: Option<Resolver>,
    /// `fallback_delay`: before the fallback interfaces, and between the attempts of a domain's
    /// addresses; none for each one's default.
    pub fallback_delay: Option<Duration>,
    pub network: NetworkOptions,
}

/// The path a dialer's `netns` names, probed on a thread of its own so a configuration naming one
/// the process cannot enter fails while it is built.
fn resolve_netns(name: &str, namespaces: &Namespaces) -> Result<PathBuf, String> {
    let path = namespaces.resolve(name);
    ours_net_sys::netns::probe(&path).map_err(|error| format!("netns: {error}"))?;
    Ok(path)
}

impl DialOptions {
    /// The options of a dialer, as sing-box's `NewDefault` reads them. The namespace is probed
    /// here: a configuration naming one the process cannot enter fails while it is built, before
    /// anything dials in the root namespace by surprise.
    pub fn from_abstract(
        dialer: &AbstractDialerOptions,
        default_mark: u32,
    ) -> Result<DialOptions, String> {
        DialOptions::from_namespaced(dialer, default_mark, &Namespaces::default())
    }

    /// The same, resolving the `netns` tag through the configuration's `network_namespaces`.
    pub fn from_namespaced(
        dialer: &AbstractDialerOptions,
        default_mark: u32,
        namespaces: &Namespaces,
    ) -> Result<DialOptions, String> {
        // As sing-box's `NewDefault`: a bound interface or TFO conflicts with a network strategy,
        // and with a `network_type` that has neither a fallback type nor a delay to fall back by.
        let bound = !dialer.bind_interface.is_empty()
            || dialer.bind.inet4.is_some()
            || dialer.bind.inet6.is_some()
            || dialer.tcp.fast_open;
        let unbacked_network_type = !dialer.interfaces.types.is_empty()
            && dialer.interfaces.fallback.is_empty()
            && dialer.fallback_delay.positive().is_none();
        if bound && (dialer.interfaces.strategy.is_some() || unbacked_network_type) {
            return Err("`network_strategy` is conflict with `bind_interface`, `inet4_bind_address`, `inet6_bind_address` and `tcp_fast_open`"
                .to_string());
        }
        let netns = match dialer.netns.as_str() {
            "" => None,
            name => Some(resolve_netns(name, namespaces)?),
        };
        let inet4_bind_address = match &dialer.bind.inet4 {
            Some(address) => match address.0.to_std() {
                Some(std::net::IpAddr::V4(ip)) => Some(ip),
                _ => return Err("inet4_bind_address: not an IPv4 address".to_string()),
            },
            None => None,
        };
        let inet6_bind_address = match &dialer.bind.inet6 {
            Some(address) => match address.0.to_std() {
                Some(std::net::IpAddr::V6(ip)) => Some(ip),
                _ => return Err("inet6_bind_address: not an IPv6 address".to_string()),
            },
            None => None,
        };
        let mut resolver = dialer
            .domain_resolver
            .as_ref()
            .filter(|resolver| !resolver.server.is_empty())
            .map(crate::options::resolver);
        if dialer.domain_strategy != DomainStrategy::AsIs
            && resolver
                .as_ref()
                .is_none_or(|resolver| resolver.strategy == DomainStrategy::AsIs)
        {
            resolver.get_or_insert_with(Resolver::default).strategy = dialer.domain_strategy;
        }
        Ok(DialOptions {
            detour: String::new(),
            netns,
            socket: SocketOptions {
                bind_interface: Some(dialer.bind_interface.clone()).filter(|name| !name.is_empty()),
                routing_mark: match dialer.routing_mark.0 {
                    0 => default_mark,
                    mark => mark,
                },
                reuse_addr: dialer.reuse_addr,
                tcp_keep_alive: dialer.tcp.keep_alive.idle.positive(),
                tcp_keep_alive_interval: dialer.tcp.keep_alive.interval.positive(),
                disable_keep_alive: dialer.tcp.keep_alive.off,
                tcp_fast_open: dialer.tcp.fast_open,
                tcp_multi_path: dialer.tcp.multi_path,
                tcp_congestion: crate::options::tcp_congestion(&dialer.tcp.congestion)?,
                inet4_bind_address,
                inet6_bind_address,
                bind_address_no_port: dialer.bind.no_port,
                udp_fragment: dialer.udp.fragment.unwrap_or(false),
                ..SocketOptions::default()
            },
            connect_timeout: dialer.connect_timeout.positive(),
            resolver,
            fallback_delay: dialer.fallback_delay.positive(),
            network: crate::options::network_options(dialer),
        })
    }

    /// The options of a `DialerOptions`: its `detour`, and the rest as the dialer reads them.
    pub fn from_options(options: &DialerOptions, default_mark: u32) -> Result<DialOptions, String> {
        DialOptions::from_options_with(options, default_mark, &Namespaces::default())
    }

    /// The same, resolving the `netns` tag through the configuration's `network_namespaces`.
    pub fn from_options_with(
        options: &DialerOptions,
        default_mark: u32,
        namespaces: &Namespaces,
    ) -> Result<DialOptions, String> {
        let mut dial = DialOptions::from_namespaced(&options.dialer, default_mark, namespaces)?;
        dial.detour = options.detour.clone();
        Ok(dial)
    }
}

/// The namespaces of the configuration being built, which the `dial` module's unit publishes; none
/// in a context built without it.
pub fn namespaces(services: &Services) -> Arc<Namespaces> {
    services.get().unwrap_or_default()
}

/// The block the loader adds to an outbound whose server name `dns.rules` say how to resolve.
pub const RESOLVER: &str = "domain_resolver";

/// The dial options of a component: its `dial` block, with the domain resolver the DNS rules
/// give it. Without either, the defaults.
pub fn options(blocks: &Blocks) -> DialerOptions {
    let mut options = blocks
        .get::<DialerOptions>("dial")
        .cloned()
        .unwrap_or_default();
    if let Some(resolver) = blocks.get::<DomainResolveOptions>(RESOLVER) {
        options.dialer.domain_resolver = Some(resolver.clone());
    }
    options
}

/// The outbound a download of `tag` goes through: the one `via` names in `table`, or a direct
/// connection when it names none.
pub fn download_through(
    tag: &'static str,
    via: Option<&str>,
    table: &DialTable,
    dialers: &dyn Dialers,
    dns: Option<Arc<DnsCell>>,
) -> Result<Arc<dyn Outbound>, String> {
    match via {
        Some(via) => table
            .get(via)
            .ok_or_else(|| format!("via: no outbound `{via}`")),
        None => Ok(Arc::new(Direct(
            tag,
            dialers.dialer(tag, DialOptions::default(), dns),
        ))),
    }
}

/// A dialer as an outbound, for a download that goes direct.
struct Direct(&'static str, Arc<dyn Dialer>);

impl Outbound for Direct {
    fn kind(&self) -> &'static str {
        "direct"
    }
    fn tag(&self) -> &str {
        self.0
    }
    fn connect_stream<'a>(
        &'a self,
        metadata: &'a ours_api::Metadata,
    ) -> ours_api::BoxFuture<'a, std::io::Result<ours_api::Stream>> {
        self.1.stream(metadata)
    }
    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a ours_api::Metadata,
    ) -> ours_api::BoxFuture<'a, std::io::Result<Box<dyn ours_api::PacketConn>>> {
        Box::pin(async {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a download is TCP",
            ))
        })
    }
}

/// Builds dialers; the `dial` module publishes one with every configuration.
pub trait Dialers: Send + Sync {
    /// A dialer that resolves its detour against the table it is given, if any: what an outbound
    /// built by the instance gets.
    fn dialer(&self, tag: &str, options: DialOptions, dns: Option<Arc<DnsCell>>)
    -> Arc<dyn Dialer>;

    /// The same, with the detour already an outbound.
    fn with_detour(
        &self,
        tag: &str,
        options: DialOptions,
        detour: Option<Arc<dyn Outbound>>,
    ) -> Arc<dyn Dialer>;
}

/// The service the dialers are published as.
struct Published(Arc<dyn Dialers>);

/// Publishes `dialers` for the components of the configuration being built: every socket they
/// open carries the instance's own mark.
pub fn publish(services: &mut Services, dialers: Arc<dyn Dialers>) {
    let own_mark = crate::options::own_mark(services);
    services.insert(Arc::new(Published(Arc::new(Marked { dialers, own_mark }))));
}

/// Dialers whose sockets carry an instance's own mark.
struct Marked {
    dialers: Arc<dyn Dialers>,
    own_mark: ours_net_sys::OwnMark,
}

impl Dialers for Marked {
    fn dialer(
        &self,
        tag: &str,
        mut options: DialOptions,
        dns: Option<Arc<DnsCell>>,
    ) -> Arc<dyn Dialer> {
        options.socket.own_mark = self.own_mark.clone();
        self.dialers.dialer(tag, options, dns)
    }

    fn with_detour(
        &self,
        tag: &str,
        mut options: DialOptions,
        detour: Option<Arc<dyn Outbound>>,
    ) -> Arc<dyn Dialer> {
        options.socket.own_mark = self.own_mark.clone();
        self.dialers.with_detour(tag, options, detour)
    }
}

/// The dialers the `dial` module published, or the error for a build without it.
pub fn dialers(services: &Services) -> Result<Arc<dyn Dialers>, String> {
    services
        .get::<Published>()
        .map(|published| Arc::clone(&published.0))
        .ok_or_else(|| "the dialers are not available in this build (module `dial`)".to_string())
}

/// Builds the dialers of a component from what it is built with.
pub trait DialerContext {
    /// The dialer of an outbound, from its `dial` block.
    fn dialer(&self, tag: &str, blocks: &Blocks) -> Result<Arc<dyn Dialer>, String>;

    /// A dialer a component opens beside its own, such as a handshake server's.
    fn dialer_of(&self, tag: &str, dialer: &DialerOptions) -> Result<Arc<dyn Dialer>, String>;
}

impl DialerContext for Context<'_> {
    fn dialer(&self, tag: &str, blocks: &Blocks) -> Result<Arc<dyn Dialer>, String> {
        self.dialer_of(tag, &options(blocks))
    }

    /// The options of `dialer`, this configuration's default mark and DNS, and the outbound
    /// table the instance installs once it has built the outbounds, so `detour` resolves and
    /// reloads with them.
    fn dialer_of(&self, tag: &str, dialer: &DialerOptions) -> Result<Arc<dyn Dialer>, String> {
        let options =
            DialOptions::from_options_with(dialer, self.default_mark, &namespaces(self.services))?;
        let built = dialers(self.services)?.dialer(tag, options, Some(Arc::clone(self.dns)));
        if let Some(table) = self.services.get::<DialTable>() {
            built.set_table(&table);
        }
        built.host_cell().set(self.host.cloned());
        Ok(built)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::{Bind, Interfaces, Tcp};
    use ours_api::options::NetworkStrategy;

    #[test]
    fn a_namespace_nothing_can_enter_is_a_configuration_error() {
        let dialer = AbstractDialerOptions {
            netns: "/nonexistent/netns".to_string(),
            ..AbstractDialerOptions::default()
        };
        let error = DialOptions::from_abstract(&dialer, 0).unwrap_err();
        assert!(error.starts_with("netns: "), "{error}");
    }

    #[test]
    fn bind_addresses_must_be_of_the_family_they_name() {
        let dialer = AbstractDialerOptions {
            bind: Bind {
                inet4: Some(ours_codec::types::Addr(ours_codec::types::IpAddr::V6(
                    std::net::Ipv6Addr::LOCALHOST,
                    None,
                ))),
                ..Default::default()
            },
            ..AbstractDialerOptions::default()
        };
        assert_eq!(
            DialOptions::from_abstract(&dialer, 0).err().unwrap(),
            "inet4_bind_address: not an IPv4 address"
        );
        let dialer = AbstractDialerOptions {
            bind: Bind {
                inet6: Some(ours_codec::types::Addr(ours_codec::types::IpAddr::V4(
                    std::net::Ipv4Addr::LOCALHOST,
                ))),
                ..Default::default()
            },
            ..AbstractDialerOptions::default()
        };
        assert_eq!(
            DialOptions::from_abstract(&dialer, 0).err().unwrap(),
            "inet6_bind_address: not an IPv6 address"
        );
    }

    #[test]
    fn a_network_strategy_conflicts_with_a_bound_interface() {
        let dialer = AbstractDialerOptions {
            interfaces: Interfaces {
                strategy: Some(NetworkStrategy::Hybrid),
                ..Default::default()
            },
            bind_interface: "eth0".to_string(),
            ..AbstractDialerOptions::default()
        };
        assert!(
            DialOptions::from_abstract(&dialer, 0)
                .err()
                .unwrap()
                .contains("is conflict with")
        );
    }

    #[test]
    fn a_dialer_s_congestion_control_must_be_in_the_kernel() {
        let dialer = |name: &str| AbstractDialerOptions {
            tcp: Tcp {
                congestion: name.to_string(),
                ..Default::default()
            },
            ..AbstractDialerOptions::default()
        };
        assert_eq!(
            DialOptions::from_abstract(&dialer("reno"), 0)
                .unwrap()
                .socket
                .tcp_congestion
                .as_deref(),
            Some("reno")
        );
        assert_eq!(
            DialOptions::from_abstract(&dialer(""), 0)
                .unwrap()
                .socket
                .tcp_congestion,
            None
        );
        let error = DialOptions::from_abstract(&dialer("nosuchcc"), 0).unwrap_err();
        assert!(error.contains("modprobe tcp_nosuchcc"), "{error}");
    }

    #[test]
    fn a_dialer_takes_the_configuration_s_mark_unless_it_has_one() {
        let options = AbstractDialerOptions::default();
        assert_eq!(
            DialOptions::from_abstract(&options, 255)
                .unwrap()
                .socket
                .routing_mark,
            255
        );
        let options = AbstractDialerOptions {
            routing_mark: crate::options::FwMark(7),
            ..AbstractDialerOptions::default()
        };
        assert_eq!(
            DialOptions::from_abstract(&options, 255)
                .unwrap()
                .socket
                .routing_mark,
            7
        );
    }
}
