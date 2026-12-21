//! How outbounds open connections: the one [`Dialer`] that turns [`DialOptions`] into a stream or
//! a packet flow, which components take through the [`Factory`] this module publishes.
//!
//! Every outbound and DNS transport dials through a `Dialer`, so `detour`, `netns`, bind addresses
//! and the network strategy are honored in one place. A detour hands the connection to the outbound
//! it names, looked up in the table the running instance installs and swaps on
//! reload; without one, the dialer opens the socket itself, as the `direct` outbound always did.

pub mod block;
mod namespace;
pub use namespace::{
    DefaultNetworkNamespaceOptions, NetworkNamespace, UnshareNetworkNamespaceOptions,
};

use ours_api::{read, write};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ours_config::dial::DialOptions;
use ours_net_sys::{Family, SocketOptions, bind_udp_in_async, connect_tcp_in};
use tokio::net::UdpSocket;

use ours_api::adapter::{BoxFuture, Outbound};
use ours_api::dial_table::DialTable;
use ours_api::dns::{DnsCell, Lookup};
use ours_api::network::{NetworkOptions, Selection};
use ours_api::session::{Destination, Metadata};
use ours_api::stream::{PacketConn, Stream};

/// sing's `N.DefaultFallbackDelay`.
pub const FALLBACK_DELAY: Duration = Duration::from_millis(300);

/// RFC 8305's Connection Attempt Delay, and the least it allows.
pub const ATTEMPT_DELAY: Duration = Duration::from_millis(250);
const MIN_ATTEMPT_DELAY: Duration = Duration::from_millis(10);

/// sing-box's `C.TCPConnectTimeout`, for a dialer that sets no `connect_timeout`: a connection
/// whose SYNs are dropped gives way to the next address instead of the kernel's two minutes.
pub const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The namespaces a configuration declares, by tag, resolved to paths. `unshare` namespaces are
/// a separate kind that the runtime does not make; naming one fails here rather than probing a
/// path nothing made.
pub fn network_namespaces(
    declared: &[NetworkNamespace],
) -> Result<ours_net_sys::netns::Namespaces, String> {
    let mut paths = Vec::new();
    for (index, namespace) in declared.iter().enumerate() {
        if namespace.tag.is_empty() {
            return Err(format!("network_namespaces[{index}]: missing tag"));
        }
        if paths.iter().any(|(tag, _)| tag == &namespace.tag) {
            return Err(format!(
                "network namespace: duplicated tag: {}",
                namespace.tag
            ));
        }
        match namespace.type_name.as_str() {
            "default" => {
                if namespace.default_options.path.is_empty() {
                    return Err(format!(
                        "network namespace[{}]: missing path",
                        namespace.tag
                    ));
                }
                paths.push((
                    namespace.tag.clone(),
                    ours_net_sys::netns::resolve(&namespace.default_options.path),
                ));
            }
            "unshare" => {
                return Err(format!(
                    "network namespace[{}]: type unshare is not implemented yet",
                    namespace.tag
                ));
            }
            other => return Err(format!("unknown network namespace type: {other}")),
        }
    }
    Ok(ours_net_sys::netns::Namespaces::new(paths))
}

tokio::task_local! {
    /// The outbounds a dial is already inside, so a detour loop stops instead of recursing. Each
    /// detour runs in a scope of its own chain: dials side by side in one task (A and AAAA of a
    /// lookup) do not see each other's.
    static DETOURS: Vec<String>;
}

/// Opens connections for one outbound or DNS transport.
pub struct Dialer {
    /// For DNS rules that match on the outbound a lookup is for.
    tag: String,
    options: Arc<DialOptions>,
    dns: Option<Arc<DnsCell>>,
    /// The configuration's outbounds, installed once the instance is built and swapped on reload.
    /// Weak, since the table holds the outbound that holds this dialer; the instance keeps it.
    table: std::sync::RwLock<Weak<DialTable>>,
    /// A detour resolved when the dialer was built, for a DNS transport that takes its outbounds
    /// as a snapshot.
    fixed_detour: Option<Arc<dyn Outbound>>,
    /// The host's interfaces, when the configuration asked for `auto_detect_interface` or a
    /// `network_strategy`: swapped on reload, since the route options that ask for it move with
    /// the routing.
    host: ours_api::host::HostCell,
}

impl Dialer {
    /// A dialer that resolves its detour against `table`, if it has one: what an outbound built by
    /// the instance gets.
    pub fn new(tag: &str, options: DialOptions, dns: Option<Arc<DnsCell>>) -> Dialer {
        Dialer {
            tag: tag.to_string(),
            options: Arc::new(options),
            dns,
            table: std::sync::RwLock::new(Weak::new()),
            fixed_detour: None,
            host: Default::default(),
        }
    }

    /// The same, with the detour already an outbound.
    pub fn with_detour(
        tag: &str,
        options: DialOptions,
        detour: Option<Arc<dyn Outbound>>,
    ) -> Dialer {
        Dialer {
            tag: tag.to_string(),
            options: Arc::new(options),
            dns: None,
            table: std::sync::RwLock::new(Weak::new()),
            fixed_detour: detour,
            host: Default::default(),
        }
    }

    /// Points this dialer at the outbounds of the configuration that runs: called once the
    /// instance has built them, and again on reload, so a detour tag always means the outbound
    /// of the configuration in force.
    pub fn set_table(&self, table: &Arc<DialTable>) {
        *write(&self.table) = Arc::downgrade(table);
    }

    pub fn host_cell(&self) -> &ours_api::host::HostCell {
        &self.host
    }

    /// The outbound a detour sends this dial to, if any.
    fn detour(&self) -> io::Result<Option<Arc<dyn Outbound>>> {
        if let Some(detour) = &self.fixed_detour {
            return Ok(Some(Arc::clone(detour)));
        }
        if self.options.detour.is_empty() {
            return Ok(None);
        }
        let table = read(&self.table).upgrade().ok_or_else(|| {
            io::Error::other(format!(
                "outbound detour `{}`: the outbound table is not installed",
                self.options.detour
            ))
        })?;
        table.get(&self.options.detour).map(Some).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("outbound detour not found: {}", self.options.detour),
            )
        })
    }

    /// Records that this dial is inside `self.tag` and returns the guard that pops it, or the error
    /// for a loop. The stack is per task, so concurrent dials do not see each other's; the guard
    /// pops on cancellation too, which a `leave` call after the await would not.
    /// The chain of detours a dial through this one's detour runs in; an error if it is in it.
    fn detour_chain(&self) -> io::Result<Vec<String>> {
        let mut chain = DETOURS.try_with(Clone::clone).unwrap_or_default();
        let looped = chain.contains(&self.tag);
        chain.push(self.tag.clone());
        match looped {
            true => Err(io::Error::other(format!(
                "outbound detour loop: {}",
                chain.join(" -> ")
            ))),
            false => Ok(chain),
        }
    }

    /// Resolves the destination before a detour sees it, as sing-box's `NewResolveDialer` does
    /// when a `domain_resolver` is set: without one the domain goes through untouched, and the
    /// detour outbound resolves it with its own resolver.
    async fn for_detour(&self, metadata: &Metadata) -> io::Result<Option<Metadata>> {
        if self.options.resolver.is_none()
            || !matches!(metadata.destination, Destination::Domain(..))
        {
            return Ok(None);
        }
        let (addresses, port, _) = self.addresses(metadata).await?;
        let first = *addresses
            .first()
            .ok_or_else(|| io::Error::other("no addresses"))?;
        let mut resolved = metadata.clone();
        resolved.destination = Destination::Socket(SocketAddr::new(first, port));
        Ok(Some(resolved))
    }

    /// A stream to what `metadata` goes to.
    pub fn stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(self.dial_stream(metadata))
    }

    /// A packet flow to what `metadata` goes to.
    pub fn packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(self.dial_packet(metadata))
    }

    /// The network options of this connection: those of the dialer, overridden by what the
    /// connection's routing set.
    fn network(&self, metadata: &Metadata) -> NetworkOptions {
        let options = self.options.network.merged(metadata.network_options());
        match self.host.get().as_deref() {
            Some(host) => host.options().network.merged(&options),
            None => options,
        }
    }

    fn socket_candidates(
        &self,
        metadata: &Metadata,
    ) -> io::Result<(Vec<SocketOptions>, Vec<SocketOptions>)> {
        let network = self.network(metadata);
        let mut options = self.options.socket.clone();
        let selection = match self.host.get().as_deref() {
            Some(host) => {
                if options.bind_interface.is_none() {
                    options.bind_interface = host.bind_interface();
                }
                if options.tcp_congestion.is_none() {
                    options
                        .tcp_congestion
                        .clone_from(&host.options().tcp_congestion);
                }
                host.select(&network).map_err(io::Error::other)?
            }
            None if network.is_empty() => Selection::Default,
            None => {
                return Err(io::Error::other(
                    "network_strategy: the host's interfaces are not available",
                ));
            }
        };
        match selection {
            Selection::Default => Ok((vec![options], Vec::new())),
            Selection::Interfaces { primary, fallback } => {
                let bound = |names: Vec<String>| {
                    names
                        .into_iter()
                        .map(|name| SocketOptions {
                            bind_interface: Some(name),
                            ..options.clone()
                        })
                        .collect()
                };
                Ok((bound(primary), bound(fallback)))
            }
        }
    }

    async fn dial_stream(&self, metadata: &Metadata) -> io::Result<Stream> {
        if let Some(outbound) = self.detour()? {
            let chain = self.detour_chain()?;
            return DETOURS
                .scope(chain, async {
                    let resolved = self.for_detour(metadata).await?;
                    let metadata = resolved.as_ref().unwrap_or(metadata);
                    outbound.connect_stream(metadata).await
                })
                .await;
        }
        let network = self.network(metadata);
        let (primary, fallback) = self.socket_candidates(metadata)?;
        let (addresses, port, looked_up) = self.addresses(metadata).await?;
        let connect = |sockets: Vec<SocketOptions>| {
            let addresses = &addresses;
            let network = &network;
            async move {
                let attempts = sockets
                    .iter()
                    .map(|socket| {
                        Box::pin(async move {
                            if looked_up {
                                self.connect_staggered(addresses, port, network, socket)
                                    .await
                            } else {
                                self.connect_serial(addresses, port, socket).await
                            }
                        }) as BoxFuture<'_, io::Result<Stream>>
                    })
                    .collect();
                race(attempts).await
            }
        };
        if fallback.is_empty() {
            return connect(primary).await;
        }
        delayed_fallback(
            connect(primary),
            connect(fallback),
            network
                .fallback_delay
                .or(self.options.fallback_delay)
                .unwrap_or(FALLBACK_DELAY),
        )
        .await
    }

    async fn bind_packet_socket(
        &self,
        metadata: &Metadata,
        family: Option<Family>,
    ) -> io::Result<(UdpSocket, bool)> {
        let (primary, fallback) = self.socket_candidates(metadata)?;
        let mut last_error = io::Error::other("network_strategy: no available network interface");
        for options in primary.iter().chain(fallback.iter()) {
            match bind_udp_in_async(options, self.options.netns.as_deref(), family).await {
                Ok(socket) => return Ok(socket),
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    async fn dial_packet(&self, metadata: &Metadata) -> io::Result<Box<dyn PacketConn>> {
        if let Some(outbound) = self.detour()? {
            let chain = self.detour_chain()?;
            return DETOURS
                .scope(chain, async {
                    let resolved = self.for_detour(metadata).await?;
                    let metadata = resolved.as_ref().unwrap_or(metadata);
                    outbound.connect_packet(metadata).await
                })
                .await;
        }
        let domain = match &metadata.destination {
            Destination::Domain(domain, port) => {
                let (addresses, _, _) = self.addresses(metadata).await?;
                let first = *addresses
                    .first()
                    .ok_or_else(|| io::Error::other("no addresses"))?;
                Some((Arc::clone(domain), SocketAddr::new(first, *port)))
            }
            Destination::Socket(_) => None,
        };
        // The socket takes the destination's family, as sing-box keeps a `udpDialer4` and a
        // `udpDialer6` and picks by where the flow goes.
        let family = match (&metadata.destination, &domain) {
            (Destination::Socket(addr), _) => Some(Family::of(*addr)),
            (_, Some((_, addr))) => Some(Family::of(*addr)),
            _ => None,
        };
        let (socket, dual_stack) = self.bind_packet_socket(metadata, family).await?;
        let peer = if metadata.udp_connect {
            let peer = match (&metadata.destination, &domain) {
                (Destination::Socket(addr), _) | (_, Some((_, addr))) => *addr,
                _ => return Err(io::Error::other("no UDP destination")),
            };
            socket
                .connect(if dual_stack {
                    ours_net_sys::to_dual_stack(peer)
                } else {
                    peer
                })
                .await?;
            Some(peer)
        } else {
            None
        };
        let unmap_domain =
            !metadata.udp_disable_domain_unmapping || metadata.learned().fake.is_some();
        Ok(Box::new(Packet {
            socket,
            dual_stack,
            domain,
            peer,
            unmap_domain,
            receiver: Default::default(),
            sender: Default::default(),
        }) as Box<dyn PacketConn>)
    }

    /// The addresses to connect to: those a `resolve` action found, else the domain's looked up
    /// now. Says whether they were looked up, as only those are raced by family.
    pub async fn addresses(&self, metadata: &Metadata) -> io::Result<(Vec<IpAddr>, u16, bool)> {
        match &metadata.destination {
            Destination::Socket(addr) => Ok((vec![addr.ip()], addr.port(), false)),
            Destination::Domain(_, port) if !metadata.learned().resolved.is_empty() => {
                Ok((metadata.learned().resolved.clone(), *port, false))
            }
            Destination::Domain(domain, port) => {
                let dns = self.dns.as_ref().ok_or_else(|| {
                    io::Error::other(format!("lookup {domain}: this dialer has no DNS"))
                })?;
                let lookup = Lookup {
                    id: metadata.id,
                    metadata: Some(metadata),
                    outbound: Some(&self.tag),
                    resolver: self.options.resolver.as_ref(),
                };
                let addresses = dns.lookup(domain, lookup).await.map_err(io::Error::other)?;
                Ok((addresses, *port, true))
            }
        }
    }

    async fn connect_one(&self, addr: SocketAddr, socket: &SocketOptions) -> io::Result<Stream> {
        let connect = connect_tcp_in(addr, socket, self.options.netns.as_deref());
        let timeout = self.options.connect_timeout.unwrap_or(TCP_CONNECT_TIMEOUT);
        let stream = tokio::time::timeout(timeout, connect)
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))?;
        // As Go sets on every TCP connection: a relay's small writes, such as the tail of a
        // framed message, must not wait for the peer's ACK.
        let _ = stream.set_nodelay(true);
        ours_api::stream::offer_socket(&stream);
        Ok(Stream::Tcp(stream))
    }

    /// sing's `DialSerial`: each address in turn; the errors joined.
    async fn connect_serial(
        &self,
        addresses: &[IpAddr],
        port: u16,
        socket: &SocketOptions,
    ) -> io::Result<Stream> {
        let mut errors = Vec::new();
        for &ip in addresses {
            match self.connect_one(SocketAddr::new(ip, port), socket).await {
                Ok(stream) => return Ok(stream),
                Err(error) => errors.push(error.to_string()),
            }
        }
        Err(io::Error::other(if errors.is_empty() {
            "no addresses".to_string()
        } else {
            errors.join(" | ")
        }))
    }

    /// Happy Eyeballs v2 (RFC 8305): the addresses with their families alternating, the first
    /// address's family first; each attempt starts after the fallback delay, or as soon as the
    /// one before fails, so a family without a route costs nothing. The first to connect wins.
    async fn connect_staggered(
        &self,
        addresses: &[IpAddr],
        port: u16,
        network: &NetworkOptions,
        socket: &SocketOptions,
    ) -> io::Result<Stream> {
        let delay = network
            .fallback_delay
            .or(self.options.fallback_delay)
            .unwrap_or(ATTEMPT_DELAY)
            .max(MIN_ATTEMPT_DELAY);
        let mut queue = interleave(addresses).into_iter();
        let mut attempts: Vec<BoxFuture<'_, io::Result<Stream>>> = Vec::new();
        let mut errors = Vec::new();
        let mut timer = std::pin::pin!(tokio::time::sleep(delay));
        std::future::poll_fn(|cx| {
            loop {
                if attempts.is_empty() || (queue.len() > 0 && timer.as_mut().poll(cx).is_ready()) {
                    let Some(ip) = queue.next() else {
                        let errors = std::mem::take(&mut errors);
                        return std::task::Poll::Ready(Err(io::Error::other(
                            if errors.is_empty() {
                                "no addresses".to_string()
                            } else {
                                errors.join(" | ")
                            },
                        )));
                    };
                    attempts.push(Box::pin(
                        self.connect_one(SocketAddr::new(ip, port), socket),
                    ));
                    timer.as_mut().reset(tokio::time::Instant::now() + delay);
                    continue;
                }
                let mut failed = false;
                let mut index = 0;
                while index < attempts.len() {
                    match attempts[index].as_mut().poll(cx) {
                        std::task::Poll::Ready(Ok(stream)) => {
                            return std::task::Poll::Ready(Ok(stream));
                        }
                        std::task::Poll::Ready(Err(error)) => {
                            errors.push(error.to_string());
                            drop(attempts.swap_remove(index));
                            failed = true;
                        }
                        std::task::Poll::Pending => index += 1,
                    }
                }
                if !failed {
                    return std::task::Poll::Pending;
                }
                timer.as_mut().reset(tokio::time::Instant::now());
            }
        })
        .await
    }

    /// An unconnected UDP socket in the family of `destination`, for transports that connect it to
    /// one server themselves.
    pub async fn udp_socket(&self, destination: SocketAddr) -> io::Result<(UdpSocket, bool)> {
        if self.fixed_detour.is_some() || !self.options.detour.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a detoured UDP connection requires Dialer::packet",
            ));
        }
        let metadata = Metadata::new(
            Arc::from(self.tag.as_str()),
            "",
            ours_api::session::Network::Udp,
            SocketAddr::from(([0, 0, 0, 0], 0)),
            destination.into(),
        );
        self.bind_packet_socket(&metadata, Some(Family::of(destination)))
            .await
    }
}

impl ours_api::dial::Dialer for Dialer {
    fn stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Dialer::stream(self, metadata)
    }

    fn host_cell(&self) -> &ours_api::host::HostCell {
        Dialer::host_cell(self)
    }

    fn set_table(&self, table: &Arc<DialTable>) {
        Dialer::set_table(self, table)
    }
}

/// The dialers this module publishes with every configuration.
pub struct Factory;

impl ours_config::dial::Dialers for Factory {
    fn dialer(
        &self,
        tag: &str,
        options: DialOptions,
        dns: Option<Arc<DnsCell>>,
    ) -> Arc<dyn ours_api::dial::Dialer> {
        Arc::new(Dialer::new(tag, options, dns))
    }

    fn with_detour(
        &self,
        tag: &str,
        options: DialOptions,
        detour: Option<Arc<dyn Outbound>>,
    ) -> Arc<dyn ours_api::dial::Dialer> {
        Arc::new(Dialer::with_detour(tag, options, detour))
    }
}

impl ours_api::udp::UdpDialer for Dialer {
    fn addresses<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<(Vec<IpAddr>, u16, bool)>> {
        Box::pin(Dialer::addresses(self, metadata))
    }

    fn udp_socket(&self, destination: SocketAddr) -> BoxFuture<'_, io::Result<(UdpSocket, bool)>> {
        Box::pin(Dialer::udp_socket(self, destination))
    }

    fn packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Dialer::packet(self, metadata)
    }
}

/// RFC 8305's order: one address of the first one's family, then one of the other, in turn.
fn interleave(addresses: &[IpAddr]) -> Vec<IpAddr> {
    let first_v6 = addresses
        .first()
        .is_some_and(|ip| ip.to_canonical().is_ipv6());
    let (first, other): (Vec<IpAddr>, Vec<IpAddr>) = addresses
        .iter()
        .partition(|ip| ip.to_canonical().is_ipv6() == first_v6);
    let mut order = Vec::with_capacity(addresses.len());
    let (mut first, mut other) = (first.into_iter(), other.into_iter());
    loop {
        match (first.next(), other.next()) {
            (None, None) => return order,
            (a, b) => order.extend(a.into_iter().chain(b)),
        }
    }
}

async fn race<T>(mut attempts: Vec<BoxFuture<'_, io::Result<T>>>) -> io::Result<T> {
    let mut last_error = io::Error::other("network_strategy: no available network interface");
    std::future::poll_fn(|cx| {
        let mut index = 0;
        while index < attempts.len() {
            match attempts[index].as_mut().poll(cx) {
                std::task::Poll::Ready(Ok(value)) => return std::task::Poll::Ready(Ok(value)),
                std::task::Poll::Ready(Err(error)) => {
                    last_error = error;
                    drop(attempts.swap_remove(index));
                }
                std::task::Poll::Pending => index += 1,
            }
        }
        if attempts.is_empty() {
            std::task::Poll::Ready(Err(std::mem::replace(
                &mut last_error,
                io::ErrorKind::Other.into(),
            )))
        } else {
            std::task::Poll::Pending
        }
    })
    .await
}

async fn delayed_fallback<T>(
    primary: impl std::future::Future<Output = io::Result<T>>,
    fallback: impl std::future::Future<Output = io::Result<T>>,
    delay: Duration,
) -> io::Result<T> {
    tokio::pin!(primary);
    tokio::pin!(fallback);
    tokio::select! {
        result = &mut primary => match result {
            Ok(value) => return Ok(value),
            Err(error) => return fallback.await.map_err(|_| error),
        },
        () = tokio::time::sleep(delay) => {}
    }
    tokio::select! {
        result = &mut primary => match result {
            Ok(value) => Ok(value),
            Err(error) => fallback.await.map_err(|_| error),
        },
        result = &mut fallback => match result {
            Ok(value) => Ok(value),
            Err(_) => primary.await,
        },
    }
}

#[cfg(test)]
mod network_race_tests {
    use super::*;

    #[tokio::test]
    async fn a_failed_primary_starts_the_fallback_immediately() {
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            delayed_fallback(
                async { Err(io::Error::other("primary failed")) },
                async { Ok(7) },
                Duration::from_secs(60),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result, 7);
    }

    #[tokio::test]
    async fn a_pending_primary_gives_the_fallback_its_delay() {
        let delay = Duration::from_millis(20);
        let start = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            delayed_fallback(
                std::future::pending::<io::Result<u8>>(),
                async { Ok(7) },
                delay,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result, 7);
        assert!(start.elapsed() >= delay);
    }
}

/// A flow to the destination the dialer resolved; a domain keeps its name for the packets.
struct Packet {
    socket: UdpSocket,
    receiver: ours_net_sys::batch::Receiver,
    sender: ours_net_sys::batch::Sender,
    dual_stack: bool,
    domain: Option<(Arc<str>, SocketAddr)>,
    peer: Option<SocketAddr>,
    unmap_domain: bool,
}

impl PacketConn for Packet {
    fn enable_batching(&mut self) {
        self.sender.enable_batching();
    }
    fn poll_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<(ours_bufpool::Buf, Destination)>> {
        std::task::ready!(self.sender.poll_flush(&self.socket, cx))?;
        self.receiver.poll_recv(&self.socket, cx).map(|result| {
            result.map(|(packet, meta)| {
                let from = ours_api::session::unmap(meta.source);
                let source = match &self.domain {
                    Some((domain, resolved)) if self.unmap_domain && resolved.ip() == from.ip() => {
                        Destination::Domain(Arc::clone(domain), from.port())
                    }
                    _ => from.into(),
                };
                (packet, source)
            })
        })
    }

    fn poll_send_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.sender.poll_ready(&self.socket, cx)
    }

    fn poll_flush(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        self.sender.poll_flush(&self.socket, cx)
    }

    fn send(&mut self, packet: ours_bufpool::Buf, destination: &Destination) -> io::Result<()> {
        let addr = if let Some(peer) = self.peer {
            peer
        } else {
            match (destination, &self.domain) {
                (Destination::Socket(addr), _) => *addr,
                (Destination::Domain(domain, port), Some((looked_up, resolved)))
                    if domain == looked_up =>
                {
                    SocketAddr::new(resolved.ip(), *port)
                }
                (Destination::Domain(..), _) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "packet to a domain the flow was not looked up for",
                    ));
                }
            }
        };
        let addr = if self.dual_stack {
            ours_net_sys::to_dual_stack(addr)
        } else {
            addr
        };
        self.sender.send(&self.socket, packet, addr)
    }
}

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "dial",
    requires: &[],
    provides: &[
        ours_api::Provide::Unit(|| Box::new(Namespaces)),
        ours_api::Provide::Point("dial"),
        ours_api::Provide::Block {
            block: "dial",
            key: "outbound",
            decode: block::decode,
        },
        ours_api::Provide::Section {
            key: "network_namespaces",
            kind: None,
            decode: |node, _| {
                let decoded = ours_api::config::Decoded::of::<Vec<NetworkNamespace>>(
                    &ours_config::tagged(node, "network_namespaces")?,
                )?;
                Ok(decoded.each::<NetworkNamespace>(
                    ours_api::ComponentKind::NetworkNamespace,
                    |namespace| &namespace.tag,
                ))
            },
        },
    ],
};

/// Resolves `network_namespaces` with every configuration, whether or not an outbound uses one:
/// nothing creates namespaces, so `unshare` must fail even where no tag is ever resolved. Publishes
/// the dialers beside them.
struct Namespaces;

impl ours_api::Unit for Namespaces {
    fn build(&self, build: &mut ours_api::Build<'_>) -> Result<Box<dyn ours_api::Stage>, String> {
        let declared = build
            .section::<Vec<NetworkNamespace>>("network_namespaces")
            .map(Vec::as_slice)
            .unwrap_or_default();
        build
            .services
            .insert(Arc::new(network_namespaces(declared)?));
        ours_config::dial::publish(build.services, Arc::new(Factory));
        Ok(Box::new(ours_api::Done))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use io::Result as IoResult;
    use ours_api::adapter::BoxFuture;
    use ours_api::options::NetworkStrategy;
    use ours_api::session::Network;

    /// An outbound that fails with its tag, so a detour chain is visible in the error.
    struct Named(&'static str);

    impl Outbound for Named {
        fn kind(&self) -> &'static str {
            "test"
        }

        fn tag(&self) -> &str {
            self.0
        }

        fn connect_stream<'a>(
            &'a self,
            _metadata: &'a Metadata,
        ) -> BoxFuture<'a, IoResult<Stream>> {
            Box::pin(async move { Err(io::Error::other(format!("reached {}", self.0))) })
        }

        fn connect_packet<'a>(
            &'a self,
            _metadata: &'a Metadata,
        ) -> BoxFuture<'a, IoResult<Box<dyn PacketConn>>> {
            Box::pin(async { Err(io::Error::other("unused")) })
        }
    }

    /// An outbound that dials through a detour of its own, for chains and loops.
    struct Chain {
        tag: &'static str,
        options: DialOptions,
        table: Arc<DialTable>,
    }

    impl Outbound for Chain {
        fn kind(&self) -> &'static str {
            "chain"
        }

        fn tag(&self) -> &str {
            self.tag
        }

        fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, IoResult<Stream>> {
            Box::pin(async move {
                {
                    let dialer = Dialer::new(self.tag, self.options.clone(), None);
                    dialer.set_table(&self.table);
                    dialer.stream(metadata).await
                }
            })
        }

        fn connect_packet<'a>(
            &'a self,
            _metadata: &'a Metadata,
        ) -> BoxFuture<'a, IoResult<Box<dyn PacketConn>>> {
            Box::pin(async { Err(io::Error::other("unused")) })
        }
    }

    fn metadata(destination: &str) -> Metadata {
        let source = "127.0.0.1:1000".parse().unwrap();
        Metadata::new(
            "in".into(),
            "test",
            Network::Tcp,
            source,
            Destination::Domain(destination.into(), 80),
        )
    }

    fn detour_to(tag: &str) -> DialOptions {
        DialOptions {
            detour: tag.to_string(),
            ..DialOptions::default()
        }
    }

    #[tokio::test]
    async fn dialed_connections_send_small_writes_at_once() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = Destination::Socket(listener.local_addr().unwrap());
        let metadata = Metadata::new(
            "in".into(),
            "test",
            Network::Tcp,
            "127.0.0.1:1000".parse().unwrap(),
            destination,
        );
        let Stream::Tcp(stream) = Dialer::new("a", DialOptions::default(), None)
            .stream(&metadata)
            .await
            .unwrap()
        else {
            panic!("a direct dial is plain TCP");
        };
        assert!(
            stream.nodelay().unwrap(),
            "TCP_NODELAY on a dialed connection"
        );
    }

    #[test]
    fn a_dialer_without_a_detour_dials_directly() {
        assert!(
            Dialer::new("a", DialOptions::default(), None)
                .detour()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn an_unknown_detour_tag_is_not_found() {
        let table = DialTable::new();
        table.set(Default::default());
        let error = {
            let dialer = Dialer::new("a", detour_to("gone"), None);
            dialer.set_table(&table);
            dialer
        }
        .detour()
        .err()
        .unwrap();
        assert_eq!(error.to_string(), "outbound detour not found: gone");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_detour_without_a_table_says_so() {
        let error = Dialer::new("a", detour_to("b"), None)
            .detour()
            .err()
            .unwrap();
        assert_eq!(
            error.to_string(),
            "outbound detour `b`: the outbound table is not installed"
        );
    }

    #[test]
    fn the_table_is_replaced_whole_on_reload() {
        let table = DialTable::new();
        table.set(Default::default());
        assert!(table.get("b").is_none());
        let b: Arc<dyn Outbound> = Arc::new(Named("b"));
        table.set(std::collections::HashMap::from([(
            "b".to_string(),
            Arc::clone(&b),
        )]));
        assert!(table.get("a").is_none());
        assert_eq!(table.get("b").unwrap().tag(), "b");
    }

    #[tokio::test]
    async fn a_detour_goes_through_the_outbound_it_names() {
        let table = DialTable::new();
        let b: Arc<dyn Outbound> = Arc::new(Named("b"));
        table.set(std::collections::HashMap::from([(
            "b".to_string(),
            Arc::clone(&b),
        )]));
        let error = {
            let dialer = Dialer::new("a", detour_to("b"), None);
            dialer.set_table(&table);
            dialer
        }
        .stream(&metadata("example.com"))
        .await
        .err()
        .unwrap();
        assert_eq!(error.to_string(), "reached b");
    }

    #[tokio::test]
    async fn a_detour_loop_stops_with_the_chain() {
        let table = DialTable::new();
        let a: Arc<dyn Outbound> = Arc::new(Chain {
            tag: "a",
            options: detour_to("b"),
            table: Arc::clone(&table),
        });
        let b: Arc<dyn Outbound> = Arc::new(Chain {
            tag: "b",
            options: detour_to("a"),
            table: Arc::clone(&table),
        });
        table.set(std::collections::HashMap::from([
            ("a".to_string(), Arc::clone(&a)),
            ("b".to_string(), Arc::clone(&b)),
        ]));
        let error = {
            let dialer = Dialer::new("a", detour_to("b"), None);
            dialer.set_table(&table);
            dialer
        }
        .stream(&metadata("example.com"))
        .await
        .err()
        .unwrap();
        assert!(
            error
                .to_string()
                .starts_with("outbound detour loop: a -> b -> a"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_chain_that_ends_dials_its_own_destination() {
        // `b` has no detour and no DNS ready, so the failure is its own lookup, not a loop.
        let table = DialTable::new();
        let b: Arc<dyn Outbound> = Arc::new(Chain {
            tag: "b",
            options: DialOptions::default(),
            table: Arc::clone(&table),
        });
        table.set(std::collections::HashMap::from([(
            "b".to_string(),
            Arc::clone(&b),
        )]));
        let error = {
            let dialer = Dialer::new("a", detour_to("b"), None);
            dialer.set_table(&table);
            dialer
        }
        .stream(&metadata("example.com"))
        .await
        .err()
        .unwrap();
        assert!(
            error.to_string().starts_with("lookup example.com"),
            "{error}"
        );
    }

    #[test]
    fn network_options_without_a_strategy_dial_by_the_routing_table() {
        assert_eq!(
            ours_runtime::host::select(
                &NetworkOptions::default(),
                &NetworkOptions::default(),
                None
            ),
            Ok(Selection::Default)
        );
        assert!(NetworkOptions::default().is_empty());
        assert!(
            NetworkOptions {
                strategy: Some(NetworkStrategy::Default),
                ..NetworkOptions::default()
            }
            .is_empty()
        );
        // A strategy without a host to read is an error, not the routing table: falling back
        // would send traffic out of an interface the configuration refused.
        let options = NetworkOptions {
            strategy: Some(NetworkStrategy::Hybrid),
            ..NetworkOptions::default()
        };
        assert!(!options.is_empty());
        assert!(ours_runtime::host::select(&options, &NetworkOptions::default(), None).is_err());
    }

    #[test]
    fn the_dial_merges_the_connection_s_network_options_into_the_dialer_s() {
        // The fallback delay a connection's routing set wins over the dialer's.
        let options = DialOptions {
            network: NetworkOptions {
                fallback_delay: Some(Duration::from_millis(100)),
                ..NetworkOptions::default()
            },
            ..DialOptions::default()
        };
        let dialer = Dialer::new("a", options, None);
        let mut metadata = metadata("example.com");
        assert_eq!(
            dialer.network(&metadata).fallback_delay,
            Some(Duration::from_millis(100))
        );
        metadata.set_network_options(NetworkOptions {
            fallback_delay: Some(Duration::from_millis(7)),
            ..NetworkOptions::default()
        });
        assert_eq!(
            dialer.network(&metadata).fallback_delay,
            Some(Duration::from_millis(7))
        );
    }

    #[test]
    fn a_connection_s_network_options_replace_the_dialer_s() {
        let dialer = NetworkOptions {
            strategy: Some(NetworkStrategy::Hybrid),
            fallback_delay: Some(Duration::from_millis(100)),
            ..NetworkOptions::default()
        };
        let metadata = NetworkOptions {
            strategy: Some(NetworkStrategy::Fallback),
            ..NetworkOptions::default()
        };
        let merged = dialer.merged(&metadata);
        assert_eq!(merged.strategy, Some(NetworkStrategy::Fallback));
        assert_eq!(merged.fallback_delay, Some(Duration::from_millis(100)));
    }

    #[tokio::test]
    async fn detours_side_by_side_or_cancelled_are_no_loop() {
        // A dial dropped mid-detour must pop its tag, or the next dial in the same task sees a
        // loop that is not there. The second dial runs in the scope the first one was cancelled
        // in: `stream` opens a scope of its own only when none is open, which is what a nested
        // outbound (a detour re-entering the dialer) looks like.
        struct Hanging;
        impl Outbound for Hanging {
            fn kind(&self) -> &'static str {
                "hanging"
            }
            fn tag(&self) -> &str {
                "b"
            }
            fn connect_stream<'a>(
                &'a self,
                _metadata: &'a Metadata,
            ) -> BoxFuture<'a, IoResult<Stream>> {
                Box::pin(std::future::pending())
            }
            fn connect_packet<'a>(
                &'a self,
                _metadata: &'a Metadata,
            ) -> BoxFuture<'a, IoResult<Box<dyn PacketConn>>> {
                Box::pin(async { Err(io::Error::other("unused")) })
            }
        }
        let table = DialTable::new();
        let b: Arc<dyn Outbound> = Arc::new(Hanging);
        table.set(std::collections::HashMap::from([("b".to_string(), b)]));
        let dialer = Dialer::new("a", detour_to("b"), None);
        dialer.set_table(&table);
        // Two dials side by side in one task, as the A and AAAA lookups of a detoured DNS
        // server dial: neither is inside the other.
        let example = metadata("example.com");
        let (one, two) = DETOURS
            .scope(Vec::new(), async {
                tokio::join!(
                    tokio::time::timeout(Duration::from_millis(10), dialer.stream(&example)),
                    tokio::time::timeout(Duration::from_millis(10), dialer.stream(&example)),
                )
            })
            .await;
        assert!(
            one.is_err() && two.is_err(),
            "a dial beside another was taken for a loop: {:?}",
            two.map(|result| result.map(|_| ()).map_err(|error| error.to_string()))
        );
        DETOURS
            .scope(Vec::new(), async {
                let cancelled = tokio::time::timeout(
                    Duration::from_millis(10),
                    dialer.stream(&metadata("example.com")),
                )
                .await;
                assert!(
                    cancelled.is_err(),
                    "the dial hangs and the timeout drops it"
                );
                // Still in the same scope: a leaked tag would report a loop at once, instead of
                // hanging in `b` again.
                let again = tokio::time::timeout(
                    Duration::from_millis(10),
                    dialer.stream(&metadata("example.com")),
                )
                .await;
                assert!(
                    again.is_err(),
                    "the cancelled dial's tag was left on the stack: {:?}",
                    again.map(|result| result.map(|_| ()).map_err(|error| error.to_string()))
                );
            })
            .await;
    }
}

#[cfg(test)]
mod namespace_tests {
    use super::*;
    use ours_config::options::AbstractDialerOptions;

    fn options(namespaces: &str) -> Vec<NetworkNamespace> {
        ours_codec::section(
            format!(r#"{{"network_namespaces": {namespaces}}}"#).as_bytes(),
            "network_namespaces",
        )
        .unwrap()
    }

    #[test]
    fn a_netns_tag_resolves_to_the_path_the_configuration_declared() {
        // The probe fails on any host without CAP_SYS_ADMIN and on this path everywhere, so the
        // error is what tells where the tag was looked for. `/var/run/netns/blue` is the answer
        // when the declared table is ignored, which is the defect this guards.
        let options =
            options(r#"[{"type": "default", "tag": "blue", "path": "/nonexistent/netns/blue"}]"#);
        let namespaces = network_namespaces(&options).unwrap();
        let dialer = AbstractDialerOptions {
            netns: "blue".to_string(),
            ..AbstractDialerOptions::default()
        };
        let error = DialOptions::from_namespaced(&dialer, 0, &namespaces).unwrap_err();
        assert!(error.contains("/nonexistent/netns/blue"), "{error}");
        assert!(!error.contains("/var/run/netns"), "{error}");
        // A tag the configuration does not declare still falls back to the named directory.
        let dialer = AbstractDialerOptions {
            netns: "green".to_string(),
            ..AbstractDialerOptions::default()
        };
        let error = DialOptions::from_namespaced(&dialer, 0, &namespaces).unwrap_err();
        assert!(error.contains("/var/run/netns/green"), "{error}");
    }

    #[test]
    fn an_unshare_namespace_is_refused_with_its_tag() {
        let options = options(r#"[{"type": "unshare", "tag": "blue"}]"#);
        assert_eq!(
            network_namespaces(&options).err().unwrap(),
            "network namespace[blue]: type unshare is not implemented yet"
        );
    }

    #[test]
    fn a_namespace_declared_twice_is_refused() {
        let options = options(
            r#"[{"type": "default", "tag": "blue", "path": "/x"}, {"type": "default", "tag": "blue", "path": "/y"}]"#,
        );
        assert_eq!(
            network_namespaces(&options).err().unwrap(),
            "network namespace: duplicated tag: blue"
        );
    }
}

#[cfg(test)]
mod connect_timeout_tests {
    use super::*;

    /// A listener on `127.0.0.1` whose accept queue is full, so that the next SYN is dropped and
    /// a connect to it hangs; what fills it is returned to keep it so.
    fn blackhole() -> (
        std::net::SocketAddr,
        tokio::net::TcpListener,
        Vec<std::net::TcpStream>,
    ) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(0).unwrap();
        let address = listener.local_addr().unwrap();
        let mut held = Vec::new();
        for _ in 0..8 {
            match std::net::TcpStream::connect_timeout(&address, Duration::from_millis(200)) {
                Ok(stream) => held.push(stream),
                Err(_) => return (address, listener, held),
            }
        }
        panic!("the accept queue of {address} never filled");
    }

    /// Without `connect_timeout` a dropped connection gives way to the next address after
    /// sing-box's default, rather than holding the dial for as long as the kernel retries.
    #[tokio::test]
    async fn a_dialer_without_connect_timeout_moves_past_a_dropped_address() {
        let (stalled, _listener, _held) = blackhole();
        let good = std::net::TcpListener::bind(("127.0.0.2", stalled.port())).unwrap();
        let dialer = Dialer::new("test", DialOptions::default(), None);
        let start = std::time::Instant::now();
        let addresses = ["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()];
        let stream = dialer
            .connect_serial(&addresses, stalled.port(), &SocketOptions::default())
            .await;
        let took = start.elapsed();
        assert!(stream.is_ok(), "{:?}", stream.err());
        assert!(
            took >= TCP_CONNECT_TIMEOUT && took < TCP_CONNECT_TIMEOUT + Duration::from_secs(2),
            "took {took:?}"
        );
        drop(good);
    }
    #[test]
    fn happy_eyeballs_alternates_families_from_the_first_address_s() {
        let ips = |list: &[&str]| {
            list.iter()
                .map(|ip| ip.parse::<IpAddr>().unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            interleave(&ips(&["::1", "::2", "::3", "10.0.0.1"])),
            ips(&["::1", "10.0.0.1", "::2", "::3"])
        );
        assert_eq!(
            interleave(&ips(&["10.0.0.1", "10.0.0.2", "::1", "::2"])),
            ips(&["10.0.0.1", "::1", "10.0.0.2", "::2"])
        );
        assert_eq!(
            interleave(&ips(&["10.0.0.1", "10.0.0.2"])),
            ips(&["10.0.0.1", "10.0.0.2"])
        );
    }

    fn delayed(delay: Duration) -> Dialer {
        Dialer::new(
            "test",
            DialOptions {
                fallback_delay: Some(delay),
                ..DialOptions::default()
            },
            None,
        )
    }

    /// A stalled address gives way to the next after the attempt delay, not the connect timeout.
    #[tokio::test]
    async fn happy_eyeballs_starts_the_next_attempt_after_the_delay() {
        let (stalled, _listener, _held) = blackhole();
        let good = tokio::net::TcpListener::bind(("127.0.0.2", stalled.port()))
            .await
            .unwrap();
        let addresses = ["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()];
        let start = std::time::Instant::now();
        let stream = delayed(Duration::from_millis(100))
            .connect_staggered(
                &addresses,
                stalled.port(),
                &NetworkOptions::default(),
                &SocketOptions::default(),
            )
            .await
            .unwrap();
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(100) && took < Duration::from_secs(2),
            "took {took:?}"
        );
        let Stream::Tcp(stream) = stream else {
            panic!("not TCP")
        };
        assert_eq!(stream.peer_addr().unwrap(), good.local_addr().unwrap());
    }

    /// An address that fails at once, as a family without a route does, lets the next one start
    /// without waiting out the delay.
    #[tokio::test]
    async fn happy_eyeballs_moves_on_at_once_from_a_failed_attempt() {
        let good = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
        let port = good.local_addr().unwrap().port();
        let addresses = ["127.0.0.3".parse().unwrap(), "127.0.0.2".parse().unwrap()];
        let start = std::time::Instant::now();
        let stream = delayed(Duration::from_secs(30))
            .connect_staggered(
                &addresses,
                port,
                &NetworkOptions::default(),
                &SocketOptions::default(),
            )
            .await;
        assert!(stream.is_ok(), "{:?}", stream.err());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "took {:?}",
            start.elapsed()
        );
        let refused = delayed(Duration::from_secs(30))
            .connect_staggered(
                &addresses[..1],
                port,
                &NetworkOptions::default(),
                &SocketOptions::default(),
            )
            .await;
        assert!(refused.err().unwrap().to_string().contains("refused"));
    }
}
