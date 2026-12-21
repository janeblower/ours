//! The `direct` inbound: connections and packets to its own address, routed to
//! `override_address`/`override_port` or, without them, to that address itself. A packet flow
//! another inbound hands over as its `detour` takes the address its client sent to for its own.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ours_api::component::{ComponentId, ComponentKind};
use ours_api::dispatch::UDP_TIMEOUT;
use ours_api::session::unmap;
use ours_api::shard::Handover;
use ours_api::{
    BoxFuture, Destination, Dispatch, Inbound, Metadata, Network, PacketConn, ShardInfo,
    SocketIdentity, Stream,
};
use ours_config::options::DirectInboundOptions;
use ours_net_sys::SocketOptions;
use ours_relay::udpnat::{Injected, ReplySender, UdpNat, UdpNatConfig};
use ours_runtime::listen::{self, Binding, Tasks};
use tokio::net::{TcpListener, UdpSocket};
use tracing::{error, info};

const TYPE: &str = "direct";

pub struct DirectInbound {
    id: ComponentId,
    tag: Arc<str>,
    listen: SocketAddr,
    tcp: bool,
    udp: bool,
    udp_timeout: Duration,
    socket: SocketOptions,
    identity: Option<SocketIdentity>,
    /// The host and port connections go to instead of this inbound's address.
    override_host: Option<String>,
    override_port: u16,
    detour: String,
    tasks: Tasks,
}

pub fn build(
    tag: &str,
    options: &DirectInboundOptions,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = &options.listen;
    let address = match &listen.listen {
        Some(addr) => addr.0.to_std().ok_or("listen: invalid address")?,
        None => Ipv6Addr::UNSPECIFIED.into(),
    };
    let networks = options.network.build();
    let udp_timeout = u64::try_from(listen.listener.udp.timeout.0.as_nanos())
        .ok()
        .filter(|&nanos| nanos > 0);
    Ok(Arc::new(DirectInbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        tag: tag.into(),
        listen: SocketAddr::new(address, listen.listen_port),
        tcp: networks.contains(&"tcp"),
        udp: networks.contains(&"udp"),
        udp_timeout: udp_timeout.map_or(UDP_TIMEOUT, Duration::from_nanos),
        socket: SocketOptions {
            bind_interface: Some(listen.listener.bind_interface.clone())
                .filter(|name| !name.is_empty()),
            routing_mark: listen.listener.routing_mark.0,
            own_mark: ours_config::options::own_mark(services),
            reuse_addr: listen.listener.reuse_addr,
            tcp_congestion: ours_config::options::tcp_congestion(&listen.listener.tcp.congestion)?,
            udp_fragment: listen.listener.udp.fragment.unwrap_or(false),
            netns: ours_config::dial::namespaces(services).listen_path(&listen.listener.netns)?,
            ..SocketOptions::default()
        },
        identity: listen.socket_identity(),
        override_host: Some(options.override_address.clone()).filter(|host| !host.is_empty()),
        override_port: options.override_port,
        detour: listen.detour.clone(),
        tasks: Tasks::default(),
    }))
}

/// Where a connection to `local` goes.
fn destination(local: SocketAddr, host: Option<&str>, port: u16) -> Destination {
    routed(Destination::Socket(local), host, port)
}

/// Where a connection or a packet a client sent to `to` goes.
fn routed(to: Destination, host: Option<&str>, port: u16) -> Destination {
    let port = if port == 0 { to.port() } else { port };
    match host {
        None => match to {
            Destination::Socket(local) => Destination::Socket(SocketAddr::new(local.ip(), port)),
            Destination::Domain(name, _) => Destination::Domain(name, port),
        },
        Some(host) => match host.parse::<IpAddr>() {
            Ok(ip) => Destination::Socket(SocketAddr::new(ip, port)),
            Err(_) => Destination::Domain(host.into(), port),
        },
    }
}

impl Inbound for DirectInbound {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.identity.clone()
    }

    fn networks(&self) -> ours_api::Networks {
        ours_api::Networks {
            tcp: self.tcp,
            udp: self.udp,
        }
    }

    fn udp_listener_fragmentation(&self) -> Option<bool> {
        self.udp.then_some(self.socket.udp_fragment)
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        let mut binding = Binding::new(&self.id, self.listen, &self.socket, shard, sockets);
        let tcp = if self.tcp { Some(binding.tcp()?) } else { None };
        let udp = if self.udp { Some(binding.udp()?) } else { None };
        if shard.index == 0 {
            if let Some(listener) = &tcp {
                info!(
                    "inbound/{TYPE}[{}]: tcp server started at {}",
                    self.tag,
                    listener.local_addr()?
                );
            }
            if let Some(udp) = &udp {
                info!(
                    "inbound/{TYPE}[{}]: udp server started at {}",
                    self.tag,
                    udp.local_addr()?
                );
            }
        }
        binding.keep();
        let target = self.target(dispatcher);
        if let Some(listener) = tcp {
            self.tasks
                .spawn(accept(listener, target.clone(), self.socket.clone()));
        }
        if let Some(udp) = udp {
            self.tasks.spawn(receive(udp, target, self.udp_timeout));
        }
        Ok(())
    }

    fn inject_packet(
        &self,
        dispatcher: &Arc<dyn Dispatch>,
        conn: Box<dyn PacketConn>,
        source: SocketAddr,
    ) -> io::Result<()> {
        let target = self.target(Arc::clone(dispatcher));
        let timeout = self.udp_timeout;
        ours_api::task::spawn_isolated(async move {
            let conn = Injected::new(conn);
            let nat = UdpNat::new(UdpNatConfig::default());
            conn.serve(&nat, timeout, |packet, local| {
                let destination = routed(local.clone(), target.host.as_deref(), target.port);
                let reply = || Box::new(conn.replies(local)) as Box<dyn ReplySender>;
                if let Some(flow) = nat.push(source, destination.clone(), packet, reply) {
                    let metadata = Metadata::new(
                        Arc::clone(&target.tag),
                        TYPE,
                        Network::Udp,
                        source,
                        destination,
                    );
                    target.dispatcher.route_packet(flow, metadata, timeout);
                }
            })
            .await;
        });
        Ok(())
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        self.tasks.close()
    }
}

impl DirectInbound {
    fn target(&self, dispatcher: Arc<dyn Dispatch>) -> Target {
        Target {
            tag: Arc::clone(&self.tag),
            host: self.override_host.clone(),
            port: self.override_port,
            dispatcher: ours_api::detour::detour(dispatcher, &self.detour),
        }
    }
}

#[derive(Clone)]
struct Target {
    tag: Arc<str>,
    host: Option<String>,
    port: u16,
    dispatcher: Arc<dyn Dispatch>,
}

async fn accept(listener: TcpListener, target: Target, options: SocketOptions) {
    let name = Arc::from(format!("inbound/{TYPE}[{}]", target.tag));
    listen::accept(listener, name, options, move |stream, source| {
        let target = target.clone();
        async move {
            let Ok(local) = stream.local_addr() else {
                return;
            };
            let destination = destination(unmap(local), target.host.as_deref(), target.port);
            let metadata = Metadata::new(
                Arc::clone(&target.tag),
                TYPE,
                Network::Tcp,
                unmap(source),
                destination,
            );
            target
                .dispatcher
                .route_stream(Stream::Tcp(stream), metadata)
        }
    })
    .await
}

async fn receive(socket: UdpSocket, target: Target, timeout: Duration) {
    let socket = Arc::new(socket);
    let local = match socket.local_addr() {
        Ok(local) => unmap(local),
        Err(error) => {
            error!("inbound/{TYPE}[{}]: local address: {error}", target.tag);
            return;
        }
    };
    let destination = destination(local, target.host.as_deref(), target.port);
    let nat = UdpNat::new(UdpNatConfig::default());
    let mut receiver = ours_net_sys::batch::Receiver::default();
    let name = format!("inbound/{TYPE}[{}]", target.tag);
    loop {
        let (packet, meta) = receiver.recv_retry(&socket, &name).await;
        let source = unmap(meta.source);
        let reply = || {
            Box::new(Replies {
                socket: Arc::clone(&socket),
                sender: Default::default(),
            }) as Box<dyn ReplySender>
        };
        if let Some(flow) = nat.push(source, destination.clone(), packet, reply) {
            let metadata = Metadata::new(
                Arc::clone(&target.tag),
                TYPE,
                Network::Udp,
                source,
                destination.clone(),
            );
            target.dispatcher.route_packet(flow, metadata, timeout);
        }
    }
}

/// Replies leave from the socket the packets came to, as the client expects.
struct Replies {
    socket: Arc<UdpSocket>,
    sender: ours_net_sys::batch::Sender,
}

impl ReplySender for Replies {
    fn enable_batching(&mut self) {
        self.sender.enable_batching();
    }

    fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        self.sender.poll_ready(&self.socket, cx)
    }

    fn poll_flush(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        self.sender.poll_flush(&self.socket, cx)
    }

    fn send_reply(
        &mut self,
        packet: ours_bufpool::Buf,
        _from: &Destination,
        to: SocketAddr,
    ) -> io::Result<()> {
        self.sender.send(&self.socket, packet, to)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn served(options: &str) -> ours_testkit::Served {
        let options: DirectInboundOptions = ours_codec::entities(options.as_bytes(), "inbounds")
            .unwrap()
            .remove(0);
        ours_testkit::serve(build("in", &options, &ours_api::Services::new()).unwrap())
    }

    /// A flow another inbound hands over goes where a datagram to the address its client sent
    /// to would, and replies come back from that address.
    #[tokio::test]
    async fn injected_datagrams_go_where_the_inbound_sends_them() {
        let source: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let sent_to = Destination::Socket("198.51.100.1:5353".parse().unwrap());
        for (options, expected) in [
            (
                r#"{"inbounds":[{"type":"direct","override_address":"203.0.113.9","override_port":53}]}"#,
                Destination::Socket("203.0.113.9:53".parse().unwrap()),
            ),
            (
                r#"{"inbounds":[{"type":"direct","override_port":53}]}"#,
                Destination::Socket("198.51.100.1:53".parse().unwrap()),
            ),
            (r#"{"inbounds":[{"type":"direct"}]}"#, sent_to.clone()),
        ] {
            let mut served = served(options);
            let mut client = served.send_packets(source).unwrap();
            client.send(b"query", sent_to.clone());

            let (mut conn, metadata, _) = served.routed_packet().await;
            assert_eq!(
                (metadata.source, &metadata.destination, metadata.network),
                (source, &expected, Network::Udp),
                "{options}"
            );
            let (packet, to) = std::future::poll_fn(|cx| conn.poll_recv(cx)).await.unwrap();
            assert_eq!((&packet[..], &to), (&b"query"[..], &expected), "{options}");
            let mut answer = ours_bufpool::packet_buf(6);
            answer.extend_from_slice(b"answer").unwrap();
            conn.send(answer, &expected).unwrap();
            assert_eq!(
                client.recv().await,
                (b"answer".to_vec(), sent_to.clone()),
                "{options}"
            );
        }
    }
}
