//! How a server's queries reach it: from sockets the dialer opens, as sing-box's default dialer
//! does, or through the outbound its `detour` names.

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use ours_api::{Destination, Metadata, Network, Outbound, Outbounds, PacketConn, Services, Stream};
use ours_bufpool::packet_buf;
use ours_config::dial::DialOptions;
use ours_config::options::DialerOptions;
use tokio::net::UdpSocket;

pub(crate) enum Dialer {
    /// Everything the options say: bind addresses, `netns`, `connect_timeout`, the mark.
    Direct(Arc<dyn ours_api::dial::Dialer>),
    Outbound(Arc<dyn Outbound>),
}

impl Dialer {
    pub fn new(
        options: &DialerOptions,
        outbounds: &Outbounds<'_>,
        namespaces: &ours_net_sys::netns::Namespaces,
        services: &Services,
    ) -> Result<Dialer, String> {
        let dial = DialOptions::from_options_with(options, 0, namespaces)?;
        if !dial.detour.is_empty() {
            let outbound = outbounds
                .tagged
                .get(&dial.detour)
                .ok_or_else(|| format!("outbound detour not found: {}", dial.detour))?;
            // The transports take their outbounds as the snapshot they were built with, so the
            // detour is resolved here rather than through a table that only a reload swaps.
            return Ok(Dialer::Outbound(Arc::clone(outbound)));
        }
        let dialers = ours_config::dial::dialers(services)?;
        Ok(Dialer::Direct(dialers.with_detour("", dial, None)))
    }

    /// A dialer with no options, for a component built without a configuration around it.
    #[cfg(test)]
    pub fn without_options() -> Dialer {
        Dialer::Direct(Arc::new(ours_mod_dial::Dialer::with_detour(
            "",
            DialOptions::default(),
            None,
        )))
    }

    pub async fn stream_to(&self, server: Destination) -> io::Result<Stream> {
        match self {
            Dialer::Direct(dialer) => dialer.stream(&metadata(Network::Tcp, server.clone())).await,
            Dialer::Outbound(outbound) => {
                outbound
                    .connect_stream(&metadata(Network::Tcp, server.clone()))
                    .await
            }
        }
    }

    pub async fn packet_to(&self, server: Destination) -> io::Result<PacketSocket> {
        match self {
            Dialer::Direct(dialer) => {
                let Destination::Socket(server) = server else {
                    return Err(io::Error::other("DNS server domain was not resolved"));
                };
                let (udp, dual_stack) = dialer.udp_socket(server).await?;
                udp.connect(if dual_stack {
                    ours_net_sys::to_dual_stack(server)
                } else {
                    server
                })
                .await?;
                Ok(PacketSocket::Udp(udp, Default::default()))
            }
            Dialer::Outbound(outbound) => {
                let conn = outbound
                    .connect_packet(&metadata(Network::Udp, server.clone()))
                    .await?;
                Ok(PacketSocket::Conn(conn, server))
            }
        }
    }
}

fn metadata(network: Network, server: Destination) -> Metadata {
    let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
    Metadata::new("".into(), "", network, unspecified, server)
}

/// Datagrams to and from one server.
pub(crate) enum PacketSocket {
    Udp(UdpSocket, ours_net_sys::batch::Receiver),
    Conn(Box<dyn PacketConn>, Destination),
}

impl PacketSocket {
    pub async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            // Sent alone: the batched sender drops a datagram it cannot send, and with it the
            // ICMP refusal the connected socket reports on the next send.
            PacketSocket::Udp(udp, _) => udp.send(data).await.map(drop),
            PacketSocket::Conn(conn, server) => {
                poll_fn(|cx| conn.poll_send_ready(cx)).await?;
                let mut packet = packet_buf(data.len());
                packet
                    .extend_from_slice(data)
                    .map_err(|_| io::Error::other("packet too large"))?;
                conn.send(packet, server)
            }
        }
    }

    /// The next datagram from the server.
    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        match self {
            PacketSocket::Udp(udp, receiver) => {
                let (packet, _) = receiver.recv(udp).await?;
                Ok(packet.to_vec())
            }
            PacketSocket::Conn(conn, server) => loop {
                // Unlike the direct socket, which is connected, an outbound's may pass on
                // datagrams from anyone.
                let (packet, from) = poll_fn(|cx| conn.poll_recv(cx)).await?;
                if sent_by(server, &from) {
                    return Ok(packet.to_vec());
                }
            },
        }
    }
}

/// Whether a datagram from `from` can come from `server`: a server known by name may answer
/// from any of its addresses.
fn sent_by(server: &Destination, from: &Destination) -> bool {
    match (server, from) {
        (Destination::Socket(server), Destination::Socket(from)) => {
            server.ip().to_canonical() == from.ip().to_canonical() && server.port() == from.port()
        }
        _ => server.port() == from.port(),
    }
}
