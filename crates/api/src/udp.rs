//! UDP as a shared crate dials it: the dial module implements [`UdpDialer`], so a transport that
//! connects a socket to one server itself, as QUIC does, takes the dialer without the module.

use std::io;
use std::net::{IpAddr, SocketAddr};

use tokio::net::UdpSocket;

use crate::adapter::BoxFuture;
use crate::session::Metadata;
use crate::stream::PacketConn;

/// A dialer's UDP side.
pub trait UdpDialer: Send + Sync {
    /// The addresses to connect to, their port, and whether they were looked up now.
    fn addresses<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<(Vec<IpAddr>, u16, bool)>>;

    /// An unconnected UDP socket in the family of `destination`, and whether it is dual-stack;
    /// [`io::ErrorKind::Unsupported`] when the dialer's packets go through a detour.
    fn udp_socket(&self, destination: SocketAddr) -> BoxFuture<'_, io::Result<(UdpSocket, bool)>>;

    /// A packet flow to what `metadata` goes to.
    fn packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>>;
}
