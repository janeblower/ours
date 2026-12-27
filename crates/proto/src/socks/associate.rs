//! The SOCKS5 UDP associate frames, and the connection datagrams of one associate session travel
//! over (`sing/protocol/socks/packet.go`).

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ours_api::{Destination, PacketConn, Stream};
use ours_bufpool::{Buf, packet_buf};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};

use crate::socks::socks5::{read_datagram, write_datagram};

/// The socket of one associate session.
///
/// A datagram's header names its destination and the payload follows; `FRAG` is written as zero
/// and ignored on reading, as sing-box does, since nothing fragments datagrams this way. The
/// server sends to the client whose address it learned from the first datagram.
pub struct Associate {
    socket: UdpSocket,
    /// The client's address, once known.
    client: Option<SocketAddr>,
    /// The connection that keeps the session alive: its end ends the flow.
    control: Stream,
    /// The socket is dual-stack, so a destination of the other family goes to its mapped form.
    dual_stack: bool,
    receiver: ours_net_sys::batch::Receiver,
    sender: ours_net_sys::batch::Sender,
}

impl Associate {
    /// The server's side: datagrams from `client`, where it sends from, and the control connection
    /// whose end ends the session.
    pub fn server(
        socket: UdpSocket,
        client: Option<SocketAddr>,
        control: Stream,
        dual_stack: bool,
    ) -> Associate {
        let client = client
            .map(ours_api::session::unmap)
            .or_else(|| match &control {
                Stream::Tcp(tcp) => tcp
                    .peer_addr()
                    .ok()
                    .map(ours_api::session::unmap)
                    .map(|peer| SocketAddr::new(peer.ip(), 0)),
                _ => None,
            });
        Associate {
            socket,
            client,
            control,
            dual_stack,
            receiver: Default::default(),
            sender: Default::default(),
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// The client's address, once a datagram has shown it.
    pub fn client_addr(&self) -> Option<SocketAddr> {
        self.client
    }
}

impl PacketConn for Associate {
    fn enable_batching(&mut self) {
        self.sender.enable_batching();
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        // The client's TCP connection carries nothing after the associate: sing-box reads it once
        // and closes the associate whatever came back.
        let mut byte = [0u8; 1];
        let mut buf = ReadBuf::new(&mut byte);
        if Pin::new(&mut self.control)
            .poll_read(cx, &mut buf)
            .is_ready()
        {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        ready!(self.sender.poll_flush(&self.socket, cx))?;
        loop {
            let (mut frame, meta) = ready!(self.receiver.poll_recv(&self.socket, cx))?;
            let from = ours_api::session::unmap(meta.source);
            if self.client.is_none_or(|client| {
                client.ip() != from.ip() || (client.port() != 0 && client.port() != from.port())
            }) {
                continue;
            }
            let Ok(Some((destination, used))) = read_datagram(&frame) else {
                continue;
            };
            self.client = Some(from);
            frame.advance(used);
            return Poll::Ready(Ok((frame, destination)));
        }
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sender.poll_ready(&self.socket, cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sender.poll_flush(&self.socket, cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        let to = self
            .client
            .filter(|client| client.port() != 0)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "socks5: no client has sent a datagram",
                )
            })?;
        let mut frame = Vec::with_capacity(packet.len() + 3 + 1 + 255 + 2);
        write_datagram(&mut frame, destination)?;
        frame.extend_from_slice(&packet);
        let to = if self.dual_stack {
            ours_net_sys::to_dual_stack(to)
        } else {
            to
        };
        let mut packet = packet_buf(frame.len());
        packet.extend_from_slice(&frame).map_err(io::Error::other)?;
        self.sender.send(&self.socket, packet, to)
    }
}

/// Where a client sends its datagrams: the reply's address, unless it is the unspecified one, in
/// which case the address the control connection reached the server at.
pub fn associate_server(reply: SocketAddr, control: &TcpStream) -> io::Result<SocketAddr> {
    if !reply.ip().is_unspecified() {
        return Ok(reply);
    }
    let peer = control.peer_addr()?;
    Ok(SocketAddr::new(peer.ip(), reply.port()))
}

/// The outbound associate over the dialer's packet flow, which may itself be proxied.
pub struct RoutedAssociate {
    conn: Box<dyn PacketConn>,
    server: Destination,
    control: ours_api::Stream,
}

impl RoutedAssociate {
    pub fn new(conn: Box<dyn PacketConn>, server: Destination, control: ours_api::Stream) -> Self {
        Self {
            conn,
            server,
            control,
        }
    }
}

impl PacketConn for RoutedAssociate {
    fn enable_batching(&mut self) {
        self.conn.enable_batching();
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        let mut byte = [0];
        if Pin::new(&mut self.control)
            .poll_read(cx, &mut ReadBuf::new(&mut byte))
            .is_ready()
        {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        loop {
            let (frame, _) = ready!(self.conn.poll_recv(cx))?;
            if let Ok(Some((destination, used))) = read_datagram(&frame) {
                let mut packet = packet_buf(frame.len() - used);
                packet
                    .extend_from_slice(&frame[used..])
                    .map_err(io::Error::other)?;
                return Poll::Ready(Ok((packet, destination)));
            }
        }
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.conn.poll_send_ready(cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.conn.poll_flush(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        let mut frame = Vec::new();
        write_datagram(&mut frame, destination)?;
        frame.extend_from_slice(&packet);
        let mut packet = packet_buf(frame.len());
        packet.extend_from_slice(&frame).map_err(io::Error::other)?;
        self.conn.send(packet, &self.server)
    }
}

/// A client's associate connection: the UDP socket its datagrams travel on, and the TCP
/// connection that keeps the session alive. Closing either ends the other, as the server ends the
/// session when its TCP side closes.
pub struct ClientConn {
    pub socket: UdpSocket,
    pub control: TcpStream,
}

impl ClientConn {
    pub fn new(socket: UdpSocket, control: TcpStream) -> ClientConn {
        ClientConn { socket, control }
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.control.peer_addr()
    }
}

impl AsyncRead for ClientConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().control).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClientConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().control).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().control).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().control).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    async fn pair() -> (UdpSocket, UdpSocket) {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        (server, client)
    }

    /// A TCP connection whose far end stays open, for the control side.
    async fn control() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connect = TcpStream::connect(listener.local_addr().unwrap());
        let (accepted, connected) = tokio::join!(listener.accept(), connect);
        (accepted.unwrap().0, connected.unwrap())
    }

    fn frame(destination: &Destination, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        write_datagram(&mut frame, destination).unwrap();
        frame.extend_from_slice(payload);
        frame
    }

    #[tokio::test]
    async fn the_server_reads_a_framed_datagram_and_learns_the_client() {
        let (server, client) = pair().await;
        let (control, _held) = control().await;
        let mut associate = Associate::server(server, None, Stream::Tcp(control), false);
        let destination = Destination::Domain(Arc::from("example.com"), 53);
        client
            .send_to(
                &frame(&destination, b"query"),
                associate.local_addr().unwrap(),
            )
            .await
            .unwrap();

        let (packet, from) = std::future::poll_fn(|cx| associate.poll_recv(cx))
            .await
            .unwrap();
        assert_eq!((&*packet, from), (&b"query"[..], destination));
        assert_eq!(associate.client_addr(), Some(client.local_addr().unwrap()));
    }

    #[tokio::test]
    async fn the_server_frames_a_reply_back_to_the_client() {
        let (server, client) = pair().await;
        let (control, _held) = control().await;
        let mut associate = Associate::server(server, None, Stream::Tcp(control), false);
        let request = Destination::Socket("192.0.2.7:53".parse().unwrap());
        client
            .send_to(&frame(&request, b"query"), associate.local_addr().unwrap())
            .await
            .unwrap();
        std::future::poll_fn(|cx| associate.poll_recv(cx))
            .await
            .unwrap();

        let mut packet = packet_buf(6);
        packet.extend_from_slice(b"answer").unwrap();
        std::future::poll_fn(|cx| associate.poll_send_ready(cx))
            .await
            .unwrap();
        associate.send(packet, &request).unwrap();

        let mut back = vec![0; 64];
        let (len, _) = client.recv_from(&mut back).await.unwrap();
        assert_eq!(read_datagram(&back[..len]).unwrap(), Some((request, 10)));
        assert_eq!(&back[10..len], b"answer");
    }

    #[tokio::test]
    async fn a_datagram_that_does_not_parse_is_dropped_and_the_session_goes_on() {
        let (server, client) = pair().await;
        let (control, _held) = control().await;
        let mut associate = Associate::server(server, None, Stream::Tcp(control), false);
        let address = associate.local_addr().unwrap();
        client
            .send_to(&[9, 9, 9, 8, 1, 2, 3, 4], address)
            .await
            .unwrap();
        client.send_to(&[9, 9, 9], address).await.unwrap();
        let destination = Destination::Socket("192.0.2.7:53".parse().unwrap());
        client
            .send_to(&frame(&destination, b"query"), address)
            .await
            .unwrap();

        let (packet, from) = std::future::poll_fn(|cx| associate.poll_recv(cx))
            .await
            .unwrap();
        assert_eq!((&*packet, from), (&b"query"[..], destination));
    }

    #[tokio::test]
    async fn the_server_can_reply_with_the_original_domain_after_unmapping() {
        let (server, client) = pair().await;
        let (control, _held) = control().await;
        let mut associate = Associate::server(server, None, Stream::Tcp(control), false);
        let destination = Destination::Domain(Arc::from("echo.example"), 9001);
        client
            .send_to(
                &frame(&destination, b"query"),
                associate.local_addr().unwrap(),
            )
            .await
            .unwrap();
        std::future::poll_fn(|cx| associate.poll_recv(cx))
            .await
            .unwrap();
        let mut packet = packet_buf(6);
        packet.extend_from_slice(b"answer").unwrap();
        std::future::poll_fn(|cx| associate.poll_send_ready(cx))
            .await
            .unwrap();
        associate.send(packet, &destination).unwrap();
        std::future::poll_fn(|cx| associate.poll_flush(cx))
            .await
            .unwrap();
        let mut back = [0; 128];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut back),
        )
        .await
        .unwrap()
        .unwrap();
        let (from, used) = read_datagram(&back[..len]).unwrap().unwrap();
        assert_eq!(from, destination);
        assert_eq!(&back[used..len], b"answer");
    }

    /// An inbound knows the client's address and not its port: the first datagram from there shows
    /// it, and from then on nobody else is heard.
    #[tokio::test]
    async fn only_the_client_s_own_socket_is_heard() {
        let (server, client) = pair().await;
        let (control, _held) = control().await;
        let mut associate = Associate::server(
            server,
            Some("127.0.0.1:0".parse().unwrap()),
            Stream::Tcp(control),
            false,
        );
        let address = associate.local_addr().unwrap();
        let elsewhere = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let neighbour = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = Destination::Socket("192.0.2.7:53".parse().unwrap());
        for (from, payload) in [
            (&elsewhere, "elsewhere"),
            (&client, "first"),
            (&elsewhere, "elsewhere"),
            (&neighbour, "neighbour"),
            (&client, "second"),
        ] {
            from.send_to(&frame(&destination, payload.as_bytes()), address)
                .await
                .unwrap();
        }
        for want in ["first", "second"] {
            let (packet, _) = std::future::poll_fn(|cx| associate.poll_recv(cx))
                .await
                .unwrap();
            assert_eq!(std::str::from_utf8(&packet).unwrap(), want);
        }
        assert_eq!(associate.client_addr(), Some(client.local_addr().unwrap()));
    }

    #[tokio::test]
    async fn the_server_cannot_send_before_it_knows_the_client() {
        let (server, _client) = pair().await;
        let (control, _held) = control().await;
        let mut associate = Associate::server(server, None, Stream::Tcp(control), false);
        let mut packet = packet_buf(1);
        packet.extend_from_slice(b"x").unwrap();
        let error = associate
            .send(
                packet,
                &Destination::Socket("192.0.2.7:53".parse().unwrap()),
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    }

    #[tokio::test]
    async fn ending_the_control_connection_ends_the_flow() {
        let (server, _client) = pair().await;
        let (control, held) = control().await;
        let mut associate = Associate::server(server, None, Stream::Tcp(control), false);
        drop(held);
        let error = std::future::poll_fn(|cx| associate.poll_recv(cx))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn an_unspecified_reply_names_the_connection_s_peer() {
        let (control, _held) = control().await;
        let peer = control.peer_addr().unwrap();
        let reply: SocketAddr = "0.0.0.0:1234".parse().unwrap();
        assert_eq!(
            associate_server(reply, &control).unwrap(),
            SocketAddr::new(peer.ip(), 1234)
        );
        // A reply that names an address is used as it is.
        let named: SocketAddr = "192.0.2.7:1080".parse().unwrap();
        assert_eq!(associate_server(named, &control).unwrap(), named);
    }
}
