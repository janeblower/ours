//! UDP over a VLESS stream: plain packets to the one destination of the request, each after its
//! length, or XUDP (sing-vmess `xudp.go` and the server side of `mux.go`), mux.cool frames that
//! carry the address of each packet.
//!
//! Packets taken while the stream cannot write are queued and go out together, so a burst
//! fills TLS records rather than taking one each.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ours_api::{Destination, PacketConn};
use ours_bufpool::{Buf, packet_buf};
use ours_wire::addr::Variant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::conn::VlessStream;
use crate::protocol::address_error;

use ours_wire::cool::{
    NETWORK_TCP, NETWORK_UDP, OPTION_DATA, OPTION_ERROR, STATUS_END, STATUS_KEEP,
    STATUS_KEEP_ALIVE, STATUS_NEW,
};

/// Queued up to this, packets wait for a flush to go out together.
const BATCH: usize = 64 * 1024;
/// Queued beyond this, sending waits; a packet that does not fit even so is dropped.
const QUEUE_SOFT: usize = 256 * 1024;
const QUEUE_HARD: usize = 1024 * 1024;
const READ_CHUNK: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// Each packet after its length, to and from the request's destination.
    Plain,
    PacketAddr,
    /// XUDP as a client writes it.
    XudpClient,
    /// XUDP as a server writes it.
    XudpServer,
}

pub struct PacketStream<S = VlessStream> {
    stream: S,
    encoding: Encoding,
    destination: Destination,
    /// The XUDP session of a server, from the client's first frame.
    session: Option<u16>,
    /// Whether a client sent its New frame.
    new_sent: bool,
    out: Vec<u8>,
    out_at: usize,
    input: Vec<u8>,
    input_at: usize,
    closed: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> PacketStream<S> {
    pub fn new(stream: S, encoding: Encoding, destination: Destination) -> PacketStream<S> {
        PacketStream {
            stream,
            encoding,
            destination,
            session: None,
            new_sent: false,
            out: Vec::new(),
            out_at: 0,
            input: Vec::new(),
            input_at: 0,
            closed: false,
        }
    }

    /// For a server of XUDP: reads up to the client's first frame, which names the destination
    /// of the flow; its packet stays queued.
    pub async fn first_destination(&mut self) -> io::Result<Destination> {
        std::future::poll_fn(|cx| {
            loop {
                if self.encoding == Encoding::PacketAddr {
                    if let Some((_, destination)) = self.parse()? {
                        self.input_at = 0;
                        return Poll::Ready(Ok(destination));
                    }
                    ready!(self.poll_fill(cx))?;
                    continue;
                }
                if self.session.is_some() {
                    return Poll::Ready(Ok(self.destination.clone()));
                }
                if self.peek_new_frame()? {
                    continue;
                }
                ready!(self.poll_fill(cx))?;
            }
        })
        .await
    }

    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_at < self.out.len() {
            let written =
                ready!(Pin::new(&mut self.stream).poll_write(cx, &self.out[self.out_at..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_at += written;
        }
        self.out.clear();
        self.out_at = 0;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    /// Reads more into the input; an error at the end of the stream.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.input_at > 0 {
            self.input.drain(..self.input_at);
            self.input_at = 0;
        }
        let have = self.input.len();
        self.input.resize(have + READ_CHUNK, 0);
        let mut read = ReadBuf::new(&mut self.input[have..]);
        let polled = Pin::new(&mut self.stream).poll_read(cx, &mut read);
        let n = read.filled().len();
        self.input.truncate(have + n);
        ready!(polled)?;
        if n == 0 {
            self.closed = true;
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        Poll::Ready(Ok(()))
    }

    fn unread(&self) -> &[u8] {
        &self.input[self.input_at..]
    }

    fn parse(&mut self) -> io::Result<Option<(Buf, Destination)>> {
        match self.encoding {
            Encoding::Plain => {
                let data = self.unread();
                if data.len() < 2 {
                    return Ok(None);
                }
                let length = usize::from(u16::from_be_bytes([data[0], data[1]]));
                let Some(payload) = data.get(2..2 + length) else {
                    return Ok(None);
                };
                let packet = to_buf(payload);
                self.input_at += 2 + length;
                Ok(Some((packet, self.destination.clone())))
            }
            Encoding::PacketAddr => {
                let data = self.unread();
                if data.len() < 2 {
                    return Ok(None);
                }
                let length = usize::from(u16::from_be_bytes([data[0], data[1]]));
                let Some(payload) = data.get(2..2 + length) else {
                    return Ok(None);
                };
                let (address, header) = packet_address(payload)?;
                let packet = to_buf(&payload[header..]);
                self.input_at += 2 + length;
                Ok(Some((packet, address)))
            }
            Encoding::XudpClient => self.parse_from_server(),
            Encoding::XudpServer => self.parse_from_client(),
        }
    }

    /// A frame from an XUDP server, as `XUDPConn.ReadPacket` reads it.
    fn parse_from_server(&mut self) -> io::Result<Option<(Buf, Destination)>> {
        loop {
            let data = self.unread();
            let Some(frame) = Frame::parse(data)? else {
                return Ok(None);
            };
            let packet = match frame.status {
                STATUS_NEW => return Err(invalid("unexpected frame new")),
                STATUS_KEEP | STATUS_KEEP_ALIVE => {
                    if frame.option & OPTION_ERROR != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "remote closed",
                        ));
                    }
                    let destination = match frame.destination() {
                        Some(destination) if frame.status == STATUS_KEEP => destination,
                        _ => self.destination.clone(),
                    };
                    frame
                        .payload(data)
                        .map(|payload| (to_buf(payload), destination))
                }
                STATUS_END => return Err(io::ErrorKind::UnexpectedEof.into()),
                status => return Err(invalid(&format!("unexpected frame: {status}"))),
            };
            self.input_at += frame.len;
            if packet.is_some() {
                return Ok(packet);
            }
        }
    }

    /// Takes in the client's New frame if it is next, leaving its packet in place; tells
    /// whether it did.
    fn peek_new_frame(&mut self) -> io::Result<bool> {
        let data = self.unread();
        let Some(frame) = Frame::parse(data)? else {
            return Ok(false);
        };
        if frame.status == STATUS_KEEP_ALIVE {
            self.input_at += frame.len;
            return Ok(true);
        }
        if frame.status != STATUS_NEW {
            return Err(invalid("mux: data before a new session"));
        }
        self.open_session(&frame)?;
        Ok(true)
    }

    fn open_session(&mut self, frame: &Frame) -> io::Result<()> {
        match frame.open.as_ref().map(|(network, _)| *network) {
            Some(NETWORK_UDP) => {}
            Some(NETWORK_TCP) => return Err(invalid("mux: TCP: not implemented yet")),
            Some(network) => return Err(invalid(&format!("bad network: {network}"))),
            None => return Err(invalid("mux: new session without destination")),
        }
        let destination = frame
            .destination()
            .ok_or_else(|| invalid("mux: new session without destination"))?;
        match self.session {
            None => {
                self.session = Some(frame.session);
                self.destination = destination;
                Ok(())
            }
            Some(session) if session == frame.session => Ok(()),
            Some(_) => Err(invalid("mux: more than one session: not implemented yet")),
        }
    }

    /// A frame from an XUDP client, as the server session of `mux.go` reads it.
    fn parse_from_client(&mut self) -> io::Result<Option<(Buf, Destination)>> {
        loop {
            let data = self.unread();
            let Some(frame) = Frame::parse(data)? else {
                return Ok(None);
            };
            let keep = match frame.status {
                STATUS_NEW => {
                    self.open_session(&frame)?;
                    true
                }
                STATUS_KEEP => self.session == Some(frame.session),
                STATUS_END if self.session == Some(frame.session) => {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                STATUS_END | STATUS_KEEP_ALIVE => false,
                status => return Err(invalid(&format!("bad session status: {status}"))),
            };
            let data = self.unread();
            let destination = frame
                .destination()
                .unwrap_or_else(|| self.destination.clone());
            let packet = frame
                .payload(data)
                .filter(|_| keep)
                .map(|payload| (to_buf(payload), destination));
            self.input_at += frame.len;
            if packet.is_some() {
                return Ok(packet);
            }
        }
    }

    fn encode(&mut self, packet: &[u8], destination: &Destination) -> io::Result<()> {
        let header = match self.encoding {
            Encoding::Plain => None,
            Encoding::PacketAddr => {
                let Destination::Socket(address) = destination else {
                    unreachable!("validated in send")
                };
                let address = ours_api::session::unmap(*address);
                let size = if address.is_ipv4() { 7 } else { 19 };
                self.out
                    .extend_from_slice(&((packet.len() + size) as u16).to_be_bytes());
                match address.ip() {
                    std::net::IpAddr::V4(ip) => {
                        self.out.push(1);
                        self.out.extend_from_slice(&ip.octets());
                    }
                    std::net::IpAddr::V6(ip) => {
                        self.out.push(2);
                        self.out.extend_from_slice(&ip.octets());
                    }
                }
                self.out.extend_from_slice(&address.port().to_be_bytes());
                self.out.extend_from_slice(packet);
                return Ok(());
            }
            Encoding::XudpClient => {
                let status = if self.new_sent {
                    STATUS_KEEP
                } else {
                    STATUS_NEW
                };
                self.new_sent = true;
                Some(([0, 0], status))
            }
            Encoding::XudpServer => Some((self.session.unwrap_or(0).to_be_bytes(), STATUS_KEEP)),
        };
        if let Some((session, status)) = header {
            let mut address = Vec::with_capacity(32);
            destination.write(Variant::VMESS, &mut address)?;
            self.out
                .extend_from_slice(&(5 + address.len() as u16).to_be_bytes());
            self.out.extend_from_slice(&session);
            self.out
                .extend_from_slice(&[status, OPTION_DATA, NETWORK_UDP]);
            self.out.extend_from_slice(&address);
        }
        self.out
            .extend_from_slice(&(packet.len() as u16).to_be_bytes());
        self.out.extend_from_slice(packet);
        Ok(())
    }
}

fn packet_address(data: &[u8]) -> io::Result<(Destination, usize)> {
    let (ip, offset) = match data.first() {
        Some(1) if data.len() >= 7 => (
            std::net::IpAddr::from(<[u8; 4]>::try_from(&data[1..5]).unwrap()),
            5,
        ),
        Some(2) if data.len() >= 19 => (
            std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&data[1..17]).unwrap()).to_canonical(),
            17,
        ),
        _ => return Err(invalid("packetaddr: invalid or truncated address")),
    };
    let port = u16::from_be_bytes([data[offset], data[offset + 1]]);
    Ok((
        Destination::Socket(std::net::SocketAddr::new(ip, port)),
        offset + 2,
    ))
}

/// A mux.cool frame, owning its address so the session can change while it is handled.
struct Frame {
    session: u16,
    status: u8,
    option: u8,
    open: Option<(u8, Destination)>,
    data: Option<std::ops::Range<usize>>,
    /// The whole frame.
    len: usize,
}

impl Frame {
    fn parse(data: &[u8]) -> io::Result<Option<Frame>> {
        let frame = match ours_wire::cool::Frame::parse(data) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(None),
            Err(ours_wire::cool::Error::Address(error)) => {
                return Err(invalid(&address_error(error)));
            }
            Err(error) => return Err(invalid(&error.to_string())),
        };
        Ok(Some(Frame {
            session: frame.session,
            status: frame.status,
            option: frame.option,
            open: frame
                .open
                .map(|(network, address)| (network, Destination::from(address))),
            data: frame.data,
            len: frame.len,
        }))
    }

    fn destination(&self) -> Option<Destination> {
        self.open
            .as_ref()
            .map(|(_, destination)| destination.clone())
    }

    fn payload<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        self.data.clone().map(|range| &data[range])
    }
}

fn to_buf(payload: &[u8]) -> Buf {
    let mut packet = packet_buf(payload.len());
    packet
        .extend_from_slice(payload)
        .expect("a packet buffer holds its size class");
    packet
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> PacketConn for PacketStream<S> {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        // The relay polls receiving whenever it wakes: queued packets go out from here too.
        // A wrapper may have accepted the bytes but still need a later poll to flush them.
        if let Poll::Ready(Err(error)) = self.poll_send(cx) {
            return Poll::Ready(Err(error));
        }
        loop {
            if let Some(packet) = self.parse()? {
                return Poll::Ready(Ok(packet));
            }
            if self.closed {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            ready!(self.poll_fill(cx))?;
        }
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.out.len() - self.out_at >= BATCH
            && let Poll::Ready(Err(error)) = self.poll_send(cx)
        {
            return Poll::Ready(Err(error));
        }
        if self.out.len() - self.out_at < QUEUE_SOFT {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_send(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        if self.encoding == Encoding::PacketAddr {
            let Destination::Socket(address) = destination else {
                return Err(invalid("packetaddr: domain destination is not supported"));
            };
            let header = if ours_api::session::unmap(*address).is_ipv4() {
                7
            } else {
                19
            };
            if packet.len() + header > usize::from(u16::MAX) {
                return Err(invalid("packetaddr: packet too large"));
            }
        }
        if packet.len() > usize::from(u16::MAX)
            || self.out.len() - self.out_at + packet.len() > QUEUE_HARD
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.encode(&packet, destination)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a peer sends on a packet stream, truncated or garbled, is an error or wants more,
    /// whichever side reads it and in whichever encoding.
    #[test]
    fn hostile_packet_streams_are_errors() {
        let mut client = stream(Encoding::XudpClient, "1.1.1.1:53");
        client.encode(b"ab", &socket("1.1.1.1:53")).unwrap();
        client
            .encode(b"c", &Destination::Domain("example.com".into(), 53))
            .unwrap();
        let mut server = stream(Encoding::XudpServer, "1.1.1.1:53");
        server.session = Some(0);
        server
            .encode(b"reply", &socket("[2001:db8::1]:53"))
            .unwrap();
        let mut addressed = stream(Encoding::PacketAddr, "1.1.1.1:53");
        addressed
            .encode(b"reply", &socket("[2001:db8::1]:53"))
            .unwrap();
        let mut plain = stream(Encoding::Plain, "1.1.1.1:53");
        plain.encode(b"reply", &socket("1.1.1.1:53")).unwrap();
        let cases = [
            (Encoding::XudpServer, client.out),
            (Encoding::XudpClient, server.out),
            (Encoding::PacketAddr, addressed.out),
            (Encoding::Plain, plain.out),
        ];
        for (encoding, bytes) in cases {
            ours_testkit::hostile_inputs(&bytes, |bytes| {
                let mut reader = stream(encoding, "1.1.1.1:53");
                reader.input = bytes.to_vec();
                if matches!(reader.encoding, Encoding::XudpServer)
                    && !matches!(reader.peek_new_frame(), Ok(true))
                {
                    return;
                }
                while let Ok(Some(_)) = reader.parse() {}
            });
        }
    }

    #[test]
    fn an_ipv4_mapped_packet_address_reads_as_ipv4() {
        let data = [
            2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1, 0, 80,
        ];
        let expected = Destination::Socket(std::net::SocketAddr::from(([10, 0, 0, 1], 80)));
        assert_eq!(packet_address(&data).unwrap(), (expected, 19));
    }

    fn stream(encoding: Encoding, destination: &str) -> PacketStream {
        let conn = crate::conn::Conn::from(ours_api::Stream::Boxed(Box::new(tokio::io::empty())));
        PacketStream::new(
            VlessStream::server(conn, None, Vec::new()),
            encoding,
            Destination::Socket(destination.parse().unwrap()),
        )
    }

    fn socket(addr: &str) -> Destination {
        Destination::Socket(addr.parse().unwrap())
    }

    #[test]
    fn xudp_frames_as_sing_vmess() {
        let mut client = stream(Encoding::XudpClient, "1.1.1.1:53");
        client.encode(b"ab", &socket("1.1.1.1:53")).unwrap();
        client.encode(b"c", &socket("8.8.8.8:53")).unwrap();
        assert_eq!(
            client.out[..16],
            [
                0,
                12,
                0,
                0,
                STATUS_NEW,
                OPTION_DATA,
                NETWORK_UDP,
                0,
                53,
                1,
                1,
                1,
                1,
                1,
                0,
                2
            ]
        );
        assert_eq!(client.out[16..18], *b"ab");
        assert_eq!(client.out[18 + 4], STATUS_KEEP);

        let mut server = stream(Encoding::XudpServer, "0.0.0.0:0");
        server.input = std::mem::take(&mut client.out);
        assert!(server.peek_new_frame().unwrap());
        assert_eq!(server.destination, socket("1.1.1.1:53"));
        let (packet, to) = server.parse().unwrap().unwrap();
        assert_eq!((&packet[..], to), (&b"ab"[..], socket("1.1.1.1:53")));
        let (packet, to) = server.parse().unwrap().unwrap();
        assert_eq!((&packet[..], to), (&b"c"[..], socket("8.8.8.8:53")));

        server.encode(b"reply", &socket("8.8.8.8:53")).unwrap();
        client.input = std::mem::take(&mut server.out);
        let (packet, from) = client.parse().unwrap().unwrap();
        assert_eq!((&packet[..], from), (&b"reply"[..], socket("8.8.8.8:53")));
    }

    #[test]
    fn keepalive_before_first_xudp_session_is_skipped() {
        let mut server = stream(Encoding::XudpServer, "0.0.0.0:0");
        server
            .input
            .extend_from_slice(&[0, 4, 0, 0, STATUS_KEEP_ALIVE, 0]);
        let mut client = stream(Encoding::XudpClient, "1.1.1.1:53");
        client.encode(b"a", &socket("1.1.1.1:53")).unwrap();
        server.input.extend_from_slice(&client.out);
        assert!(server.peek_new_frame().unwrap());
        assert!(server.session.is_none());
        assert!(server.peek_new_frame().unwrap());
        let (packet, destination) = server.parse().unwrap().unwrap();
        assert_eq!(
            (&packet[..], destination),
            (&b"a"[..], socket("1.1.1.1:53"))
        );
    }

    #[test]
    fn plain_packets_go_after_their_length() {
        let mut client = stream(Encoding::Plain, "1.1.1.1:53");
        client.encode(b"abc", &socket("1.1.1.1:53")).unwrap();
        assert_eq!(client.out, [0, 3, b'a', b'b', b'c']);
        client.input = std::mem::take(&mut client.out);
        let (packet, from) = client.parse().unwrap().unwrap();
        assert_eq!((&packet[..], from), (&b"abc"[..], socket("1.1.1.1:53")));
        assert!(client.parse().unwrap().is_none());
    }

    #[test]
    fn packetaddr_wire_format_and_fragmentation() {
        let mut conn = stream(Encoding::PacketAddr, "127.0.0.1:1");
        let address = socket("1.2.3.4:53");
        conn.encode(b"abc", &address).unwrap();
        assert_eq!(conn.out, [0, 10, 1, 1, 2, 3, 4, 0, 53, b'a', b'b', b'c']);
        for byte in std::mem::take(&mut conn.out) {
            conn.input.push(byte);
            if conn.input.len() < 12 {
                assert!(conn.parse().unwrap().is_none());
            }
        }
        let (packet, destination) = conn.parse().unwrap().unwrap();
        assert_eq!((&packet[..], destination), (&b"abc"[..], address));
        conn.input.clear();
        conn.input_at = 0;
        conn.encode(b"v6", &socket("[2001:db8::1]:443")).unwrap();
        conn.input = std::mem::take(&mut conn.out);
        let (packet, destination) = conn.parse().unwrap().unwrap();
        assert_eq!(
            (&packet[..], destination),
            (&b"v6"[..], socket("[2001:db8::1]:443"))
        );
    }
}
