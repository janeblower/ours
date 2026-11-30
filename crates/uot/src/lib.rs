//! UDP-over-TCP v1/v2 framing (sing's `common/uot`) for the protocols that carry packets in a
//! stream to one of its two magic destinations.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ours_api::{Destination, PacketConn, Stream};
use ours_bufpool::{Buf, packet_buf};
use ours_wire::addr::Variant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

pub const MAGIC_V1: &str = "sp.udp-over-tcp.arpa";
pub const MAGIC_V2: &str = "sp.v2.udp-over-tcp.arpa";

/// The UoT version a stream to `destination` asks for, if it is one of the magic names.
pub fn version_of(destination: &Destination) -> Option<u8> {
    match destination {
        Destination::Domain(name, _) if name.as_ref() == MAGIC_V1 => Some(1),
        Destination::Domain(name, _) if name.as_ref() == MAGIC_V2 => Some(2),
        _ => None,
    }
}

/// The v2 request a client writes after reaching the magic destination: packets each carry
/// their address (`connect` false) and `destination` is the first of them.
pub fn request(destination: &Destination) -> io::Result<Vec<u8>> {
    let mut request = vec![0];
    destination.write(Variant::SING, &mut request)?;
    Ok(request)
}

pub struct PacketStream {
    stream: Stream,
    input: Vec<u8>,
    output: Vec<u8>,
    written: usize,
    fixed: Option<Destination>,
    first: Option<(Buf, Destination)>,
}

impl PacketStream {
    pub fn new(stream: Stream) -> Self {
        Self {
            stream,
            input: Vec::new(),
            output: Vec::new(),
            written: 0,
            fixed: None,
            first: None,
        }
    }

    pub async fn server(mut stream: Stream, version: u8) -> io::Result<Self> {
        let mut fixed = None;
        if version == 2 {
            let connect = stream.read_u8().await?;
            if connect > 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "uot: invalid connect flag",
                ));
            }
            let mut header = Vec::new();
            let destination = loop {
                header.push(stream.read_u8().await?);
                if let Some((destination, _)) = Destination::read(Variant::SING, &header)? {
                    break destination;
                }
            };
            if connect == 1 {
                fixed = Some(destination);
            }
        }
        let mut conn = Self::new(stream);
        conn.fixed = fixed;
        Ok(conn)
    }

    pub async fn first_destination(&mut self) -> io::Result<Destination> {
        let (data, destination) = std::future::poll_fn(|cx| self.poll_recv(cx)).await?;
        self.first = Some((data, destination.clone()));
        Ok(destination)
    }

    fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.output.len() {
            let n =
                ready!(Pin::new(&mut self.stream).poll_write(cx, &self.output[self.written..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += n;
        }
        self.output.clear();
        self.written = 0;
        Pin::new(&mut self.stream).poll_flush(cx)
    }
}

impl PacketConn for PacketStream {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        if let Some(packet) = self.first.take() {
            return Poll::Ready(Ok(packet));
        }
        if let Poll::Ready(Err(err)) = self.flush(cx) {
            return Poll::Ready(Err(err));
        }
        loop {
            if let Some(&family) = self.input.first() {
                let address = if let Some(destination) = &self.fixed {
                    Some((destination.clone(), 0))
                } else {
                    let mut header = self.input[..self.input.len().min(259)].to_vec();
                    header[0] = match family {
                        0 => 1,
                        1 => 4,
                        2 => 3,
                        _ => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "uot: invalid address family",
                            )));
                        }
                    };
                    Destination::read(Variant::SING, &header)?
                };
                if let Some((destination, used)) = address
                    && let Some(length) = self.input.get(used..used + 2)
                {
                    let size = usize::from(u16::from_be_bytes([length[0], length[1]]));
                    if self.input.len() >= used + 2 + size {
                        let mut packet = packet_buf(size);
                        packet
                            .extend_from_slice(&self.input[used + 2..used + 2 + size])
                            .expect("packet buffer fits");
                        self.input.drain(..used + 2 + size);
                        return Poll::Ready(Ok((packet, destination)));
                    }
                }
            }
            let mut bytes = [0; 8192];
            let mut read = ReadBuf::new(&mut bytes);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.input.extend_from_slice(read.filled());
        }
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.output.len().saturating_sub(self.written) >= 256 * 1024 {
            self.flush(cx)
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        let length = u16::try_from(packet.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "uot: packet too large"))?;
        if self.output.len().saturating_sub(self.written) + packet.len() > 1024 * 1024 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.fixed.is_none() {
            let mut address = Vec::new();
            destination.write(Variant::SING, &mut address)?;
            address[0] = match address[0] {
                1 => 0,
                4 => 1,
                3 => 2,
                _ => unreachable!(),
            };
            self.output.extend_from_slice(&address);
        }
        self.output.extend_from_slice(&length.to_be_bytes());
        self.output.extend_from_slice(&packet);
        Ok(())
    }
}
