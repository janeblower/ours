//! UDP-over-TCP v1/v2 framing (sing's `common/uot`) for the protocols that carry packets in a
//! stream to one of its two magic destinations.
use std::io;
use std::ops::Range;

use ours_api::stream::{Framed, PacketCodec};
use ours_api::{Destination, Stream};
use ours_wire::addr::Variant;
use tokio::io::AsyncReadExt;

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

/// Packets over a UoT stream.
pub type PacketStream = Framed<Stream, Codec>;

/// A client's flow, whose packets each carry their address.
pub fn client(stream: Stream) -> PacketStream {
    Framed::new(stream, Codec { fixed: None }, Vec::new())
}

/// A server's flow, after reading the v2 request that comes first.
pub async fn server(mut stream: Stream, version: u8) -> io::Result<PacketStream> {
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
    Ok(Framed::new(stream, Codec { fixed }, Vec::new()))
}

pub struct Codec {
    /// The one destination of a connected v2 stream, whose packets carry no address.
    fixed: Option<Destination>,
}

impl PacketCodec for Codec {
    fn parse(&self, input: &[u8]) -> io::Result<Option<(Range<usize>, Destination, usize)>> {
        let Some(&family) = input.first() else {
            return Ok(None);
        };
        let address = if let Some(destination) = &self.fixed {
            Some((destination.clone(), 0))
        } else {
            let mut header = input[..input.len().min(259)].to_vec();
            header[0] = match family {
                0 => 1,
                1 => 4,
                2 => 3,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "uot: invalid address family",
                    ));
                }
            };
            Destination::read(Variant::SING, &header)?
        };
        let Some((destination, used)) = address else {
            return Ok(None);
        };
        let Some(length) = input.get(used..used + 2) else {
            return Ok(None);
        };
        let size = usize::from(u16::from_be_bytes([length[0], length[1]]));
        let start = used + 2;
        Ok((input.len() >= start + size).then_some((
            start..start + size,
            destination,
            start + size,
        )))
    }

    fn encode(&mut self, packet: &[u8], to: &Destination, out: &mut Vec<u8>) -> io::Result<()> {
        let length = u16::try_from(packet.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "uot: packet too large"))?;
        if self.fixed.is_none() {
            let mut address = Vec::new();
            to.write(Variant::SING, &mut address)?;
            address[0] = match address[0] {
                1 => 0,
                4 => 1,
                3 => 2,
                _ => unreachable!(),
            };
            out.extend_from_slice(&address);
        }
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(packet);
        Ok(())
    }
}
