//! The framing sing-box puts in front of a multiplexed connection and of each stream: the
//! codec is `ours_wire::sing_mux`; here a stream's request names a [`Destination`], and the
//! requests and responses are read from and written to the stream.

use std::io;

use ours_api::Destination;
use ours_wire::addr::{self, Variant};
use ours_wire::sing_mux::{self, Response, ResponseReader, STATUS_SUCCESS};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// What a client sends at the start of a stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamRequest {
    pub udp: bool,
    /// The destination is carried in each packet rather than in the request.
    pub packet_addr: bool,
    pub destination: Destination,
}

impl StreamRequest {
    pub fn tcp(destination: Destination) -> StreamRequest {
        StreamRequest {
            udp: false,
            packet_addr: false,
            destination,
        }
    }

    pub fn udp(destination: Destination) -> StreamRequest {
        StreamRequest {
            udp: true,
            packet_addr: false,
            destination,
        }
    }

    /// The request bytes; a domain longer than the one-byte length can carry is refused rather
    /// than written with a length byte that does not match the bytes after it.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let destination = self.destination.address();
        let mut out = Vec::with_capacity(3 + Variant::SING_MUX.written_len(&destination));
        let request = sing_mux::StreamRequest {
            udp: self.udp,
            packet_addr: self.packet_addr,
            destination,
        };
        request.encode(&mut out).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "multiplex: domain too long")
        })?;
        Ok(out)
    }
}

/// Reads the flags and destination a stream begins with: the flags, the family, a domain's
/// length, then the rest, so an unknown family is refused before anything after it is read.
pub async fn read_stream_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<StreamRequest> {
    let mut head = [0u8; 2 + 1 + 1 + addr::MAX_DOMAIN + 2];
    reader.read_exact(&mut head[..2]).await?;
    reader.read_exact(&mut head[2..3]).await?;
    let mut start = 3;
    if head[2] == addr::DOMAIN {
        reader.read_exact(&mut head[3..4]).await?;
        start = 4;
    }
    let size = 2 + Variant::SING_MUX
        .size(&head[2..start])
        .map_err(request_error)?
        .expect("the type and a domain's length tell the size");
    reader.read_exact(&mut head[start..size]).await?;
    let (request, _) = sing_mux::StreamRequest::decode(&head[..size])
        .map_err(request_error)?
        .expect("the whole request was read");
    Ok(StreamRequest {
        udp: request.udp,
        packet_addr: request.packet_addr,
        destination: Destination::from(request.destination),
    })
}

/// Writes the successful response a server starts a stream's data with.
pub async fn write_success<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    writer.write_all(&[STATUS_SUCCESS]).await
}

/// Writes the failing response a server answers a stream with.
pub async fn write_error<W: AsyncWrite + Unpin>(writer: &mut W, message: &str) -> io::Result<()> {
    let mut out = Vec::with_capacity(1 + 10 + message.len());
    sing_mux::put_error(&mut out, message.as_bytes());
    writer.write_all(&out).await?;
    writer.flush().await
}

/// Reads the response a server starts a stream's data with; an error response becomes an error.
pub async fn read_response<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<()> {
    let mut head = ResponseReader::default();
    let len = loop {
        match head.push(reader.read_u8().await?) {
            Ok(None) => {}
            Ok(Some(Response::Success)) => return Ok(()),
            Ok(Some(Response::Error(len))) => break len,
            Err(error) => return Err(invalid(format!("multiplex response: {error}"))),
        }
    };
    let mut message = vec![0; len];
    reader.read_exact(&mut message).await?;
    Err(io::Error::new(
        io::ErrorKind::ConnectionAborted,
        format!("remote error: {}", String::from_utf8_lossy(&message)),
    ))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn request_error(error: addr::Error) -> io::Error {
    match error {
        addr::Error::UnknownType(0xff) => invalid("multiplex request: empty destination"),
        addr::Error::UnknownType(other) => {
            invalid(format!("multiplex request: unknown address family {other}"))
        }
        addr::Error::DomainNotUtf8 => invalid("multiplex request: domain is not UTF-8"),
        error => invalid(format!("multiplex request: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_wire::sing_mux::{PROTOCOL_H2MUX, PROTOCOL_SMUX, PROTOCOL_YAMUX, Request};

    #[tokio::test]
    async fn an_ipv4_mapped_address_reads_as_ipv4() {
        let data = [
            0, 0, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1, 0, 80,
        ];
        let expected = Destination::Socket(std::net::SocketAddr::from(([10, 0, 0, 1], 80)));
        let request = read_stream_request(&mut &data[..]).await.unwrap();
        assert_eq!(request.destination, expected);
    }

    const SP: [u8; 26] = *b"\x00\x03\x03\x14sp.mux.sing-box.arpa\x01\xbc";

    #[test]
    fn request_bytes_match_sing_mux() {
        let smux = Request::unpadded(PROTOCOL_SMUX);
        assert_eq!(smux.encode(b""), [0x00, 0x00]);
        assert_eq!(
            Request::unpadded(PROTOCOL_YAMUX).encode(b"ab"),
            [0x00, 0x01, b'a', b'b']
        );

        let padded = Request {
            version: 1,
            protocol: PROTOCOL_SMUX,
            padding: true,
            padding_len: 0x0102,
        };
        let encoded = padded.encode(b"x");
        assert_eq!(&encoded[..5], &[0x01, 0x00, 0x01, 0x01, 0x02]);
        assert_eq!(encoded.len(), 5 + 0x0102 + 1);
        assert_eq!(Request::decode(&encoded).unwrap(), (padded, 5));

        let unpadded_v1 = Request {
            version: 1,
            protocol: PROTOCOL_H2MUX,
            padding: false,
            padding_len: 0,
        };
        assert_eq!(unpadded_v1.encode(b""), [0x01, 0x02, 0x00]);
        assert_eq!(Request::decode(&[0x01, 0x02, 0x00]).unwrap().0, unpadded_v1);

        assert!(Request::decode(&[0x02, 0x00]).is_err());
    }

    #[test]
    fn stream_request_bytes_match_sing_mux() {
        let ipv4: std::net::SocketAddr = "1.2.3.4:80".parse().unwrap();
        assert_eq!(
            StreamRequest::tcp(ipv4.into()).encode().unwrap(),
            [0x00, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x50]
        );
        let domain = Destination::Domain("example.com".into(), 443);
        let mut expected = vec![0x00, 0x01];
        expected.extend_from_slice(&[0x03, 11]);
        expected.extend_from_slice(b"example.com");
        expected.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(StreamRequest::udp(domain).encode().unwrap(), expected);

        // A given destination is kept even in packet-address mode; sing-box substitutes its own
        // only for one that is not valid.
        let packet = StreamRequest {
            udp: true,
            packet_addr: true,
            destination: Destination::Domain("x".into(), 1),
        };
        assert_eq!(
            packet.encode().unwrap(),
            [0x00, 0x03, 0x03, 1, b'x', 0x00, 0x01]
        );
        let empty = StreamRequest {
            udp: true,
            packet_addr: true,
            destination: Destination::Domain("".into(), 0),
        };
        assert_eq!(empty.encode().unwrap(), SP);
    }

    #[tokio::test]
    async fn stream_request_round_trips() {
        for destination in [
            Destination::Socket("1.2.3.4:80".parse().unwrap()),
            Destination::Socket("[2001:db8::1]:53".parse().unwrap()),
            Destination::Domain("example.com".into(), 443),
        ] {
            let request = StreamRequest::udp(destination.clone());
            let bytes = request.encode().unwrap();
            let decoded = read_stream_request(&mut bytes.as_slice()).await.unwrap();
            assert_eq!(decoded.destination, destination);
            assert!(decoded.udp);
            assert!(!decoded.packet_addr);
        }
    }

    #[tokio::test]
    async fn response_round_trips_and_reports_remote_error() {
        let mut ok = Vec::new();
        write_success(&mut ok).await.unwrap();
        assert_eq!(ok, [0]);
        read_response(&mut ok.as_slice()).await.unwrap();

        let mut failed = Vec::new();
        write_error(&mut failed, "no route").await.unwrap();
        assert_eq!(failed[0], 1);
        assert_eq!(failed[1], 8);
        let error = read_response(&mut failed.as_slice()).await.unwrap_err();
        assert!(error.to_string().contains("no route"), "{error}");
    }

    #[tokio::test]
    async fn the_empty_family_and_an_unknown_one_are_told_apart() {
        let message = |error: io::Error| error.to_string();
        assert_eq!(
            message(
                read_stream_request(&mut &[0, 0, 0xffu8][..])
                    .await
                    .unwrap_err()
            ),
            "multiplex request: empty destination"
        );
        assert_eq!(
            message(
                read_stream_request(&mut &[0, 0, 0x09u8][..])
                    .await
                    .unwrap_err()
            ),
            "multiplex request: unknown address family 9"
        );
    }
}
