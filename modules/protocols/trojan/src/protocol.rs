//! The wire format: the password's key, the request header, and the destination framing that
//! UDP packets and their replies share (`transport/trojan/protocol.go` in sing-box 1.14.4).
//!
//! Everything is big endian. A header is a line: the 56 bytes of the key, a CRLF, the command,
//! the destination, a CRLF. A packet inside a `UDP` connection is a destination, a two-byte
//! length, a CRLF and that many bytes of payload.

use std::fmt;
use std::io;

use ours_api::Destination;
use ours_wire::addr::{Error, Variant};
use sha2::{Digest, Sha224};

/// The key's length: SHA-224's digest, written as hex.
pub const KEY_LENGTH: usize = 56;

pub const COMMAND_TCP: u8 = 1;
pub const COMMAND_UDP: u8 = 3;

/// A multiplexed connection, which sing-box accepts and hands to its mux; this crate refuses
/// it, as it does the transports and multiplex settings that would open one.
pub const COMMAND_MUX: u8 = 0x7f;

pub const CRLF: [u8; 2] = *b"\r\n";

/// The most a packet can carry: its length is a `uint16`.
pub const MAX_PACKET: usize = u16::MAX as usize;

/// What a destination that cannot be one is to Trojan.
pub fn address_error(error: Error) -> String {
    match error {
        Error::UnknownType(family) => format!("unknown address family: {family}"),
        Error::EmptyDomain => "empty destination domain".to_string(),
        Error::DomainNotUtf8 => "destination domain is not UTF-8".to_string(),
        Error::DomainTooLong => unreachable!("reading does not refuse a length"),
    }
}

fn write_error(destination: &Destination) -> String {
    match destination {
        Destination::Domain(domain, _) => format!("domain too long: {domain}"),
        Destination::Socket(_) => unreachable!("only a domain can be too long"),
    }
}

/// The password's key: its SHA-224, in lowercase hex, which is what goes on the wire.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key([u8; KEY_LENGTH]);

impl Key {
    pub fn as_bytes(&self) -> &[u8; KEY_LENGTH] {
        &self.0
    }

    pub fn from_bytes(bytes: [u8; KEY_LENGTH]) -> Key {
        Key(bytes)
    }
}

impl fmt::Debug for Key {
    /// The key authorises a user; it never goes into a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

/// The key of a password: the SHA-224 digest written as lowercase hex, 56 bytes.
pub fn key(password: &str) -> Key {
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; KEY_LENGTH];
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (index, byte) in digest.iter().enumerate() {
        out[index * 2] = HEX[usize::from(byte >> 4)];
        out[index * 2 + 1] = HEX[usize::from(byte & 0x0f)];
    }
    Key(out)
}

/// A request: what a client sends first, and what a server reads before any data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub key: Key,
    pub command: u8,
    pub destination: Destination,
}

impl Request {
    /// The whole header, ready to send.
    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(KEY_LENGTH + self.destination.written_len(Variant::SING) + 5);
        out.extend_from_slice(&self.key.0);
        out.extend_from_slice(&CRLF);
        out.push(self.command);
        self.destination
            .write(Variant::SING, &mut out)
            .expect("an address already written once fits");
        out.extend_from_slice(&CRLF);
        out
    }
}

/// Read a request out of `data`: `None` while it does not hold a whole one, and the size it took
/// once it does. `max` bounds what the caller is willing to buffer.
pub fn read_request(data: &[u8]) -> Result<Option<(Request, usize)>, String> {
    if data.len() < KEY_LENGTH + 2 {
        return Ok(None);
    }
    let mut key = [0u8; KEY_LENGTH];
    key.copy_from_slice(&data[..KEY_LENGTH]);
    if data[KEY_LENGTH..KEY_LENGTH + 2] != CRLF {
        return Err("invalid request: missing CRLF after the key".to_string());
    }
    let Some(&command) = data.get(KEY_LENGTH + 2) else {
        return Ok(None);
    };
    let rest = &data[KEY_LENGTH + 3..];
    let Some((destination, used)) =
        Destination::read(Variant::SING, rest).map_err(address_error)?
    else {
        return Ok(None);
    };
    let end = KEY_LENGTH + 3 + used;
    let Some(crlf) = data.get(end..end + 2) else {
        return Ok(None);
    };
    if crlf != CRLF {
        return Err("invalid request: missing CRLF after the destination".to_string());
    }
    Ok(Some((
        Request {
            key: Key(key),
            command,
            destination,
        },
        end + 2,
    )))
}

/// One packet inside a `UDP` connection: where it goes, and its payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub destination: Destination,
    pub payload: Vec<u8>,
}

impl Packet {
    /// The packet as it goes on the wire: destination, length, CRLF, payload.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let length = u16::try_from(self.payload.len())
            .map_err(|_| format!("packet too long: {}", self.payload.len()))?;
        let mut out = Vec::with_capacity(
            self.destination.written_len(Variant::SING) + 4 + self.payload.len(),
        );
        self.destination
            .write(Variant::SING, &mut out)
            .map_err(|_| write_error(&self.destination))?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&CRLF);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }
}

/// Read a packet out of the front of `data`; `None` while it is incomplete, and the size it took
/// once it is whole.
pub fn read_packet(data: &[u8]) -> Result<Option<(Packet, usize)>, String> {
    let Some((destination, used)) =
        Destination::read(Variant::SING, data).map_err(address_error)?
    else {
        return Ok(None);
    };
    let Some(length) = data.get(used..used + 2) else {
        return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
    let Some(crlf) = data.get(used + 2..used + 4) else {
        return Ok(None);
    };
    if crlf != CRLF {
        return Err("invalid packet: missing CRLF after the length".to_string());
    }
    let start = used + 4;
    let Some(payload) = data.get(start..start + length) else {
        return Ok(None);
    };
    Ok(Some((
        Packet {
            destination,
            payload: payload.to_vec(),
        },
        start + length,
    )))
}

/// The error for input that is not Trojan at all.
pub fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn an_ipv4_mapped_address_reads_as_ipv4() {
        let data = [
            0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1, 0, 80,
        ];
        let expected = Destination::Socket(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), 80)));
        assert_eq!(
            Destination::read(Variant::SING, &data).unwrap(),
            Some((expected, 19))
        );
    }

    #[test]
    fn a_key_is_the_sha224_of_the_password_in_hex() {
        assert_eq!(
            key("password").as_bytes(),
            b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
        assert_eq!(
            key("").as_bytes(),
            b"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
        assert_eq!(
            key("8JCsPssfgS8tiRwiMlhARg==").as_bytes(),
            b"a9ef569854b55b5a3c21fd087285fc00e9c1aa3b49d03b2df43868f3"
        );
        assert_eq!(key("password").as_bytes().len(), KEY_LENGTH);
    }

    #[test]
    fn the_key_does_not_print() {
        assert_eq!(format!("{:?}", key("secret")), "Key(..)");
    }

    #[test]
    fn destinations_round_trip_through_every_family() {
        let destinations = [
            Destination::Socket(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 443))),
            Destination::Socket(SocketAddr::from((Ipv6Addr::LOCALHOST, 65535))),
            Destination::Domain("example.com".into(), 80),
            Destination::Domain("a".into(), 1),
        ];
        for destination in destinations {
            let mut bytes = Vec::new();
            destination.write(Variant::SING, &mut bytes).unwrap();
            assert_eq!(bytes.len(), destination.written_len(Variant::SING));
            let (read, used) = Destination::read(Variant::SING, &bytes).unwrap().unwrap();
            assert_eq!(read, destination);
            assert_eq!(used, bytes.len());
        }
    }

    #[test]
    fn a_destination_split_anywhere_reads_as_incomplete() {
        let mut bytes = Vec::new();
        Destination::Domain("example.com".into(), 443)
            .write(Variant::SING, &mut bytes)
            .unwrap();
        for split in 0..bytes.len() {
            assert_eq!(
                Destination::read(Variant::SING, &bytes[..split]).unwrap(),
                None,
                "{split}"
            );
        }
    }

    #[test]
    fn an_unknown_family_is_refused() {
        let error =
            address_error(Destination::read(Variant::SING, &[0x02, 0, 0, 0, 0, 0, 0]).unwrap_err());
        assert!(error.contains("unknown address family"), "{error}");
    }

    #[test]
    fn a_request_round_trips_and_splits_are_incomplete() {
        let request = Request {
            key: key("password"),
            command: COMMAND_TCP,
            destination: Destination::Domain("example.com".into(), 443),
        };
        let bytes = request.encode();
        for split in 0..bytes.len() {
            assert_eq!(read_request(&bytes[..split]).unwrap(), None, "{split}");
        }
        let (read, used) = read_request(&bytes).unwrap().unwrap();
        assert_eq!(read, request);
        assert_eq!(used, bytes.len());
    }

    #[test]
    fn a_request_without_its_crlf_is_refused() {
        let mut bytes = key("password").as_bytes().to_vec();
        bytes.extend_from_slice(b"XX");
        bytes.push(COMMAND_TCP);
        assert!(read_request(&bytes).unwrap_err().contains("after the key"));

        let request = Request {
            key: key("password"),
            command: COMMAND_UDP,
            destination: Destination::Socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 53))),
        };
        let mut bytes = request.encode();
        let end = bytes.len();
        bytes[end - 1] = b'X';
        assert!(
            read_request(&bytes)
                .unwrap_err()
                .contains("after the destination")
        );
    }

    #[test]
    fn udp_packets_round_trip() {
        for payload in [Vec::new(), b"hello".to_vec(), vec![7u8; 9000]] {
            let packet = Packet {
                destination: Destination::Domain("dns.example".into(), 53),
                payload,
            };
            let bytes = packet.encode().unwrap();
            for split in 0..bytes.len() {
                assert_eq!(read_packet(&bytes[..split]).unwrap(), None, "{split}");
            }
            let (read, used) = read_packet(&bytes).unwrap().unwrap();
            assert_eq!(read, packet);
            assert_eq!(used, bytes.len());
        }
    }

    #[test]
    fn an_oversize_packet_is_refused() {
        let packet = Packet {
            destination: Destination::Socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 53))),
            payload: vec![0; MAX_PACKET + 1],
        };
        assert!(packet.encode().unwrap_err().contains("packet too long"));
    }
}
