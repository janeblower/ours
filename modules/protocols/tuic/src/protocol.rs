//! What goes on the wire (`sing-quic/tuic`, protocol version 5): commands, addresses and UDP
//! messages, and putting fragmented messages back together.

use std::borrow::Cow;
use std::io;
use std::time::Instant;

use ours_api::Destination;
use ours_wire::addr::{Error, Variant};
use ours_wire::frag::{self, Fragment};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const VERSION: u8 = 5;
pub const AUTHENTICATE: u8 = 0;
pub const CONNECT: u8 = 1;
pub const PACKET: u8 = 2;
pub const DISSOCIATE: u8 = 3;
pub const HEARTBEAT: u8 = 4;

/// Version, command, UUID and token.
pub const AUTHENTICATE_LEN: usize = 2 + 16 + 32;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// gofrs `uuid.FromString`, as sing-quic takes a user's `uuid`.
pub fn parse_uuid(text: &str) -> Result<[u8; 16], String> {
    ours_wire::uuid::parse(text).ok_or_else(|| format!("invalid uuid: {text}"))
}

/// The keying material a client proves itself with: the TLS exporter under the UUID as label
/// and the password as context.
pub fn token(
    connection: &ours_quic::Connection,
    uuid: &[u8; 16],
    password: &str,
) -> io::Result<[u8; 32]> {
    let mut token = [0; 32];
    connection
        .export_keying_material(&mut token, uuid, password.as_bytes())
        .map_err(|_| io::Error::other("export keying material"))?;
    Ok(token)
}

pub fn authenticate(uuid: &[u8; 16], token: &[u8; 32]) -> Vec<u8> {
    let mut request = Vec::with_capacity(AUTHENTICATE_LEN);
    request.extend_from_slice(&[VERSION, AUTHENTICATE]);
    request.extend_from_slice(uuid);
    request.extend_from_slice(token);
    request
}

pub fn dissociate(session: u16) -> Vec<u8> {
    let [high, low] = session.to_be_bytes();
    vec![VERSION, DISSOCIATE, high, low]
}

pub fn connect(destination: &Destination) -> io::Result<Vec<u8>> {
    let mut request = vec![VERSION, CONNECT];
    destination
        .write(Variant::TUIC, &mut request)
        .map_err(address_error)?;
    Ok(request)
}

/// What an address that cannot be one is to TUIC.
pub fn address_error(error: Error) -> io::Error {
    match error {
        Error::UnknownType(family) => invalid(&format!("unknown address family: {family}")),
        Error::DomainTooLong => io::Error::new(io::ErrorKind::InvalidInput, "fqdn too long"),
        Error::EmptyDomain | Error::DomainNotUtf8 => invalid("fqdn is not UTF-8"),
    }
}

/// A UDP packet or a fragment of one. Only the first fragment carries the destination.
#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub session: u16,
    pub packet: u16,
    pub fragments: u8,
    pub fragment: u8,
    pub destination: Option<Destination>,
    pub data: Vec<u8>,
}

impl Message {
    /// Version and command, session, packet, fragment count and index, length and address.
    fn header_size(&self) -> usize {
        10 + Destination::written_len_optional(self.destination.as_ref(), Variant::TUIC)
    }

    /// The message with its version and command.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let length = u16::try_from(self.data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "packet too large"))?;
        let mut bytes = Vec::with_capacity(self.header_size() + self.data.len());
        bytes.extend_from_slice(&[VERSION, PACKET]);
        bytes.extend_from_slice(&self.session.to_be_bytes());
        bytes.extend_from_slice(&self.packet.to_be_bytes());
        bytes.push(self.fragments);
        bytes.push(self.fragment);
        bytes.extend_from_slice(&length.to_be_bytes());
        Destination::write_optional(self.destination.as_ref(), Variant::TUIC, &mut bytes)
            .map_err(address_error)?;
        bytes.extend_from_slice(&self.data);
        Ok(bytes)
    }

    /// A datagram's message past its version and command: the length must be what is left.
    pub fn decode(bytes: &[u8]) -> io::Result<Message> {
        let header = bytes
            .get(..8)
            .ok_or_else(|| invalid("truncated UDP message"))?;
        let (destination, used) = Destination::read_optional(Variant::TUIC, &bytes[8..])
            .map_err(address_error)?
            .ok_or_else(|| invalid("truncated address"))?;
        let data = &bytes[8 + used..];
        if data.len() != usize::from(u16::from_be_bytes([header[6], header[7]])) {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(Message {
            session: u16::from_be_bytes([header[0], header[1]]),
            packet: u16::from_be_bytes([header[2], header[3]]),
            fragments: header[4],
            fragment: header[5],
            destination,
            data: data.to_vec(),
        })
    }

    /// A stream's message past its version and command.
    pub async fn read<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Message> {
        let mut header = [0; 8];
        stream.read_exact(&mut header).await?;
        let destination =
            Destination::read_optional_from(Variant::TUIC, stream, address_error).await?;
        let mut data = vec![0; usize::from(u16::from_be_bytes([header[6], header[7]]))];
        stream.read_exact(&mut data).await?;
        Ok(Message {
            session: u16::from_be_bytes([header[0], header[1]]),
            packet: u16::from_be_bytes([header[2], header[3]]),
            fragments: header[4],
            fragment: header[5],
            destination,
            data,
        })
    }

    /// This message as messages of at most `limit` bytes each (`fragUDPMessage`): itself when
    /// it fits or when no data fits beside the header.
    pub fn split(self, limit: usize) -> Vec<Message> {
        if let Some(fragments) = self.fragments(limit) {
            return fragments.collect();
        }
        vec![self]
    }

    /// Borrows an intact message and builds fragments only as the sender needs them.
    pub(crate) fn datagrams(&self, limit: usize) -> impl Iterator<Item = Cow<'_, Self>> {
        let fragments = self.fragments(limit);
        let whole = fragments.is_none().then_some(self);
        whole
            .into_iter()
            .map(Cow::Borrowed)
            .chain(fragments.into_iter().flatten().map(Cow::Owned))
    }

    fn fragments(&self, limit: usize) -> Option<impl Iterator<Item = Self> + '_> {
        let pieces = frag::pieces(&self.data, self.header_size(), limit)?;
        Some(pieces.enumerate().map(move |(at, piece)| Message {
            session: self.session,
            packet: self.packet,
            fragments: piece.count,
            fragment: piece.index,
            destination: if at == 0 {
                self.destination.clone()
            } else {
                None
            },
            data: piece.data.to_vec(),
        }))
    }
}

/// Puts fragments back together, by session and packet. A packet whose fragments stop
/// arriving is forgotten.
pub struct Defragger(frag::Defragger<(u16, u16), Option<Destination>>);

impl Default for Defragger {
    fn default() -> Self {
        Defragger(frag::Defragger::new(frag::TUIC))
    }
}

impl Defragger {
    /// The packet `message` completes, if it does.
    pub fn feed(&mut self, message: Message) -> Option<Message> {
        if message.fragments <= 1 {
            return Some(message);
        }
        let (session, packet) = (message.session, message.packet);
        let (destination, data) = self.0.feed(
            Instant::now(),
            (session, packet),
            Fragment {
                index: message.fragment,
                count: message.fragments,
                meta: message.destination,
                data: message.data,
            },
        )?;
        Some(Message {
            session,
            packet,
            fragments: 1,
            fragment: 0,
            destination,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    /// What a peer sends after the handshake: a truncated or garbled packet, address or stream
    /// message is an error, not a panic.
    #[test]
    fn hostile_packets_and_addresses_are_errors() {
        let message = Message {
            session: 7,
            packet: 3,
            fragments: 3,
            fragment: 1,
            destination: Some(Destination::Domain("example.com".into(), 53)),
            data: b"payload".to_vec(),
        };
        let encoded = message.encode().unwrap();
        let mut defragger = Defragger::default();
        ours_testkit::hostile_inputs(&encoded[2..], |bytes| {
            if let Ok(message) = Message::decode(bytes) {
                defragger.feed(message);
            }
            let _ = block_on(Message::read(&mut &bytes[..]));
        });
        for destination in [
            Destination::Socket("[2001:db8::1]:443".parse().unwrap()),
            Destination::Domain("example.com".into(), 80),
        ] {
            let mut bytes = Vec::new();
            destination.write(Variant::TUIC, &mut bytes).unwrap();
            ours_testkit::hostile_inputs(&bytes, |bytes| {
                let _ = Destination::read_optional(Variant::TUIC, bytes);
                let _ = block_on(Destination::read_optional_from(
                    Variant::TUIC,
                    &mut &bytes[..],
                    address_error,
                ));
            });
        }
    }

    #[test]
    fn uuids_parse_in_every_form() {
        let uuid = parse_uuid("a3482e88-686a-4a58-8126-99c9df64b7bf").unwrap();
        assert_eq!(uuid[..4], [0xa3, 0x48, 0x2e, 0x88]);
        assert_eq!(
            parse_uuid("{a3482e88-686a-4a58-8126-99c9df64b7bf}").unwrap(),
            uuid
        );
        assert_eq!(
            parse_uuid("urn:uuid:a3482e88-686a-4a58-8126-99c9df64b7bf").unwrap(),
            uuid
        );
        assert_eq!(
            parse_uuid("a3482e88686a4a58812699c9df64b7bf").unwrap(),
            uuid
        );
        assert!(parse_uuid("a3482e88-686a-4a58-8126-99c9df64b7b").is_err());
        assert!(parse_uuid("g3482e88686a4a58812699c9df64b7bf").is_err());
    }

    #[tokio::test]
    async fn a_malformed_address_is_worded_as_tuic_words_it() {
        let read = |bytes: &'static [u8]| async move {
            Destination::read_optional_from(Variant::TUIC, &mut &bytes[..], address_error)
                .await
                .unwrap_err()
                .to_string()
        };
        const FQDN: u8 = ours_wire::addr::Layout::TUIC.domain;
        assert_eq!(read(&[9]).await, "unknown address family: 9");
        assert_eq!(read(&[FQDN, 1, 0xff, 0, 80]).await, "fqdn is not UTF-8");
        let long = Destination::Domain("a".repeat(256).into(), 1);
        let error = address_error(long.write(Variant::TUIC, &mut Vec::new()).unwrap_err());
        assert_eq!(
            (error.kind(), error.to_string().as_str()),
            (io::ErrorKind::InvalidInput, "fqdn too long")
        );
        let named_address = [FQDN, 7, b'1', b'.', b'2', b'.', b'3', b'.', b'4', 0, 80];
        assert_eq!(
            Destination::read_optional(Variant::TUIC, &named_address).unwrap(),
            Some((
                Some(Destination::Socket("1.2.3.4:80".parse().unwrap())),
                named_address.len()
            ))
        );
    }

    #[tokio::test]
    async fn a_split_packet_comes_back_whole_in_any_order() {
        let message = Message {
            session: 7,
            packet: 3,
            fragments: 1,
            fragment: 0,
            destination: Some(Destination::Domain("example.com".into(), 53)),
            data: (0..3000u32).map(|i| i as u8).collect(),
        };
        let encoded = message.encode().unwrap();
        assert_eq!(Message::decode(&encoded[2..]).unwrap(), message);
        assert_eq!(Message::read(&mut &encoded[2..]).await.unwrap(), message);
        assert!(Message::decode(&encoded[2..encoded.len() - 1]).is_err());
        let mut fragments = message.clone().split(1197);
        assert_eq!(fragments.len(), 3);
        assert!(
            fragments
                .iter()
                .all(|fragment| fragment.encode().unwrap().len() <= 1197)
        );
        assert!(
            fragments[1..]
                .iter()
                .all(|fragment| fragment.destination.is_none())
        );
        fragments.reverse();
        let mut defragger = Defragger::default();
        let mut whole = None;
        for fragment in fragments {
            whole = defragger.feed(Message::decode(&fragment.encode().unwrap()[2..]).unwrap());
        }
        assert_eq!(whole.unwrap(), message);
        assert_eq!(message.clone().split(4096), [message]);
    }
}
