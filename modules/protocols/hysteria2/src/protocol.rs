//! What goes on the wire (`sing-quic/hysteria2/internal/protocol` and `packet.go`): the fields
//! of the authentication request, a TCP stream's request and response, and a UDP message.

use std::borrow::Cow;
use std::io;
use std::time::Instant;

use getrandom::SysRng;
use ours_api::Destination;
use ours_quinn_ext::varint;
use ours_wire::addr::text;
use ours_wire::frag::{self, Fragment};
use ours_wire::varint::quic;
use rand_core::{Rng, UnwrapErr};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const AUTHORITY: &str = "hysteria";
pub const PATH: &str = "/auth";
pub const HEADER_AUTH: &str = "hysteria-auth";
pub const HEADER_UDP: &str = "hysteria-udp";
pub const HEADER_CC_RX: &str = "hysteria-cc-rx";
pub const HEADER_PADDING: &str = "hysteria-padding";
pub const STATUS_OK: &str = "233";

pub const FRAME_TCP_REQUEST: u64 = 0x401;
const MAX_ADDRESS: u64 = 2048;
const MAX_MESSAGE: u64 = 2048;
const MAX_PADDING: u64 = 4096;
/// The most a UDP packet may carry.
pub const MAX_UDP: usize = 4096;
/// A message's fixed fields: session, packet, fragment and fragment count.
const MESSAGE_HEADER: usize = 8;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Letters and digits, between `min` and `max` of them.
pub fn padding(min: usize, max: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let length = min + UnwrapErr(SysRng).next_u32() as usize % (max - min);
    (0..length)
        .map(|_| CHARS[UnwrapErr(SysRng).next_u32() as usize % CHARS.len()] as char)
        .collect()
}

pub fn auth_padding() -> String {
    padding(256, 2048)
}

/// The destination `host:port` names, an IPv6 address in brackets; what is wrong with it is
/// worded as Hysteria 2 words it.
pub fn destination(text: &str) -> io::Result<Destination> {
    let (host, port) = text::split(text).map_err(|_| invalid("bad address"))?;
    let port = port.ok_or_else(|| invalid("address without a port"))?;
    let port = text::port(port).ok_or_else(|| invalid("bad port"))?;
    match Destination::from_host(host, port) {
        Destination::Domain(name, _) if name.is_empty() || name.len() > 255 => {
            Err(invalid("bad domain"))
        }
        destination => Ok(destination),
    }
}

/// A TCP stream's opening: the frame type, the address and padding.
pub fn tcp_request(destination: &Destination) -> Vec<u8> {
    let (address, padding) = (destination.address().to_string(), padding(64, 512));
    let mut request = Vec::with_capacity(address.len() + padding.len() + 16);
    quic::put(&mut request, FRAME_TCP_REQUEST);
    quic::put(&mut request, address.len() as u64);
    request.extend_from_slice(address.as_bytes());
    quic::put(&mut request, padding.len() as u64);
    request.extend_from_slice(padding.as_bytes());
    request
}

/// Reads a TCP request past its frame type.
pub async fn read_tcp_request<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Destination> {
    let length = varint::read(stream).await?;
    if length == 0 || length > MAX_ADDRESS {
        return Err(invalid("invalid address length"));
    }
    let mut address = vec![0; length as usize];
    stream.read_exact(&mut address).await?;
    let padding = varint::read(stream).await?;
    if padding > MAX_PADDING {
        return Err(invalid("invalid padding length"));
    }
    let mut waste = vec![0; padding as usize];
    stream.read_exact(&mut waste).await?;
    destination(std::str::from_utf8(&address).map_err(|_| invalid("address is not UTF-8"))?)
}

/// A server's answer to a TCP request.
pub fn tcp_response(ok: bool, message: &str) -> Vec<u8> {
    let message = &message.as_bytes()[..message.len().min(MAX_MESSAGE as usize)];
    let padding = padding(128, 1024);
    let mut response = vec![u8::from(!ok)];
    quic::put(&mut response, message.len() as u64);
    response.extend_from_slice(message);
    quic::put(&mut response, padding.len() as u64);
    response.extend_from_slice(padding.as_bytes());
    response
}

/// Reads a server's answer; an error names what the server refused with.
pub async fn read_tcp_response<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<()> {
    let status = stream.read_u8().await?;
    let length = varint::read(stream).await?;
    if length > MAX_MESSAGE {
        return Err(invalid("invalid message length"));
    }
    let mut message = vec![0; length as usize];
    stream.read_exact(&mut message).await?;
    let padding = varint::read(stream).await?;
    if padding > MAX_PADDING {
        return Err(invalid("invalid padding length"));
    }
    let mut waste = vec![0; padding as usize];
    stream.read_exact(&mut waste).await?;
    match status {
        0 => Ok(()),
        _ => Err(io::Error::other(format!(
            "remote error: {}",
            String::from_utf8_lossy(&message)
        ))),
    }
}

/// A UDP packet or a fragment of one.
#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub session: u32,
    pub packet: u16,
    pub fragment: u8,
    pub fragments: u8,
    pub destination: String,
    pub data: Vec<u8>,
}

impl Message {
    fn header_size(&self) -> usize {
        MESSAGE_HEADER + if self.destination.len() < 64 { 1 } else { 2 } + self.destination.len()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.header_size() + self.data.len());
        bytes.extend_from_slice(&self.session.to_be_bytes());
        bytes.extend_from_slice(&self.packet.to_be_bytes());
        bytes.push(self.fragment);
        bytes.push(self.fragments);
        quic::put(&mut bytes, self.destination.len() as u64);
        bytes.extend_from_slice(self.destination.as_bytes());
        bytes.extend_from_slice(&self.data);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Message> {
        let short = || invalid("truncated UDP message");
        let header = bytes.get(..MESSAGE_HEADER).ok_or_else(short)?;
        let (length, used) = quic::get(&bytes[MESSAGE_HEADER..]).ok_or_else(short)?;
        if length > MAX_ADDRESS {
            return Err(invalid("invalid address length"));
        }
        let at = MESSAGE_HEADER + used;
        let destination = bytes.get(at..at + length as usize).ok_or_else(short)?;
        Ok(Message {
            session: u32::from_be_bytes([header[0], header[1], header[2], header[3]]),
            packet: u16::from_be_bytes([header[4], header[5]]),
            fragment: header[6],
            fragments: header[7],
            destination: String::from_utf8(destination.to_vec())
                .map_err(|_| invalid("address is not UTF-8"))?,
            data: bytes[at + length as usize..].to_vec(),
        })
    }

    /// This message as messages of at most `limit` bytes each: itself when it fits.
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
        Some(pieces.map(move |piece| Message {
            session: self.session,
            packet: self.packet,
            fragment: piece.index,
            fragments: piece.count,
            destination: self.destination.clone(),
            data: piece.data.to_vec(),
        }))
    }
}

/// Puts fragments back together. A packet whose fragments stop arriving is forgotten.
pub struct Defragger(frag::Defragger<u16, String>);

impl Default for Defragger {
    fn default() -> Self {
        Defragger(frag::Defragger::new(frag::HYSTERIA2))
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
            packet,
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
            fragment: 0,
            fragments: 1,
            destination,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(dead_code, reason = "only the text vectors are read here")]
    mod harness {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../libs/wire/tests/vectors/harness.rs"
        ));
    }

    fn shown(result: Result<Destination, String>) -> String {
        match result {
            Ok(Destination::Socket(socket)) => format!("socket {socket}"),
            Ok(Destination::Domain(name, port)) => format!("domain {name:?} {port}"),
            Err(error) => format!("error {error}"),
        }
    }

    fn written(words: &[&str]) -> Destination {
        match words {
            ["socket", socket] => Destination::Socket(socket.parse().unwrap()),
            ["domain", name, port] => Destination::Domain((*name).into(), port.parse().unwrap()),
            _ => panic!("not a destination: {words:?}"),
        }
    }

    #[test]
    fn text_addresses_read_as_pinned() {
        harness::check_text(
            "text-hysteria2.txt",
            &|input| match harness::words(input).as_slice() {
                ["parse", text] => shown(destination(text).map_err(|error| error.to_string())),
                ["write", rest @ ..] => format!("{:?}", written(rest).address().to_string()),
                _ => panic!("unknown vector: {input}"),
            },
        );
    }

    /// sing-quic splits with `net.SplitHostPort`: an address in brackets is whole or refused.
    #[test]
    fn an_address_in_brackets_splits_at_the_closing_one() {
        let error = |text| destination(text).unwrap_err().to_string();
        assert_eq!(error("[::1"), "bad address");
        assert_eq!(error("[a:b]c:80"), "bad address");
        assert_eq!(error("[::1]x"), "bad address");
        assert_eq!(error("[2001:db8::1]"), "address without a port");
        assert_eq!(
            destination("[2001:db8::1]:443").unwrap(),
            Destination::Socket("[2001:db8::1]:443".parse().unwrap())
        );
    }

    fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    /// What a peer sends after the handshake: a truncated or garbled request, response or packet
    /// is an error, not a panic.
    #[test]
    fn hostile_messages_are_errors() {
        let message = Message {
            session: 7,
            packet: 3,
            fragment: 1,
            fragments: 3,
            destination: "example.com:53".into(),
            data: b"payload".to_vec(),
        };
        let mut defragger = Defragger::default();
        ours_testkit::hostile_inputs(&message.encode(), |bytes| {
            if let Ok(message) = Message::decode(bytes) {
                let _ = destination(&message.destination);
                defragger.feed(message);
            }
        });
        let request = tcp_request(&Destination::Domain("example.com".into(), 443));
        let (_, used) = quic::get(&request).unwrap();
        for stream in [request[used..].to_vec(), tcp_response(false, "no route")] {
            ours_testkit::hostile_inputs(&stream, |bytes| {
                block_on(async {
                    let _ = read_tcp_request(&mut &bytes[..]).await;
                    let _ = read_tcp_response(&mut &bytes[..]).await;
                })
            });
        }
    }

    #[test]
    fn addresses_read_as_they_are_written() {
        for text in [
            "192.0.2.1:443",
            "[2001:db8::1]:53",
            "[::ffff:192.0.2.1]:1",
            "example.com:8080",
        ] {
            assert_eq!(destination(text).unwrap().address().to_string(), text);
        }
        assert!(destination("no-port").is_err());
    }

    #[tokio::test]
    async fn a_tcp_request_and_its_answers_read_back() {
        let destination = Destination::Domain("example.com".into(), 443);
        let request = tcp_request(&destination);
        let (kind, used) = quic::get(&request).unwrap();
        assert_eq!(kind, FRAME_TCP_REQUEST);
        assert_eq!(
            read_tcp_request(&mut &request[used..]).await.unwrap(),
            destination
        );
        read_tcp_response(&mut &tcp_response(true, "")[..])
            .await
            .unwrap();
        let refused = read_tcp_response(&mut &tcp_response(false, "no route")[..])
            .await
            .unwrap_err();
        assert_eq!(refused.to_string(), "remote error: no route");
    }

    #[test]
    fn a_split_packet_comes_back_whole_in_any_order() {
        let message = Message {
            session: 7,
            packet: 3,
            fragment: 0,
            fragments: 1,
            destination: "192.0.2.1:53".into(),
            data: (0..3000u32).map(|i| i as u8).collect(),
        };
        assert_eq!(Message::decode(&message.encode()).unwrap(), message);
        let mut fragments = message.clone().split(1197);
        assert_eq!(fragments.len(), 3);
        assert!(
            fragments
                .iter()
                .all(|fragment| fragment.encode().len() <= 1197)
        );
        fragments.reverse();
        let mut defragger = Defragger::default();
        let mut whole = None;
        for fragment in fragments {
            whole = defragger.feed(Message::decode(&fragment.encode()).unwrap());
        }
        assert_eq!(whole.unwrap(), message);
        assert_eq!(message.clone().split(4096), [message]);
    }
}
