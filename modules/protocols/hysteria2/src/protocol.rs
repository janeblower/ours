//! What goes on the wire (`sing-quic/hysteria2/internal/protocol` and `packet.go`): the fields
//! of the authentication request, a TCP stream's request and response, and a UDP message.

use std::io;

use getrandom::SysRng;
use ours_api::Destination;
use ours_quinn_ext::varint;
use ours_wire::addr::text;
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

pub use ours_quic::udp::Message;

/// A UDP message in a datagram: session, packet, fragment and fragment count, then the
/// address as text.
pub struct Codec;

impl ours_quic::udp::Codec for Codec {
    const MAX_PACKET: usize = MAX_UDP;

    fn encode(message: &Message<&[u8]>) -> io::Result<Vec<u8>> {
        let destination = message
            .destination
            .as_ref()
            .map(|destination| destination.address().to_string())
            .unwrap_or_default();
        let mut bytes =
            Vec::with_capacity(MESSAGE_HEADER + 2 + destination.len() + message.data.len());
        bytes.extend_from_slice(&message.session.to_be_bytes());
        bytes.extend_from_slice(&message.packet.to_be_bytes());
        bytes.push(message.fragment);
        bytes.push(message.fragments);
        quic::put(&mut bytes, destination.len() as u64);
        bytes.extend_from_slice(destination.as_bytes());
        bytes.extend_from_slice(message.data);
        Ok(bytes)
    }

    /// An address that names no destination leaves the message without one.
    fn decode(bytes: &[u8]) -> io::Result<Option<Message>> {
        let short = || invalid("truncated UDP message");
        let header = bytes.get(..MESSAGE_HEADER).ok_or_else(short)?;
        let (length, used) = quic::get(&bytes[MESSAGE_HEADER..]).ok_or_else(short)?;
        if length > MAX_ADDRESS {
            return Err(invalid("invalid address length"));
        }
        let at = MESSAGE_HEADER + used;
        let address = bytes.get(at..at + length as usize).ok_or_else(short)?;
        let address = std::str::from_utf8(address).map_err(|_| invalid("address is not UTF-8"))?;
        Ok(Some(Message {
            session: u32::from_be_bytes([header[0], header[1], header[2], header[3]]),
            packet: u16::from_be_bytes([header[4], header[5]]),
            fragment: header[6],
            fragments: header[7],
            destination: destination(address).ok(),
            data: bytes[at + length as usize..].to_vec(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use ours_quic::udp::{Codec as _, Defragger, split};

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
            destination: destination("example.com:53").ok(),
            data: &b"payload"[..],
        };
        let mut defragger = Defragger::default();
        ours_testkit::hostile_inputs(&Codec::encode(&message).unwrap(), |bytes| {
            if let Ok(Some(message)) = Codec::decode(bytes) {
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

    /// Found by fuzzing: the name in `[[2+...]` was written back as text that did not read.
    #[test]
    fn an_address_no_host_can_have_leaves_the_message_without_one() {
        let message = |address: &str| {
            let mut bytes = vec![0, 0, 0, 7, 0, 3, 0, 1, address.len() as u8];
            bytes.extend_from_slice(address.as_bytes());
            bytes.extend_from_slice(b"data");
            Codec::decode(&bytes).unwrap().unwrap()
        };
        for address in ["[[2+\0\0\x006]:0998", "a b:53", "a\0:53", "a]:53"] {
            let message = message(address);
            assert_eq!(message.destination, None, "{address:?}");
            assert_eq!(message.data, b"data");
        }
        assert_eq!(
            message("_a.пример.:53").destination,
            Some(Destination::Domain("_a.пример.".into(), 53))
        );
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
            destination: destination("192.0.2.1:53").ok(),
            data: (0..3000u32).map(|i| i as u8).collect(),
        };
        let encoded = split::<Codec>(&message, 4096).unwrap();
        assert_eq!(encoded.len(), 1);
        assert_eq!(Codec::decode(&encoded[0]).unwrap(), Some(message.clone()));
        let mut fragments = split::<Codec>(&message, 1197).unwrap();
        assert_eq!(fragments.len(), 3);
        assert!(fragments.iter().all(|fragment| fragment.len() <= 1197));
        fragments.reverse();
        let mut defragger = Defragger::default();
        let mut whole = None;
        for fragment in fragments {
            whole = defragger.feed(Codec::decode(&fragment).unwrap().unwrap());
        }
        assert_eq!(whole.unwrap(), message);
    }
}
