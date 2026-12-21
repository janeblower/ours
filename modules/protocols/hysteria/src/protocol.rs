//! What goes on the wire (`sing-quic/hysteria/protocol.go` and `packet.go`, protocol version
//! 3): the hellos on the control stream, a stream's request and response, and a UDP message.

use std::io;

use ours_api::Destination;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const VERSION: u8 = 3;
/// `MinSpeedBPS`: the least rate a client may name.
pub const MIN_SPEED: u64 = 16384;
pub const ERROR_PROTOCOL: u32 = 1;
pub const ERROR_AUTH: u32 = 2;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

async fn read_string<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; usize::from(stream.read_u16().await?)];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = bytes.len().min(usize::from(u16::MAX));
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.extend_from_slice(&bytes[..length]);
}

pub struct ClientHello {
    pub send_bps: u64,
    pub receive_bps: u64,
    pub auth: Vec<u8>,
}

impl ClientHello {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![VERSION];
        bytes.extend_from_slice(&self.send_bps.to_be_bytes());
        bytes.extend_from_slice(&self.receive_bps.to_be_bytes());
        put_string(&mut bytes, &self.auth);
        bytes
    }

    pub async fn read<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<ClientHello> {
        let version = stream.read_u8().await?;
        if version != VERSION {
            return Err(invalid(&format!("unsupported client version: {version}")));
        }
        let (send_bps, receive_bps) = (stream.read_u64().await?, stream.read_u64().await?);
        if send_bps == 0 || receive_bps == 0 {
            return Err(invalid("invalid rate from client"));
        }
        Ok(ClientHello {
            send_bps,
            receive_bps,
            auth: read_string(stream).await?,
        })
    }
}

pub struct ServerHello {
    pub ok: bool,
    pub send_bps: u64,
    pub receive_bps: u64,
    pub message: String,
}

impl ServerHello {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![u8::from(self.ok)];
        bytes.extend_from_slice(&self.send_bps.to_be_bytes());
        bytes.extend_from_slice(&self.receive_bps.to_be_bytes());
        put_string(&mut bytes, self.message.as_bytes());
        bytes
    }

    pub async fn read<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<ServerHello> {
        let ok = stream.read_u8().await? == 1;
        let (send_bps, receive_bps) = (stream.read_u64().await?, stream.read_u64().await?);
        let message = String::from_utf8_lossy(&read_string(stream).await?).into_owned();
        Ok(ServerHello {
            ok,
            send_bps,
            receive_bps,
            message,
        })
    }
}

/// The destination a request or message names; a domain longer than its length byte is refused.
pub fn destination(host: &str, port: u16) -> io::Result<Destination> {
    match Destination::from_host(host, port) {
        Destination::Domain(name, _) if name.len() > 255 => Err(invalid("fqdn too long")),
        destination => Ok(destination),
    }
}

/// What a stream asks for: a TCP connection or a UDP session, and where to.
pub fn request(udp: bool, destination: &Destination) -> Vec<u8> {
    let mut bytes = vec![u8::from(udp)];
    put_string(
        &mut bytes,
        destination.address().host.to_string().as_bytes(),
    );
    bytes.extend_from_slice(&destination.port().to_be_bytes());
    bytes
}

pub async fn read_request<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<(bool, Destination)> {
    let udp = stream.read_u8().await? != 0;
    let host = read_string(stream).await?;
    let port = stream.read_u16().await?;
    Ok((
        udp,
        destination(
            std::str::from_utf8(&host).map_err(|_| invalid("host is not UTF-8"))?,
            port,
        )?,
    ))
}

pub fn response(ok: bool, session: u32, message: &str) -> Vec<u8> {
    let mut bytes = vec![u8::from(ok)];
    bytes.extend_from_slice(&session.to_be_bytes());
    put_string(&mut bytes, message.as_bytes());
    bytes
}

/// Reads a server's answer: the UDP session it opened, or an error naming what it refused with.
pub async fn read_response<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<u32> {
    let ok = stream.read_u8().await? == 1;
    let session = stream.read_u32().await?;
    let message = read_string(stream).await?;
    match ok {
        true => Ok(session),
        false => Err(io::Error::other(format!(
            "remote error: {}",
            String::from_utf8_lossy(&message)
        ))),
    }
}

pub use ours_quic::udp::Message;

/// A UDP message in a datagram; every fragment carries the destination.
pub struct Codec;

impl ours_quic::udp::Codec for Codec {
    const MAX_PACKET: usize = u16::MAX as usize;

    fn encode(message: &Message<&[u8]>) -> io::Result<Vec<u8>> {
        let (host, port) = match &message.destination {
            Some(destination) => (destination.address().host.to_string(), destination.port()),
            None => (String::new(), 0),
        };
        let mut bytes = Vec::with_capacity(14 + host.len() + message.data.len());
        bytes.extend_from_slice(&message.session.to_be_bytes());
        put_string(&mut bytes, host.as_bytes());
        bytes.extend_from_slice(&port.to_be_bytes());
        bytes.extend_from_slice(&message.packet.to_be_bytes());
        bytes.push(message.fragment);
        bytes.push(message.fragments);
        bytes.extend_from_slice(&(message.data.len() as u16).to_be_bytes());
        bytes.extend_from_slice(message.data);
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> io::Result<Option<Message>> {
        let short = || invalid("truncated UDP message");
        let field = |at: usize, length: usize| bytes.get(at..at + length).ok_or_else(short);
        let session = u32::from_be_bytes(field(0, 4)?.try_into().expect("four bytes"));
        let host_length = usize::from(u16::from_be_bytes(
            field(4, 2)?.try_into().expect("two bytes"),
        ));
        let host = std::str::from_utf8(field(6, host_length)?)
            .map_err(|_| invalid("host is not UTF-8"))?;
        if host.len() > 255 {
            return Err(invalid("fqdn too long"));
        }
        let at = 6 + host_length;
        let rest = field(at, 8)?;
        let data = &bytes[at + 8..];
        if data.len() != usize::from(u16::from_be_bytes([rest[6], rest[7]])) {
            return Err(invalid("invalid data length"));
        }
        let port = u16::from_be_bytes([rest[0], rest[1]]);
        Ok(Some(Message {
            session,
            packet: u16::from_be_bytes([rest[2], rest[3]]),
            fragment: rest[4],
            fragments: rest[5],
            destination: destination(host, port).ok(),
            data: data.to_vec(),
        }))
    }
}

/// `server_ports` of Hysteria (`hysteria.ParsePorts`): each entry `first:last`, either end
/// left out for the end of the range.
pub fn parse_ports(entries: &[String]) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for entry in entries {
        let bad = || format!("bad port range: {entry}");
        let (first, last) = entry.split_once(':').ok_or_else(bad)?;
        let first = if first.is_empty() {
            0
        } else {
            first.parse::<u16>().map_err(|_| bad())?
        };
        let last = if last.is_empty() {
            u16::MAX
        } else {
            last.parse::<u16>().map_err(|_| bad())?
        };
        ports.extend(first..=last);
    }
    Ok(ports)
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
            "text-hysteria.txt",
            &|input| match harness::words(input).as_slice() {
                ["host", host, port] => shown(
                    destination(host, port.parse().unwrap()).map_err(|error| error.to_string()),
                ),
                ["write", rest @ ..] => {
                    let destination = written(rest);
                    format!(
                        "{:?} {}",
                        destination.address().host.to_string(),
                        destination.port()
                    )
                }
                _ => panic!("unknown vector: {input}"),
            },
        );
    }

    fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    /// What a peer sends after the handshake: a truncated or garbled hello, request, response or
    /// packet is an error, not a panic.
    #[test]
    fn hostile_messages_are_errors() {
        let message = Message {
            session: 7,
            packet: 3,
            fragment: 1,
            fragments: 3,
            destination: destination("example.com", 53).ok(),
            data: &b"payload"[..],
        };
        let mut defragger = Defragger::default();
        ours_testkit::hostile_inputs(&Codec::encode(&message).unwrap(), |bytes| {
            if let Ok(Some(message)) = Codec::decode(bytes) {
                defragger.feed(message);
            }
        });
        let streams = [
            ClientHello {
                send_bps: 1,
                receive_bps: 2,
                auth: b"secret".to_vec(),
            }
            .encode(),
            ServerHello {
                ok: true,
                send_bps: 3,
                receive_bps: 4,
                message: "hi".into(),
            }
            .encode(),
            request(true, &Destination::Domain("example.com".into(), 443)),
            response(false, 7, "no"),
        ];
        for stream in streams {
            ours_testkit::hostile_inputs(&stream, |bytes| {
                block_on(async {
                    let _ = ClientHello::read(&mut &bytes[..]).await;
                    let _ = ServerHello::read(&mut &bytes[..]).await;
                    let _ = read_request(&mut &bytes[..]).await;
                    let _ = read_response(&mut &bytes[..]).await;
                })
            });
        }
    }

    #[tokio::test]
    async fn hellos_requests_and_responses_read_back() {
        let hello = ClientHello {
            send_bps: 1 << 20,
            receive_bps: 2 << 20,
            auth: b"secret".to_vec(),
        }
        .encode();
        let read = ClientHello::read(&mut &hello[..]).await.unwrap();
        assert_eq!(
            (read.send_bps, read.receive_bps, read.auth),
            (1 << 20, 2 << 20, b"secret".to_vec())
        );
        assert!(
            ClientHello::read(
                &mut &ClientHello {
                    send_bps: 0,
                    receive_bps: 1,
                    auth: Vec::new()
                }
                .encode()[..]
            )
            .await
            .is_err()
        );
        let hello = ServerHello {
            ok: false,
            send_bps: 3,
            receive_bps: 4,
            message: "Wrong password".into(),
        }
        .encode();
        let read = ServerHello::read(&mut &hello[..]).await.unwrap();
        assert_eq!(
            (
                read.ok,
                read.send_bps,
                read.receive_bps,
                read.message.as_str()
            ),
            (false, 3, 4, "Wrong password")
        );
        for destination in [
            Destination::Socket("[2001:db8::1]:53".parse().unwrap()),
            Destination::Domain("example.com".into(), 443),
        ] {
            assert_eq!(
                read_request(&mut &request(true, &destination)[..])
                    .await
                    .unwrap(),
                (true, destination)
            );
        }
        assert_eq!(
            read_response(&mut &response(true, 7, "")[..])
                .await
                .unwrap(),
            7
        );
        assert_eq!(
            read_response(&mut &response(false, 0, "no")[..])
                .await
                .unwrap_err()
                .to_string(),
            "remote error: no"
        );
    }

    #[test]
    fn a_split_packet_comes_back_whole_in_any_order() {
        let message = Message {
            session: 7,
            packet: 3,
            fragment: 0,
            fragments: 1,
            destination: destination("192.0.2.1", 53).ok(),
            data: (0..3000u32).map(|i| i as u8).collect(),
        };
        let encoded = split::<Codec>(&message, 4096).unwrap();
        assert_eq!(Codec::decode(&encoded[0]).unwrap(), Some(message.clone()));
        let mut fragments = split::<Codec>(&message, 1197).unwrap();
        assert_eq!(fragments.len(), 3);
        fragments.reverse();
        let mut defragger = Defragger::default();
        let mut whole = None;
        for fragment in fragments {
            assert!(fragment.len() <= 1197);
            let fragment = Codec::decode(&fragment).unwrap().unwrap();
            assert_eq!(fragment.destination, message.destination);
            whole = defragger.feed(fragment);
        }
        assert_eq!(whole.unwrap(), message);
    }

    #[test]
    fn port_ranges_need_a_colon_and_may_be_open() {
        assert_eq!(
            parse_ports(&["1000:1002".into()]).unwrap(),
            [1000, 1001, 1002]
        );
        assert_eq!(parse_ports(&["65534:".into()]).unwrap(), [65534, 65535]);
        assert_eq!(parse_ports(&[":1".into()]).unwrap(), [0, 1]);
        assert!(parse_ports(&["443".into()]).is_err());
    }
}
