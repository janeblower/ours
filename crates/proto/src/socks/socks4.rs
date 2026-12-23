//! SOCKS4 and SOCKS4a as sing-box reads and writes them (`sing/protocol/socks/socks4`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ours_api::Destination;

use crate::socks::wire::{Reader, Wire};

/// The version byte of a SOCKS4 request.
pub const VERSION: u8 = 4;

/// CONNECT: the only command sing-box answers.
pub const COMMAND_CONNECT: u8 = 1;
/// BIND, which sing-box rejects.
pub const COMMAND_BIND: u8 = 2;

/// The reply code of a granted request.
pub const REPLY_GRANTED: u8 = 90;
/// The reply code of a rejected request, and of every failure: sing-box never tells them apart
/// beyond the error it logs.
pub const REPLY_REJECTED: u8 = 91;

/// The most a request can take: the fixed part, a username and a hostname, each up to 255 bytes
/// and its terminator.
pub const MAX_REQUEST: usize = 8 + 2 * 256;

/// A SOCKS4 or SOCKS4a request. `Destination` is a socket for SOCKS4 and either a socket or a
/// domain for SOCKS4a.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub command: u8,
    pub destination: Destination,
    pub username: String,
}

/// Reads a request, the version byte included; `None` when the bytes so far are not all of it.
pub fn read_request(data: &[u8]) -> Result<Option<(Request, usize)>, Wire> {
    match read_request_at(data) {
        Ok(read) => Ok(Some(read)),
        Err(Wire::Incomplete) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_request_at(data: &[u8]) -> Result<(Request, usize), Wire> {
    let mut reader = Reader::new(data);
    let version = reader.byte()?;
    if version != VERSION {
        return Err(Wire::invalid(format!(
            "expected SOCKS version 4, got {version}"
        )));
    }
    let command = reader.byte()?;
    let port = reader.u16()?;
    let [a, b, c, d] = <[u8; 4]>::try_from(reader.bytes(4)?).expect("four bytes");
    let username = reader.nul_string()?;
    // SOCKS4a names a host instead of an address as 0.0.0.x with x not zero, as sing-box reads it.
    let destination = if [a, b, c] == [0, 0, 0] && d != 0 {
        let hostname = reader.nul_string()?;
        Destination::from_host(&hostname, port)
    } else {
        Destination::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port))
    };
    Ok((
        Request {
            command,
            destination,
            username,
        },
        reader.used(),
    ))
}

/// Writes a request. A SOCKS4 client writes the destination address, a SOCKS4a client the
/// hostname it stands for, which is why `Destination` is expected to hold one already.
pub fn write_request(request: &Request) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(MAX_REQUEST);
    out.push(VERSION);
    out.push(request.command);
    out.extend_from_slice(&request.destination.port().to_be_bytes());
    let (ip, hostname) = match &request.destination {
        Destination::Socket(SocketAddr::V4(addr)) => (addr.ip().octets(), None),
        // 0.0.0.x with x not zero introduces the hostname.
        Destination::Socket(SocketAddr::V6(_)) | Destination::Domain(..) => (
            [0, 0, 0, 1],
            Some(request.destination.address().host.to_string()),
        ),
    };
    out.extend_from_slice(&ip);
    write_nul_string(&mut out, &request.username, "username")?;
    if let Some(hostname) = hostname {
        write_nul_string(&mut out, &hostname, "hostname")?;
    }
    Ok(out)
}

fn write_nul_string(out: &mut Vec<u8>, string: &str, what: &str) -> io::Result<()> {
    if string.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{what} too long"),
        ));
    }
    if string.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{what} contains a NUL"),
        ));
    }
    out.extend_from_slice(string.as_bytes());
    out.push(0);
    Ok(())
}

/// A SOCKS4 reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response {
    pub reply_code: u8,
    pub destination: SocketAddr,
}

impl Response {
    /// The reply sing-box writes when it refuses: no address at all.
    pub fn rejected() -> Response {
        Response {
            reply_code: REPLY_REJECTED,
            destination: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        }
    }

    /// The reply sing-box writes when it accepts, naming the address the connection went to.
    pub fn granted(destination: SocketAddr) -> Response {
        Response {
            reply_code: REPLY_GRANTED,
            destination,
        }
    }
}

/// Writes a reply: eight bytes, with the destination's first four whatever its family.
pub fn write_response(response: &Response) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.push(0);
    out.push(response.reply_code);
    out.extend_from_slice(&response.destination.port().to_be_bytes());
    match response.destination.ip() {
        IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
        IpAddr::V6(ip) => {
            out.extend_from_slice(&ip.to_ipv4_mapped().map_or([0; 4], |ip| ip.octets()))
        }
    }
    out
}

/// Reads a reply; `None` when the bytes so far are not all of it.
pub fn read_response(data: &[u8]) -> Result<Option<(Response, usize)>, Wire> {
    match read_response_at(data) {
        Ok(read) => Ok(Some(read)),
        Err(Wire::Incomplete) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_response_at(data: &[u8]) -> Result<(Response, usize), Wire> {
    let mut reader = Reader::new(data);
    let version = reader.byte()?;
    if version != 0 {
        return Err(Wire::invalid(format!(
            "expected SOCKS4 response version 0, got {version}"
        )));
    }
    let reply_code = reader.byte()?;
    let port = reader.u16()?;
    let [a, b, c, d] = <[u8; 4]>::try_from(reader.bytes(4)?).expect("four bytes");
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port);
    Ok((
        Response {
            reply_code,
            destination,
        },
        reader.used(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[allow(dead_code, reason = "only the text vectors are read here")]
    mod harness {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../libs/wire/tests/vectors/harness.rs"
        ));
    }

    /// The host of a SOCKS4a request, read as the request reads it.
    #[test]
    fn text_addresses_read_as_pinned() {
        harness::check_text(
            "text-socks4a.txt",
            &|input| match harness::words(input).as_slice() {
                ["host", host, port] => match Destination::from_host(host, port.parse().unwrap()) {
                    Destination::Socket(socket) => format!("socket {socket}"),
                    Destination::Domain(name, port) => format!("domain {name:?} {port}"),
                },
                _ => panic!("unknown vector: {input}"),
            },
        );
    }

    fn socket(addr: &str) -> Destination {
        Destination::Socket(addr.parse().unwrap())
    }

    #[test]
    fn a_socks4_request_names_an_address() {
        let request = Request {
            command: COMMAND_CONNECT,
            destination: socket("192.0.2.7:443"),
            username: "alice".into(),
        };
        let written = write_request(&request).unwrap();
        assert_eq!(
            written,
            [&[4u8, 1, 1, 187, 192, 0, 2, 7][..], b"alice\0"].concat()
        );
        assert_eq!(
            read_request(&written).unwrap(),
            Some((request, written.len()))
        );
    }

    #[test]
    fn a_socks4a_request_names_a_host_after_0_0_0_1() {
        let request = Request {
            command: COMMAND_CONNECT,
            destination: Destination::Domain(Arc::from("example.com"), 443),
            username: String::new(),
        };
        let written = write_request(&request).unwrap();
        assert_eq!(
            written,
            [&[4u8, 1, 1, 187, 0, 0, 0, 1][..], b"\0example.com\0"].concat()
        );
        assert_eq!(
            read_request(&written).unwrap(),
            Some((request, written.len()))
        );
    }

    #[test]
    fn a_socks4a_request_is_read_as_a_socks4_one_when_it_names_an_address() {
        let request = Request {
            command: COMMAND_CONNECT,
            destination: socket("192.0.2.7:443"),
            username: "u".into(),
        };
        let written = write_request(&request).unwrap();
        let (read, used) = read_request(&written).unwrap().unwrap();
        assert_eq!(
            (read.destination, used),
            (request.destination, written.len())
        );
    }

    #[test]
    fn a_hostname_that_is_an_address_is_read_as_one() {
        // SOCKS4a's host field may hold an address; sing-box turns it into one.
        let written = [&[4u8, 1, 0, 80, 0, 0, 0, 1][..], b"\x00192.0.2.7\x00"].concat();
        let (request, _) = read_request(&written).unwrap().unwrap();
        assert_eq!(request.destination, socket("192.0.2.7:80"));
    }

    #[test]
    fn every_command_and_a_long_username_survive_the_round_trip() {
        for command in [COMMAND_CONNECT, COMMAND_BIND, 0x7f] {
            let request = Request {
                command,
                destination: socket("10.0.0.1:1"),
                username: "u".repeat(255),
            };
            let written = write_request(&request).unwrap();
            assert_eq!(
                read_request(&written).unwrap(),
                Some((request, written.len()))
            );
        }
    }

    #[test]
    fn truncation_is_incomplete_not_invalid() {
        let request = Request {
            command: COMMAND_CONNECT,
            destination: Destination::Domain(Arc::from("example.com"), 443),
            username: "bob".into(),
        };
        let written = write_request(&request).unwrap();
        for len in 0..written.len() {
            assert_eq!(read_request(&written[..len]), Ok(None), "{len}");
        }
    }

    #[test]
    fn a_hostname_with_a_nul_is_not_written() {
        let request = Request {
            command: COMMAND_CONNECT,
            destination: Destination::Domain(Arc::from("a\0b"), 443),
            username: String::new(),
        };
        assert!(write_request(&request).is_err());
    }

    #[test]
    fn a_wrong_version_and_an_unterminated_field_are_errors() {
        assert_eq!(
            read_request(&[5, 1, 0, 80, 127, 0, 0, 1, 0]),
            Err(Wire::invalid("expected SOCKS version 4, got 5"))
        );
        // No NUL: incomplete while the bytes fit, too long past the limit.
        assert_eq!(read_request(&[4, 1, 0, 80, 127, 0, 0, 1, b'a']), Ok(None));
        let mut long = vec![4, 1, 0, 80, 127, 0, 0, 1];
        long.extend(std::iter::repeat_n(b'a', 256));
        assert_eq!(read_request(&long), Err(Wire::invalid("string too long")));
    }

    #[test]
    fn a_username_that_is_not_utf8_is_invalid() {
        let written = [&[4u8, 1, 0, 80, 127, 0, 0, 1][..], &[0xff, 0xfe, 0], &[0u8]].concat();
        assert_eq!(
            read_request(&written),
            Err(Wire::invalid("string is not UTF-8"))
        );
    }

    #[test]
    fn a_too_long_username_is_refused() {
        let request = Request {
            command: COMMAND_CONNECT,
            destination: socket("10.0.0.1:1"),
            username: "u".repeat(256),
        };
        assert_eq!(
            write_request(&request).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn replies_are_eight_bytes_both_ways() {
        let granted = Response::granted("192.0.2.7:443".parse().unwrap());
        assert_eq!(write_response(&granted), [0, 90, 1, 187, 192, 0, 2, 7]);
        assert_eq!(
            read_response(&write_response(&granted)).unwrap(),
            Some((granted, 8))
        );
        let rejected = Response::rejected();
        assert_eq!(write_response(&rejected), [0, 91, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            read_response(&write_response(&rejected)).unwrap(),
            Some((rejected, 8))
        );
    }

    #[test]
    fn a_truncated_or_wrong_reply_is_told_apart() {
        let written = write_response(&Response::granted("192.0.2.7:443".parse().unwrap()));
        for len in 0..written.len() {
            assert_eq!(read_response(&written[..len]), Ok(None), "{len}");
        }
        assert_eq!(
            read_response(&[5, 90, 0, 0, 0, 0, 0, 0]),
            Err(Wire::invalid("expected SOCKS4 response version 0, got 5"))
        );
    }

    #[test]
    fn an_ipv6_destination_is_written_as_0_0_0_1_with_its_text() {
        let request = Request {
            command: COMMAND_CONNECT,
            destination: socket("[2001:db8::1]:80"),
            username: String::new(),
        };
        let written = write_request(&request).unwrap();
        assert_eq!(written[..8], [4, 1, 0, 80, 0, 0, 0, 1]);
        assert_eq!(&written[9..], b"2001:db8::1\0");
        // sing-box parses the name back with `ParseSocksaddrHostPort`, which takes a literal.
        let (read, _) = read_request(&written).unwrap().unwrap();
        assert_eq!(read.destination, socket("[2001:db8::1]:80"));
    }
}
