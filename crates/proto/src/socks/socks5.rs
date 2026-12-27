//! SOCKS5 as sing-box reads and writes it (`sing/protocol/socks/socks5`), response codes
//! included.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ours_api::Destination;
use ours_wire::addr::Variant;

use crate::socks::wire::{Reader, Wire};

/// The version byte of every SOCKS5 message.
pub const VERSION: u8 = 5;

/// No authentication required.
pub const AUTH_NONE: u8 = 0x00;
/// GSSAPI, which sing-box does not offer.
pub const AUTH_GSSAPI: u8 = 0x01;
/// Username and password, RFC 1929.
pub const AUTH_USERNAME_PASSWORD: u8 = 0x02;
/// No method the server accepts.
pub const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

/// The status a username and password were accepted with.
pub const AUTH_STATUS_SUCCESS: u8 = 0x00;
/// The status they were refused with.
pub const AUTH_STATUS_FAILURE: u8 = 0x01;

pub const COMMAND_CONNECT: u8 = 0x01;
pub const COMMAND_BIND: u8 = 0x02;
pub const COMMAND_UDP_ASSOCIATE: u8 = 0x03;

pub const REPLY_SUCCESS: u8 = 0;
pub const REPLY_FAILURE: u8 = 1;
pub const REPLY_NOT_ALLOWED: u8 = 2;
pub const REPLY_NETWORK_UNREACHABLE: u8 = 3;
pub const REPLY_HOST_UNREACHABLE: u8 = 4;
pub const REPLY_CONNECTION_REFUSED: u8 = 5;
pub const REPLY_TTL_EXPIRED: u8 = 6;
pub const REPLY_UNSUPPORTED: u8 = 7;
pub const REPLY_ADDRESS_TYPE_UNSUPPORTED: u8 = 8;

/// The longest username or password RFC 1929 carries, and the longest greeting.
pub const MAX_AUTH_MESSAGE: usize = 3 + 2 * 255;

/// The greeting: the version and the methods the client offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthRequest {
    pub methods: Vec<u8>,
}

pub fn read_auth_request(data: &[u8]) -> Result<Option<(AuthRequest, usize)>, Wire> {
    match read_auth_request_at(data) {
        Ok(read) => Ok(Some(read)),
        Err(Wire::Incomplete) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_auth_request_at(data: &[u8]) -> Result<(AuthRequest, usize), Wire> {
    let mut reader = Reader::new(data);
    reader.check(|version| match version {
        VERSION => Ok(()),
        other => Err(Wire::invalid(format!(
            "expected SOCKS version 5, got {other}"
        ))),
    })?;
    reader.byte()?;
    let methods = reader.byte()?;
    let methods = reader.bytes(usize::from(methods))?.to_vec();
    Ok((AuthRequest { methods }, reader.used()))
}

pub fn write_auth_request(request: &AuthRequest) -> io::Result<Vec<u8>> {
    let methods = u8::try_from(request.methods.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many authentication methods",
        )
    })?;
    let mut out = Vec::with_capacity(2 + request.methods.len());
    out.push(VERSION);
    out.push(methods);
    out.extend_from_slice(&request.methods);
    Ok(out)
}

pub fn read_auth_response(data: &[u8]) -> Result<Option<(u8, usize)>, Wire> {
    match read_auth_response_at(data) {
        Ok(read) => Ok(Some(read)),
        Err(Wire::Incomplete) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_auth_response_at(data: &[u8]) -> Result<(u8, usize), Wire> {
    let mut reader = Reader::new(data);
    reader.check(|version| match version {
        VERSION => Ok(()),
        other => Err(Wire::invalid(format!(
            "expected SOCKS version 5, got {other}"
        ))),
    })?;
    reader.byte()?;
    let method = reader.byte()?;
    Ok((method, reader.used()))
}

pub fn write_auth_response(method: u8) -> [u8; 2] {
    [VERSION, method]
}

/// A username and password, after RFC 1929's one-byte version 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Auth {
    pub username: String,
    pub password: String,
}

pub fn read_auth(data: &[u8]) -> Result<Option<(Auth, usize)>, Wire> {
    match read_auth_at(data) {
        Ok(read) => Ok(Some(read)),
        Err(Wire::Incomplete) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_auth_at(data: &[u8]) -> Result<(Auth, usize), Wire> {
    let mut reader = Reader::new(data);
    reader.check(|version| match version {
        1 => Ok(()),
        other => Err(Wire::invalid(format!(
            "expected password request version 1, got {other}"
        ))),
    })?;
    reader.byte()?;
    let username = reader.string()?;
    let password = reader.string()?;
    Ok((Auth { username, password }, reader.used()))
}

pub fn write_auth(auth: &Auth) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(MAX_AUTH_MESSAGE);
    out.push(1);
    write_string(&mut out, &auth.username, "username")?;
    write_string(&mut out, &auth.password, "password")?;
    Ok(out)
}

fn write_string(out: &mut Vec<u8>, string: &str, what: &str) -> io::Result<()> {
    let len = u8::try_from(string.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("{what} too long")))?;
    out.push(len);
    out.extend_from_slice(string.as_bytes());
    Ok(())
}

/// Reads the status of a username and password; `None` when the bytes so far are not all of it.
pub fn read_auth_status(data: &[u8]) -> Result<Option<(u8, usize)>, Wire> {
    match read_auth_status_at(data) {
        Ok(read) => Ok(Some(read)),
        Err(Wire::Incomplete) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_auth_status_at(data: &[u8]) -> Result<(u8, usize), Wire> {
    let mut reader = Reader::new(data);
    reader.check(|version| match version {
        1 => Ok(()),
        other => Err(Wire::invalid(format!(
            "expected password response version 1, got {other}"
        ))),
    })?;
    reader.byte()?;
    let status = reader.byte()?;
    Ok((status, reader.used()))
}

pub fn write_auth_status(status: u8) -> [u8; 2] {
    [1, status]
}

/// A request: what to do and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub command: u8,
    pub destination: Destination,
}

/// The most a request can take: the fixed part and the longest address.
pub const MAX_REQUEST: usize = 3 + 1 + 255 + 2;

pub fn read_request(data: &[u8]) -> Result<Option<(Request, usize)>, Wire> {
    match read_request_at(data) {
        Ok(read) => Ok(Some(read)),
        Err(Wire::Incomplete) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_request_at(data: &[u8]) -> Result<(Request, usize), Wire> {
    let mut reader = Reader::new(data);
    reader.check(|version| match version {
        VERSION => Ok(()),
        other => Err(Wire::invalid(format!(
            "expected SOCKS version 5, got {other}"
        ))),
    })?;
    reader.byte()?;
    let command = reader.byte()?;
    reader.byte()?;
    let rest = &data[reader.used()..];
    let (destination, used) = Destination::read(Variant::SOCKS5, rest)?.ok_or(Wire::Incomplete)?;
    Ok((
        Request {
            command,
            destination,
        },
        reader.used() + used,
    ))
}

pub fn write_request(request: &Request) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(MAX_REQUEST);
    out.push(VERSION);
    out.push(request.command);
    out.push(0);
    request.destination.write(Variant::SOCKS5, &mut out)?;
    Ok(out)
}

/// A reply: whether the request worked and, where it says so, the address the connection or the
/// associate socket uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub reply_code: u8,
    pub bind: Option<SocketAddr>,
}

impl Response {
    /// The reply sing-box writes for a failure: no address at all, which reads as `0.0.0.0:0`.
    pub fn failure(reply_code: u8) -> Response {
        Response {
            reply_code,
            bind: None,
        }
    }

    /// The reply sing-box writes when the request worked, naming the address it went to.
    pub fn success(bind: SocketAddr) -> Response {
        Response {
            reply_code: REPLY_SUCCESS,
            bind: Some(bind),
        }
    }
}

pub fn write_response(response: &Response) -> Vec<u8> {
    // sing-box writes `0.0.0.0` for an unset bind, with the port left zero.
    let bind = response
        .bind
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let mut out = Vec::with_capacity(MAX_REQUEST);
    out.push(VERSION);
    out.push(response.reply_code);
    out.push(0);
    let destination = Destination::Socket(bind);
    destination
        .write(Variant::SOCKS5, &mut out)
        .expect("a socket address always fits");
    out
}

pub fn read_response(data: &[u8]) -> Result<Option<(Response, usize)>, Wire> {
    match read_response_at(data) {
        Ok(read) => Ok(Some(read)),
        Err(Wire::Incomplete) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_response_at(data: &[u8]) -> Result<(Response, usize), Wire> {
    let mut reader = Reader::new(data);
    reader.check(|version| match version {
        VERSION => Ok(()),
        other => Err(Wire::invalid(format!(
            "expected SOCKS version 5, got {other}"
        ))),
    })?;
    reader.byte()?;
    let reply_code = reader.byte()?;
    reader.byte()?;
    let rest = &data[reader.used()..];
    let (destination, used) = Destination::read(Variant::SOCKS5, rest)?.ok_or(Wire::Incomplete)?;
    let bind = match destination {
        Destination::Socket(addr) => addr,
        // A reply naming a domain is not something sing-box answers; the caller cannot dial it.
        Destination::Domain(domain, port) => {
            return Err(Wire::invalid(format!(
                "reply names the domain {domain}:{port}"
            )));
        }
    };
    Ok((
        Response {
            reply_code,
            bind: Some(bind),
        },
        reader.used() + used,
    ))
}

/// A UDP datagram as a SOCKS5 associate socket frames it: two reserved bytes, the fragment byte
/// and the destination address, which sing-box writes as zeroes and never reads.
pub fn read_datagram(data: &[u8]) -> Result<Option<(Destination, usize)>, Wire> {
    match read_datagram_at(data) {
        Ok(read) => Ok(Some(read)),
        Err(Wire::Incomplete) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_datagram_at(data: &[u8]) -> Result<(Destination, usize), Wire> {
    let mut reader = Reader::new(data);
    reader.bytes(3)?;
    let rest = &data[reader.used()..];
    let (destination, used) = Destination::read(Variant::SOCKS5, rest)?.ok_or(Wire::Incomplete)?;
    Ok((destination, reader.used() + used))
}

pub fn write_datagram(out: &mut Vec<u8>, destination: &Destination) -> io::Result<()> {
    out.extend_from_slice(&[0, 0, 0]);
    Ok(destination.write(Variant::SOCKS5, out)?)
}

/// The destination a client puts in its UDP ASSOCIATE request: sing-box's `ClientHandshake5`
/// replaces the address with one the server can read as "wherever I send from", keeping the
/// family: a private address becomes loopback of the other family, a global one the unspecified
/// address of its own, and anything else the unspecified IPv6 address.
pub fn associate_request(destination: &Destination) -> Destination {
    let address = match destination {
        Destination::Socket(addr) if is_private(addr.ip()) => {
            if addr.is_ipv6() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            }
        }
        Destination::Socket(addr) if is_global_unicast(addr.ip()) => {
            if addr.is_ipv6() {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            }
        }
        _ => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    Destination::Socket(SocketAddr::new(address, 0))
}

/// `netip.Addr.IsPrivate`: RFC 1918 for IPv4, `fc00::/7` for IPv6.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private(),
        IpAddr::V6(ip) => ip.segments()[0] & 0xfe00 == 0xfc00,
    }
}

/// `netip.Addr.IsGlobalUnicast`, which counts private addresses and refuses `0.0.0.0`,
/// `255.255.255.255`, loopback, multicast and link-local.
fn is_global_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_unspecified()
                && !ip.is_broadcast()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_link_local()
        }
        IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unicast_link_local()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn socket(addr: &str) -> Destination {
        Destination::Socket(addr.parse().unwrap())
    }

    #[test]
    fn the_greeting_lists_the_methods() {
        let request = AuthRequest {
            methods: vec![AUTH_NONE, AUTH_USERNAME_PASSWORD],
        };
        assert_eq!(write_auth_request(&request).unwrap(), [5, 2, 0, 2]);
        assert_eq!(
            read_auth_request(&[5, 2, 0, 2]).unwrap(),
            Some((request, 4))
        );
        // A greeting with no method is one byte shorter and still read.
        assert_eq!(
            read_auth_request(&[5, 0]).unwrap(),
            Some((
                AuthRequest {
                    methods: Vec::new()
                },
                2
            ))
        );
    }

    #[test]
    fn a_greeting_of_the_wrong_version_or_truncated_is_told_apart() {
        assert_eq!(
            read_auth_request(&[4, 1, 0]),
            Err(Wire::invalid("expected SOCKS version 5, got 4"))
        );
        assert_eq!(read_auth_request(&[5, 2, 0]), Ok(None));
        assert_eq!(read_auth_request(&[]), Ok(None));
    }

    #[test]
    fn the_method_chosen_is_two_bytes() {
        assert_eq!(write_auth_response(AUTH_NO_ACCEPTABLE), [5, 0xff]);
        assert_eq!(
            read_auth_response(&[5, 2]).unwrap(),
            Some((AUTH_USERNAME_PASSWORD, 2))
        );
        assert_eq!(read_auth_response(&[5]), Ok(None));
        assert_eq!(
            read_auth_response(&[1, 2]),
            Err(Wire::invalid("expected SOCKS version 5, got 1"))
        );
    }

    #[test]
    fn a_username_and_password_are_length_prefixed() {
        let auth = Auth {
            username: "alice".into(),
            password: "s3cret".into(),
        };
        assert_eq!(
            write_auth(&auth).unwrap(),
            [&[1u8, 5][..], b"alice", &[6u8][..], b"s3cret"].concat()
        );
        assert_eq!(
            read_auth(&write_auth(&auth).unwrap()).unwrap(),
            Some((auth, 14))
        );
    }

    #[test]
    fn empty_credentials_and_the_longest_ones_round_trip() {
        for auth in [
            Auth {
                username: String::new(),
                password: String::new(),
            },
            Auth {
                username: "u".repeat(255),
                password: "p".repeat(255),
            },
        ] {
            let written = write_auth(&auth).unwrap();
            assert_eq!(read_auth(&written).unwrap(), Some((auth, written.len())));
        }
        let auth = Auth {
            username: "u".repeat(256),
            password: String::new(),
        };
        assert_eq!(
            write_auth(&auth).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn authentication_truncation_and_errors() {
        let written = write_auth(&Auth {
            username: "alice".into(),
            password: "pw".into(),
        })
        .unwrap();
        for len in 0..written.len() {
            assert_eq!(read_auth(&written[..len]), Ok(None), "{len}");
        }
        assert_eq!(
            read_auth(&[2, 0, 0]),
            Err(Wire::invalid("expected password request version 1, got 2"))
        );
        assert_eq!(
            read_auth(&[1, 2, 0xff, 0xfe, 0]),
            Err(Wire::invalid("string is not UTF-8"))
        );
    }

    #[test]
    fn the_authentication_status_is_two_bytes() {
        assert_eq!(write_auth_status(AUTH_STATUS_FAILURE), [1, 1]);
        assert_eq!(
            read_auth_status(&[1, 0]).unwrap(),
            Some((AUTH_STATUS_SUCCESS, 2))
        );
        assert_eq!(read_auth_status(&[1]), Ok(None));
        assert_eq!(
            read_auth_status(&[5, 0]),
            Err(Wire::invalid("expected password response version 1, got 5"))
        );
    }

    #[test]
    fn a_connect_request_carries_an_address() {
        let request = Request {
            command: COMMAND_CONNECT,
            destination: socket("192.0.2.7:443"),
        };
        assert_eq!(
            write_request(&request).unwrap(),
            [5, 1, 0, 1, 192, 0, 2, 7, 1, 187]
        );
        assert_eq!(
            read_request(&write_request(&request).unwrap()).unwrap(),
            Some((request, 10))
        );
    }

    #[test]
    fn every_address_type_and_command_survive_a_request() {
        for command in [COMMAND_CONNECT, COMMAND_BIND, COMMAND_UDP_ASSOCIATE] {
            for destination in [
                socket("192.0.2.7:443"),
                socket("[2001:db8::1]:53"),
                Destination::Domain(Arc::from("example.com"), 8080),
            ] {
                let request = Request {
                    command,
                    destination,
                };
                let written = write_request(&request).unwrap();
                assert_eq!(
                    read_request(&written).unwrap(),
                    Some((request, written.len()))
                );
            }
        }
    }

    #[test]
    fn a_request_truncated_anywhere_is_incomplete() {
        let request = Request {
            command: COMMAND_UDP_ASSOCIATE,
            destination: Destination::Domain(Arc::from("example.com"), 1),
        };
        let written = write_request(&request).unwrap();
        for len in 0..written.len() {
            assert_eq!(read_request(&written[..len]), Ok(None), "{len}");
        }
        assert_eq!(
            read_request(&[5, 1, 0, 9, 1, 2, 3, 4, 0, 80]),
            Err(Wire::invalid("unknown address type: 9"))
        );
    }

    #[test]
    fn the_reserved_byte_is_read_and_ignored() {
        let (request, _) = read_request(&[5, 1, 0xaa, 1, 127, 0, 0, 1, 0, 80])
            .unwrap()
            .unwrap();
        assert_eq!(
            request,
            Request {
                command: COMMAND_CONNECT,
                destination: socket("127.0.0.1:80")
            }
        );
    }

    #[test]
    fn a_success_reply_names_the_bind_and_a_failure_writes_zeroes() {
        let success = Response::success("192.0.2.7:443".parse().unwrap());
        assert_eq!(write_response(&success), [5, 0, 0, 1, 192, 0, 2, 7, 1, 187]);
        assert_eq!(
            read_response(&write_response(&success)).unwrap(),
            Some((success, 10))
        );
        let failure = Response::failure(REPLY_CONNECTION_REFUSED);
        assert_eq!(write_response(&failure), [5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
        // An unset bind, which the reference writes for a refusal, reads as `0.0.0.0:0`.
        let read = read_response(&write_response(&Response {
            reply_code: REPLY_FAILURE,
            bind: None,
        }))
        .unwrap()
        .unwrap()
        .0;
        assert_eq!(read.bind, Some("0.0.0.0:0".parse().unwrap()));
    }

    #[test]
    fn a_reply_naming_a_domain_is_refused() {
        // sing-box's own server never writes one, so a client cannot dial it.
        let written = [5u8, 0, 0, 3, 2, b'h', b'i', 0, 80];
        assert_eq!(
            read_response(&written),
            Err(Wire::invalid("reply names the domain hi:80"))
        );
    }

    #[test]
    fn datagrams_are_framed_with_three_reserved_bytes() {
        let mut out = Vec::new();
        write_datagram(&mut out, &Destination::Domain(Arc::from("example.com"), 53)).unwrap();
        assert_eq!(
            out,
            [
                &[0u8, 0, 0, 3, 11][..],
                b"example.com",
                &53u16.to_be_bytes()
            ]
            .concat()
        );
        assert_eq!(
            read_datagram(&out).unwrap(),
            Some((Destination::Domain(Arc::from("example.com"), 53), out.len()))
        );
        // Fragment bytes other than zero are read and ignored, as sing-box does.
        let mut fragmented = out.clone();
        fragmented[2] = 1;
        assert_eq!(read_datagram(&fragmented).unwrap().unwrap().1, out.len());
    }

    #[test]
    fn a_datagram_truncated_anywhere_is_incomplete() {
        let mut out = Vec::new();
        write_datagram(&mut out, &socket("[2001:db8::1]:53")).unwrap();
        for len in 0..out.len() {
            assert_eq!(read_datagram(&out[..len]), Ok(None), "{len}");
        }
        assert!(read_datagram(&[0, 0, 0, 9]).is_err());
    }

    #[test]
    fn an_associate_request_follows_the_reference() {
        // A private address becomes loopback of the other family, as sing-box maps it.
        assert_eq!(associate_request(&socket("10.0.0.1:53")), socket("[::1]:0"));
        assert_eq!(
            associate_request(&socket("[fd00::1]:53")),
            socket("127.0.0.1:0")
        );
        // A global one, the unspecified address of its own family.
        assert_eq!(
            associate_request(&socket("203.0.113.7:53")),
            socket("0.0.0.0:0")
        );
        assert_eq!(
            associate_request(&socket("[2001:db8::7]:53")),
            socket("[::]:0")
        );
        // Anything else, loopback and a domain among it, the unspecified IPv6 address.
        for other in [
            "127.0.0.1:53",
            "0.0.0.0:53",
            "255.255.255.255:53",
            "224.0.0.251:53",
            "169.254.1.1:53",
        ] {
            assert_eq!(associate_request(&socket(other)), socket("[::]:0"));
        }
        // Both give `[::]` for an IPv6 address, so what is global is asked directly.
        for (address, global) in [
            ("2001:db8::7", true),
            ("fec0::1", true),
            ("::", false),
            ("::1", false),
            ("ff02::fb", false),
            ("fe80::1", false),
        ] {
            assert_eq!(
                is_global_unicast(address.parse().unwrap()),
                global,
                "{address}"
            );
        }
        assert_eq!(
            associate_request(&Destination::Domain(Arc::from("example.com"), 53)),
            socket("[::]:0")
        );
    }
}
