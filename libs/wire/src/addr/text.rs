//! Addresses written as text, `host:port`: Hysteria's requests, HTTP's authorities, the host a
//! SOCKS4a request or a URL names. An IPv6 address stands in brackets when a port follows it, and
//! a host that spells an address is that address, as sing's `M.ParseSocksaddrHostPort` reads it.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use super::{Address, Host};

/// The address `host` spells, or the domain it names, as sing's `M.ParseSocksaddrHostPort` reads
/// it: brackets come off an address and stay on a domain, and an IPv4-mapped IPv6 address stays
/// IPv6. A zone (`fe80::1%eth0`) is not part of an address here, so such a host is a domain.
pub fn host(host: &str) -> Host<'_> {
    let spelled = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    match spelled.parse::<IpAddr>() {
        Ok(ip) => Host::Ip(ip),
        Err(_) => Host::Domain(host),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A `[` without its `]`.
    Unclosed,
    /// Something other than `:port` after the `]`.
    AfterBracket,
    /// A colon in the host out of brackets, and the host is no IPv6 address.
    TooManyColons,
    /// A bracket, a space or an ASCII control character in the host.
    InvalidHost,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unclosed => f.write_str("missing ']'"),
            Error::AfterBracket => f.write_str("unexpected text after ']'"),
            Error::TooManyColons => f.write_str("too many colons"),
            Error::InvalidHost => f.write_str("bracket, space or control character in the host"),
        }
    }
}

impl std::error::Error for Error {}

/// Splits `host`, `host:port`, `[host]` or `[host]:port` into the host, out of its brackets, and
/// the port as written. Without brackets the port is what follows the last colon, and a host
/// with a colon of its own must be an IPv6 address: `2001:db8::1` is refused as Go's
/// `net.SplitHostPort` refuses it, while `::ffff:192.0.2.7:80` is that address at port 80. So is
/// a host with a bracket left in it, and here one with a space or a control character too.
pub fn split(text: &str) -> Result<(&str, Option<&str>), Error> {
    let (host, port) = split_port(text)?;
    if host
        .bytes()
        .any(|byte| byte <= b' ' || matches!(byte, 0x7f | b'[' | b']'))
    {
        return Err(Error::InvalidHost);
    }
    Ok((host, port))
}

fn split_port(text: &str) -> Result<(&str, Option<&str>), Error> {
    if let Some(bracketed) = text.strip_prefix('[') {
        let (host, after) = bracketed.split_once(']').ok_or(Error::Unclosed)?;
        return match after {
            "" => Ok((host, None)),
            after => match after.strip_prefix(':') {
                Some(port) => Ok((host, Some(port))),
                None => Err(Error::AfterBracket),
            },
        };
    }
    match text.rsplit_once(':') {
        Some((host, _)) if host.contains(':') && host.parse::<Ipv6Addr>().is_err() => {
            Err(Error::TooManyColons)
        }
        Some((host, port)) => Ok((host, Some(port))),
        None => Ok((text, None)),
    }
}

/// The port `text` names: decimal digits and nothing else, as Go's `strconv.ParseUint(text, 10,
/// 16)` takes it, so no sign, space or empty port.
pub fn port(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// An address as text writes its host: without brackets.
impl fmt::Display for Host<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Ip(ip) => ip.fmt(f),
            Host::Domain(name) => f.write_str(name),
        }
    }
}

/// `host:port`, a host with a colon (an IPv6 address, a domain with a zone) in brackets
/// (`net.JoinHostPort`).
impl fmt::Display for Address<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.host {
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]:{}", self.port),
            Host::Domain(name) if name.contains(':') => write!(f, "[{name}]:{}", self.port),
            host => write!(f, "{host}:{}", self.port),
        }
    }
}
