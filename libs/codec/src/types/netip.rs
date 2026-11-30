use std::fmt;
use std::net::{IpAddr as StdIpAddr, Ipv4Addr, Ipv6Addr};

use ours_json::{Node, Value};

use crate::{Cx, Decode, Encode, Result};

/// Go's `netip.Addr`: an IPv4 or IPv6 address, an IPv6 address may carry a zone. The zero
/// value is the invalid address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpAddr {
    #[default]
    Invalid,
    V4(Ipv4Addr),
    V6(Ipv6Addr, Option<Box<str>>),
}

impl IpAddr {
    /// Go's `netip.ParseAddr`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let error = |message: &str| format!("`{s}` {message}");
        if s.is_empty() {
            return Err("an empty IP address".to_string());
        }
        if !s.contains(':') {
            return s
                .parse::<Ipv4Addr>()
                .map(IpAddr::V4)
                .map_err(|_| error("is not an IP address"));
        }
        let (address, zone) = match s.split_once('%') {
            Some((_, "")) => return Err(error("has an empty zone after `%`")),
            Some((address, zone)) => (address, Some(zone.into())),
            None => (s, None),
        };
        address
            .parse::<Ipv6Addr>()
            .map(|ip| IpAddr::V6(ip, zone))
            .map_err(|_| error("is not an IP address"))
    }

    pub fn is_valid(&self) -> bool {
        !matches!(self, IpAddr::Invalid)
    }

    pub fn bit_len(&self) -> u8 {
        match self {
            IpAddr::Invalid => 0,
            IpAddr::V4(_) => 32,
            IpAddr::V6(..) => 128,
        }
    }

    pub fn to_std(&self) -> Option<StdIpAddr> {
        match self {
            IpAddr::Invalid => None,
            IpAddr::V4(ip) => Some(StdIpAddr::V4(*ip)),
            IpAddr::V6(ip, _) => Some(StdIpAddr::V6(*ip)),
        }
    }

    pub fn without_zone(&self) -> IpAddr {
        match self {
            IpAddr::V6(ip, Some(_)) => IpAddr::V6(*ip, None),
            other => other.clone(),
        }
    }

    // `netip.Addr.MarshalText`: the invalid address is the empty string.
    fn text(&self) -> String {
        if self.is_valid() {
            self.to_string()
        } else {
            String::new()
        }
    }
}

/// Go's `netip.Addr.String`; RFC 5952 for IPv6, which is also how Rust prints it.
impl fmt::Display for IpAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpAddr::Invalid => f.write_str("invalid IP"),
            IpAddr::V4(ip) => write!(f, "{ip}"),
            IpAddr::V6(ip, zone) => {
                write!(f, "{ip}")?;
                if let Some(zone) = zone {
                    write!(f, "%{zone}")?;
                }
                Ok(())
            }
        }
    }
}

/// Go's `netip.Prefix`: an address and a prefix length. The address is not masked.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IpPrefix {
    pub addr: IpAddr,
    pub bits: u8,
}

impl IpPrefix {
    /// Go's `netip.PrefixFrom` for a length within range; it drops the zone.
    pub fn from_addr(addr: &IpAddr, bits: u8) -> Self {
        IpPrefix {
            addr: addr.without_zone(),
            bits,
        }
    }

    /// Go's `netip.ParsePrefix`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let error = |message: &str| format!("`{s}` is not an address prefix: {message}");
        let Some((address, bits)) = s.rsplit_once('/') else {
            return Err(error("no `/length`"));
        };
        let addr = IpAddr::parse(address).map_err(|message| error(&message))?;
        if matches!(addr, IpAddr::V6(_, Some(_))) {
            return Err(error("a prefix has no IPv6 zone"));
        }
        let bad_bits = || error(&format!("the length `{bits}` is not a number"));
        if bits.len() > 1 && !(b'1'..=b'9').contains(&bits.as_bytes()[0]) {
            return Err(bad_bits());
        }
        if bits.is_empty() || !bits.bytes().all(|c| c.is_ascii_digit()) {
            return Err(bad_bits());
        }
        let bits: u32 = bits.parse().map_err(|_| bad_bits())?;
        if bits > u32::from(addr.bit_len()) {
            return Err(error(&format!("the length is 0 to {}", addr.bit_len())));
        }
        Ok(IpPrefix {
            addr,
            bits: bits as u8,
        })
    }

    pub fn is_valid(&self) -> bool {
        self.addr.is_valid()
    }

    fn text(&self) -> String {
        if self.is_valid() {
            self.to_string()
        } else {
            String::new()
        }
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.is_valid() {
            return f.write_str("invalid Prefix");
        }
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

/// Go's `netip.AddrPort`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IpAddrPort {
    pub addr: IpAddr,
    pub port: u16,
}

impl IpAddrPort {
    /// Go's `netip.ParseAddrPort`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let Some((mut address, port)) = s.rsplit_once(':') else {
            return Err("not an ip:port".to_string());
        };
        if address.is_empty() {
            return Err("no IP".to_string());
        }
        if port.is_empty() {
            return Err("no port".to_string());
        }
        let bracketed = address.starts_with('[');
        if bracketed {
            if address.len() < 2 || !address.ends_with(']') {
                return Err("missing ]".to_string());
            }
            address = &address[1..address.len() - 1];
        }
        let port = port
            .bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| port.parse::<u16>().ok())
            .flatten()
            .ok_or_else(|| format!("`{s}`: `{port}` is not a port (0 to 65535)"))?;
        let addr = IpAddr::parse(address)?;
        match (&addr, bracketed) {
            (IpAddr::V4(_), true) => Err(format!(
                "invalid ip:port {s:?}, square brackets can only be used with IPv6 addresses"
            )),
            (IpAddr::V6(..), false) => Err(format!(
                "invalid ip:port {s:?}, IPv6 addresses must be surrounded by square brackets"
            )),
            _ => Ok(IpAddrPort { addr, port }),
        }
    }
}

impl fmt::Display for IpAddrPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.addr {
            IpAddr::Invalid => Ok(()),
            IpAddr::V4(_) => write!(f, "{}:{}", self.addr, self.port),
            IpAddr::V6(..) => write!(f, "[{}]:{}", self.addr, self.port),
        }
    }
}

// The badoption types implement json.Unmarshaler: `null` reaches them as an empty string.
fn unmarshaler_text<'a>(node: &'a Node, cx: &Cx) -> Result<&'a str> {
    match &node.value {
        Value::String(text) => Ok(text),
        Value::Null => Ok(""),
        _ => Err(cx.type_error(node, "string")),
    }
}

// The netip types implement encoding.TextUnmarshaler: `null` leaves them untouched and the
// empty string is their zero value.
fn text_unmarshaler<'a>(node: &'a Node, cx: &Cx) -> Result<Option<&'a str>> {
    match &node.value {
        Value::String(text) => Ok(Some(text)),
        Value::Null => Ok(None),
        _ => Err(cx.type_error(node, "string")),
    }
}

/// `badoption.Addr`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Addr(pub IpAddr);

impl Decode for Addr {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let text = unmarshaler_text(node, cx)?;
        self.0 = IpAddr::parse(text).map_err(|message| cx.error(node, message))?;
        Ok(())
    }
}

impl Encode for Addr {
    fn encode(&self) -> Value {
        Value::String(self.0.to_string())
    }
}

/// `badoption.Prefix`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Prefix(pub IpPrefix);

impl Decode for Prefix {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let text = unmarshaler_text(node, cx)?;
        self.0 = IpPrefix::parse(text).map_err(|message| cx.error(node, message))?;
        Ok(())
    }
}

impl Encode for Prefix {
    fn encode(&self) -> Value {
        Value::String(self.0.to_string())
    }
}

/// `badoption.Prefixable`: a prefix, or an address taken as a full-length prefix.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Prefixable(pub IpPrefix);

impl Decode for Prefixable {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let text = unmarshaler_text(node, cx)?;
        self.0 = match IpPrefix::parse(text) {
            Ok(prefix) => prefix,
            Err(prefix_error) => match IpAddr::parse(text) {
                Ok(addr) => IpPrefix::from_addr(&addr, addr.bit_len()),
                Err(_) => return Err(cx.error(node, prefix_error)),
            },
        };
        Ok(())
    }
}

impl Encode for Prefixable {
    fn encode(&self) -> Value {
        let prefix = &self.0;
        if prefix.bits == prefix.addr.bit_len() {
            Value::String(prefix.addr.to_string())
        } else {
            Value::String(prefix.to_string())
        }
    }
}

impl Decode for IpAddr {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match text_unmarshaler(node, cx)? {
            None => Ok(()),
            Some("") => {
                *self = IpAddr::Invalid;
                Ok(())
            }
            Some(text) => {
                *self = IpAddr::parse(text).map_err(|message| cx.error(node, message))?;
                Ok(())
            }
        }
    }
}

impl Encode for IpAddr {
    fn encode(&self) -> Value {
        Value::String(self.text())
    }
}

impl Decode for IpPrefix {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match text_unmarshaler(node, cx)? {
            None => Ok(()),
            Some("") => {
                *self = IpPrefix::default();
                Ok(())
            }
            Some(text) => {
                *self = IpPrefix::parse(text).map_err(|message| cx.error(node, message))?;
                Ok(())
            }
        }
    }
}

impl Encode for IpPrefix {
    fn encode(&self) -> Value {
        Value::String(self.text())
    }
}

impl Decode for IpAddrPort {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match text_unmarshaler(node, cx)? {
            None => Ok(()),
            Some("") => {
                *self = IpAddrPort::default();
                Ok(())
            }
            Some(text) => {
                *self = IpAddrPort::parse(text).map_err(|message| cx.error(node, message))?;
                Ok(())
            }
        }
    }
}

impl Encode for IpAddrPort {
    fn encode(&self) -> Value {
        Value::String(self.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_print_like_go() {
        let cases = [
            ("1.2.3.4", "1.2.3.4"),
            ("::ffff:1.2.3.4", "::ffff:1.2.3.4"),
            ("::1.2.3.4", "::102:304"),
            ("2001:0db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
            ("1:0:2:3:4:5:6:7", "1:0:2:3:4:5:6:7"),
            ("1:0:0:0:0:0:0:0", "1::"),
            ("0:0:0:0:0:0:0:1", "::1"),
            ("::", "::"),
            ("FE80::1%eth0", "fe80::1%eth0"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                IpAddr::parse(input).unwrap().to_string(),
                expected,
                "{input}"
            );
        }
        for input in [
            "",
            "01.2.3.4",
            "1.2.3",
            "256.1.1.1",
            "1.2.3.4%eth0",
            "fe80::1%",
            "::ffff:01.2.3.4",
            "1::2::3",
        ] {
            assert!(IpAddr::parse(input).is_err(), "{input}");
        }
    }

    #[test]
    fn prefixes_like_go() {
        assert_eq!(
            IpPrefix::parse("1.2.3.4/8").unwrap().to_string(),
            "1.2.3.4/8"
        );
        assert_eq!(IpPrefix::parse("::/0").unwrap().to_string(), "::/0");
        for input in [
            "1.2.3.4",
            "1.2.3.4/33",
            "1.2.3.4/08",
            "1.2.3.4/+8",
            "1.2.3.4/",
            "fe80::1%eth0/64",
            "::/129",
        ] {
            assert!(IpPrefix::parse(input).is_err(), "{input}");
        }
        assert_eq!(IpPrefix::parse("1.2.3.4/0").unwrap().bits, 0);
    }

    #[test]
    fn addr_ports_like_go() {
        assert_eq!(
            IpAddrPort::parse("1.2.3.4:080").unwrap().to_string(),
            "1.2.3.4:80"
        );
        assert_eq!(
            IpAddrPort::parse("[::1]:53").unwrap().to_string(),
            "[::1]:53"
        );
        for input in [
            "1.2.3.4",
            "[1.2.3.4]:80",
            "::1:53",
            "1.2.3.4:+80",
            "1.2.3.4:65536",
            ":80",
            "1.2.3.4:",
        ] {
            assert!(IpAddrPort::parse(input).is_err(), "{input}");
        }
    }
}
