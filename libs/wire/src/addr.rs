//! Addresses in the binary layouts proxy protocols share: a type byte, the address and a
//! big-endian port, the port first in VMess's. SOCKS5, Shadowsocks, Trojan, sing-mux and sing's
//! UDP-over-TCP write the SOCKS5 layout; VLESS, mux.cool and XUDP VMess's; TUIC its own. They
//! differ in what they make of the edge cases too, and a [`Variant`] says which.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub mod text;

pub const IPV4: u8 = 0x01;
pub const DOMAIN: u8 = 0x03;
pub const IPV6: u8 = 0x04;

/// The longest domain the layout carries: its length is one byte.
pub const MAX_DOMAIN: usize = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host<'a> {
    Ip(IpAddr),
    Domain(&'a str),
}

/// An address borrowed from the bytes it was read from, or from what is about to be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address<'a> {
    pub host: Host<'a>,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnknownType(u8),
    EmptyDomain,
    DomainNotUtf8,
    /// Only writing: the domain does not fit its length byte.
    DomainTooLong,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnknownType(kind) => write!(f, "unknown address type: {kind}"),
            Error::EmptyDomain => f.write_str("empty domain"),
            Error::DomainNotUtf8 => f.write_str("domain is not UTF-8"),
            Error::DomainTooLong => f.write_str("domain too long"),
        }
    }
}

impl std::error::Error for Error {}

/// A refused write is the caller's input; anything else is data that is not an address.
impl From<Error> for std::io::Error {
    fn from(error: Error) -> std::io::Error {
        let kind = match error {
            Error::DomainTooLong => std::io::ErrorKind::InvalidInput,
            _ => std::io::ErrorKind::InvalidData,
        };
        std::io::Error::new(kind, error.to_string())
    }
}

/// The type bytes and where the port goes (sing's `M.NewSerializer`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub ipv4: u8,
    pub domain: u8,
    pub ipv6: u8,
    /// The type byte of "no address": it stands alone, without a port.
    pub none: Option<u8>,
    pub port_first: bool,
}

impl Layout {
    pub const SOCKS: Layout = Layout {
        ipv4: IPV4,
        domain: DOMAIN,
        ipv6: IPV6,
        none: None,
        port_first: false,
    };

    /// VMess, and VLESS, mux.cool and XUDP after it.
    pub const VMESS: Layout = Layout {
        ipv4: 1,
        domain: 2,
        ipv6: 3,
        none: None,
        port_first: true,
    };

    pub const TUIC: Layout = Layout {
        ipv4: 1,
        domain: 0,
        ipv6: 2,
        none: Some(0xff),
        port_first: false,
    };
}

/// What one protocol makes of the edge cases. Every protocol reads an IPv4-mapped IPv6 address
/// as the IPv4 address and a domain that spells an address as that address
/// ([`text::host`]), as sing does; the presets keep where they differ from one another
/// and from sing-box, which takes an empty domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Variant {
    pub layout: Layout,
    /// An IPv4-mapped IPv6 address is written as the IPv4 address.
    pub unmap_write: bool,
    /// A domain of no bytes is a domain rather than an error.
    pub empty_domain: bool,
    /// A domain that is not UTF-8 is refused before its port arrives.
    pub utf8_before_port: bool,
}

impl Variant {
    /// UDP-over-TCP, AnyTLS, sing-mux packets and Trojan.
    pub const SING: Variant = Variant {
        layout: Layout::SOCKS,
        unmap_write: false,
        empty_domain: false,
        utf8_before_port: false,
    };

    /// SOCKS5 requests, replies and UDP headers.
    pub const SOCKS5: Variant = Variant {
        utf8_before_port: true,
        ..Variant::SING
    };

    /// Shadowsocks headers and UDP payloads.
    pub const SHADOWSOCKS: Variant = Variant {
        unmap_write: true,
        empty_domain: true,
        ..Variant::SING
    };

    /// sing-mux stream requests.
    pub const SING_MUX: Variant = Variant {
        empty_domain: true,
        ..Variant::SING
    };

    /// VLESS requests and packets, mux.cool and XUDP frames.
    pub const VMESS: Variant = Variant {
        layout: Layout::VMESS,
        unmap_write: true,
        empty_domain: true,
        ..Variant::SING
    };

    /// TUIC commands and packets.
    pub const TUIC: Variant = Variant {
        layout: Layout::TUIC,
        empty_domain: true,
        ..Variant::SING
    };

    /// The address at the start of `data` and how many bytes it took; `Ok(None)` while `data`
    /// ends before the address does. An unknown type is an error from its type byte, and so is
    /// "no address".
    pub fn read<'a>(&self, data: &'a [u8]) -> Result<Option<(Address<'a>, usize)>, Error> {
        match self.read_optional(data)? {
            Some((Some(address), used)) => Ok(Some((address, used))),
            Some((None, _)) => Err(Error::UnknownType(data[self.type_at()])),
            None => Ok(None),
        }
    }

    /// As [`Variant::read`], with the layout's "no address" read as `None`.
    pub fn read_optional<'a>(
        &self,
        data: &'a [u8],
    ) -> Result<Option<(Option<Address<'a>>, usize)>, Error> {
        let layout = &self.layout;
        let at = self.type_at();
        let Some(&kind) = data.get(at) else {
            return Ok(None);
        };
        if layout.none == Some(kind) {
            return Ok(Some((None, at + 1)));
        }
        let start = at + 1;
        let (host, end) = if kind == layout.ipv4 {
            let Some(octets) = data.get(start..start + 4) else {
                return Ok(None);
            };
            let octets: [u8; 4] = octets.try_into().expect("four bytes");
            (Host::Ip(IpAddr::V4(Ipv4Addr::from(octets))), start + 4)
        } else if kind == layout.ipv6 {
            let Some(octets) = data.get(start..start + 16) else {
                return Ok(None);
            };
            let address = Ipv6Addr::from(<[u8; 16]>::try_from(octets).expect("sixteen bytes"));
            (
                Host::Ip(
                    address
                        .to_ipv4_mapped()
                        .map_or(IpAddr::V6(address), IpAddr::V4),
                ),
                start + 16,
            )
        } else if kind == layout.domain {
            let Some(&length) = data.get(start) else {
                return Ok(None);
            };
            let end = start + 1 + usize::from(length);
            let Some(name) = data.get(start + 1..end) else {
                return Ok(None);
            };
            let name = std::str::from_utf8(name).map_err(|_| Error::DomainNotUtf8);
            if self.utf8_before_port {
                name?;
            }
            if !layout.port_first && data.len() < end + 2 {
                return Ok(None);
            }
            let name = name?;
            if name.is_empty() && !self.empty_domain {
                return Err(Error::EmptyDomain);
            }
            let host = text::host(name);
            (host, end)
        } else {
            return Err(Error::UnknownType(kind));
        };
        let (port_at, used) = if layout.port_first {
            (0, end)
        } else {
            (end, end + 2)
        };
        let Some(port) = data.get(port_at..port_at + 2) else {
            return Ok(None);
        };
        let port = u16::from_be_bytes([port[0], port[1]]);
        Ok(Some((Some(Address { host, port }), used)))
    }

    /// How many bytes the address at the start of `data` takes, known from its type byte and, for
    /// a domain, the length byte after it; `Ok(None)` while those have not arrived. A stream
    /// reader learns it from the first bytes, then takes the rest and nothing past the address.
    pub fn size(&self, data: &[u8]) -> Result<Option<usize>, Error> {
        let layout = &self.layout;
        let at = self.type_at();
        let Some(&kind) = data.get(at) else {
            return Ok(None);
        };
        if layout.none == Some(kind) {
            return Ok(Some(at + 1));
        }
        let body = if kind == layout.ipv4 {
            4
        } else if kind == layout.ipv6 {
            16
        } else if kind == layout.domain {
            let Some(&length) = data.get(at + 1) else {
                return Ok(None);
            };
            1 + usize::from(length)
        } else {
            return Err(Error::UnknownType(kind));
        };
        let port = if layout.port_first { 0 } else { 2 };
        Ok(Some(at + 1 + body + port))
    }

    /// Appends `address`; a domain longer than its length byte is refused and nothing is
    /// written.
    pub fn write(&self, address: &Address<'_>, out: &mut Vec<u8>) -> Result<(), Error> {
        if let Host::Domain(name) = address.host
            && name.len() > MAX_DOMAIN
        {
            return Err(Error::DomainTooLong);
        }
        let port = address.port.to_be_bytes();
        if self.layout.port_first {
            out.extend_from_slice(&port);
        }
        match address.host {
            Host::Ip(ip) => match unmap(ip, self.unmap_write) {
                IpAddr::V4(ip) => {
                    out.push(self.layout.ipv4);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(self.layout.ipv6);
                    out.extend_from_slice(&ip.octets());
                }
            },
            Host::Domain(name) => {
                out.push(self.layout.domain);
                out.push(name.len() as u8);
                out.extend_from_slice(name.as_bytes());
            }
        }
        if !self.layout.port_first {
            out.extend_from_slice(&port);
        }
        Ok(())
    }

    /// As [`Variant::write`], with `None` written as the layout's "no address", which has to
    /// have one.
    pub fn write_optional(
        &self,
        address: Option<&Address<'_>>,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        match address {
            Some(address) => self.write(address, out),
            None => {
                out.push(self.layout.none.expect("the layout has no empty address"));
                Ok(())
            }
        }
    }

    /// The bytes [`Variant::write`] appends for `address`.
    pub fn written_len(&self, address: &Address<'_>) -> usize {
        match address.host {
            Host::Ip(ip) => match unmap(ip, self.unmap_write) {
                IpAddr::V4(_) => 1 + 4 + 2,
                IpAddr::V6(_) => 1 + 16 + 2,
            },
            Host::Domain(name) => 1 + 1 + name.len() + 2,
        }
    }

    /// The bytes [`Variant::write_optional`] appends.
    pub fn written_len_optional(&self, address: Option<&Address<'_>>) -> usize {
        address.map_or(1, |address| self.written_len(address))
    }

    fn type_at(&self) -> usize {
        if self.layout.port_first { 2 } else { 0 }
    }
}

fn unmap(ip: IpAddr, unmap: bool) -> IpAddr {
    match ip {
        IpAddr::V6(v6) if unmap => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        ip => ip,
    }
}
