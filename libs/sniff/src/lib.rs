//! Telling the protocol of a connection, and the domain it is for, from its first bytes.
//!
//! Each sniffer mirrors sing-box 1.14.4 (`common/sniff`), quirks included, since rules written
//! for sing-box match on what it reports. Sniffers fill in [`Sniffed`] the way sing-box fills in
//! the connection's metadata: one may set a field and still fail, as QUIC does when the
//! ClientHello spans more packets.

#[cfg(feature = "dns")]
mod dns;
#[cfg(feature = "http")]
mod http;
#[cfg(feature = "quic")]
mod ja3;
#[cfg(feature = "quic")]
mod quic;
#[cfg(any(
    feature = "bittorrent",
    feature = "ssh",
    feature = "rdp",
    feature = "stun",
    feature = "dtls",
    feature = "ntp"
))]
mod simple;
#[cfg(feature = "tls")]
mod tls;

use std::fmt;

/// One of the protocols sing-box tells apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Sniffer {
    Tls,
    Http,
    /// DNS over a stream: a query behind its length.
    StreamDns,
    BitTorrent,
    Ssh,
    Rdp,
    Dns,
    Quic,
    Stun,
    /// uTP, BitTorrent over UDP.
    Utp,
    /// The BitTorrent UDP tracker protocol.
    UdpTracker,
    Dtls,
    Ntp,
}

/// What a `sniff` action without a list of sniffers tries on streams.
pub const STREAM_DEFAULT: &[Sniffer] = &[
    #[cfg(feature = "tls")]
    Sniffer::Tls,
    #[cfg(feature = "http")]
    Sniffer::Http,
    #[cfg(feature = "dns")]
    Sniffer::StreamDns,
    #[cfg(feature = "bittorrent")]
    Sniffer::BitTorrent,
    #[cfg(feature = "ssh")]
    Sniffer::Ssh,
    #[cfg(feature = "rdp")]
    Sniffer::Rdp,
];

pub const PACKET_DEFAULT: &[Sniffer] = &[
    #[cfg(feature = "dns")]
    Sniffer::Dns,
    #[cfg(feature = "quic")]
    Sniffer::Quic,
    #[cfg(feature = "stun")]
    Sniffer::Stun,
    #[cfg(feature = "bittorrent")]
    Sniffer::Utp,
    #[cfg(feature = "bittorrent")]
    Sniffer::UdpTracker,
    #[cfg(feature = "dtls")]
    Sniffer::Dtls,
    #[cfg(feature = "ntp")]
    Sniffer::Ntp,
];

/// What `by_names` selected, in the type a `sniff` action carries through the contract.
#[derive(Debug)]
pub struct Selected {
    pub stream: Vec<Sniffer>,
    pub packet: Vec<Sniffer>,
}

/// The stream and packet sniffers a `sniff` action names, by the names sing-box gives them.
pub fn by_names(names: &[String]) -> Result<(Vec<Sniffer>, Vec<Sniffer>), String> {
    let (mut stream, mut packet) = (Vec::new(), Vec::new());
    if names.is_empty() && STREAM_DEFAULT.is_empty() && PACKET_DEFAULT.is_empty() {
        return Err("sniffing is not built in; available sniffers: (none)".into());
    }
    for name in names {
        if !KNOWN.contains(&name.as_str()) {
            return Err(format!("unknown sniffer: {name}"));
        }
        if !AVAILABLE.contains(&name.as_str()) {
            return Err(format!(
                "sniffer `{name}` is unavailable in this build; available: {}",
                AVAILABLE.join(", ")
            ));
        }
        match name.as_str() {
            "tls" => stream.push(Sniffer::Tls),
            "http" => stream.push(Sniffer::Http),
            "quic" => packet.push(Sniffer::Quic),
            "dns" => {
                stream.push(Sniffer::StreamDns);
                packet.push(Sniffer::Dns);
            }
            "stun" => packet.push(Sniffer::Stun),
            "bittorrent" => {
                stream.push(Sniffer::BitTorrent);
                packet.push(Sniffer::Utp);
                packet.push(Sniffer::UdpTracker);
            }
            "dtls" => packet.push(Sniffer::Dtls),
            "ssh" => stream.push(Sniffer::Ssh),
            "rdp" => stream.push(Sniffer::Rdp),
            "ntp" => packet.push(Sniffer::Ntp),
            _ => return Err(format!("unknown sniffer: {name}")),
        }
    }
    Ok((stream, packet))
}

/// Server-first protocols on their usual ports: the client sends nothing to sniff until the
/// server speaks.
pub fn skip(port: u16) -> bool {
    matches!(port, 25 | 465 | 587 | 143 | 993 | 110 | 995)
}

/// What sniffing found out about a connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sniffed {
    pub protocol: Option<&'static str>,
    pub domain: Option<String>,
    pub client: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// What arrived so far is the start of something a sniffer knows, but not all of it.
    NeedMoreData,
    Invalid(String),
}

impl Error {
    fn invalid(message: impl Into<String>) -> Error {
        Error::Invalid(message.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NeedMoreData => f.write_str("need more data"),
            Error::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

/// Combines the errors of several sniffers as sing-box does: more data helps if it helps any.
fn combine(errors: Vec<Error>) -> Error {
    if errors.contains(&Error::NeedMoreData) {
        return Error::NeedMoreData;
    }
    let messages: Vec<String> = errors.iter().map(Error::to_string).collect();
    Error::Invalid(messages.join(" | "))
}

/// Tries the sniffers in order on everything a stream has sent so far; the first that knows the
/// data ends the search.
pub fn stream(_data: &[u8], sniffers: &[Sniffer], _sniffed: &mut Sniffed) -> Result<(), Error> {
    let mut errors = Vec::new();
    for sniffer in sniffers {
        let result = match sniffer {
            #[cfg(feature = "tls")]
            Sniffer::Tls => tls::sniff(_data, _sniffed),
            #[cfg(feature = "http")]
            Sniffer::Http => http::sniff(_data, _sniffed),
            #[cfg(feature = "dns")]
            Sniffer::StreamDns => dns::sniff_stream(_data, _sniffed),
            #[cfg(feature = "bittorrent")]
            Sniffer::BitTorrent => simple::bittorrent(_data, _sniffed),
            #[cfg(feature = "ssh")]
            Sniffer::Ssh => simple::ssh(_data, _sniffed),
            #[cfg(feature = "rdp")]
            Sniffer::Rdp => simple::rdp(_data, _sniffed),
            packet => Err(Error::invalid(format!(
                "{packet:?} sniffs packets, not streams"
            ))),
        };
        match result {
            Ok(()) => return Ok(()),
            Err(error) => errors.push(error),
        }
    }
    Err(combine(errors))
}

/// What a flow's packet sniffing carries from one packet to the next: the parts of a QUIC
/// ClientHello seen so far.
#[derive(Debug, Default)]
pub struct PacketState {
    #[cfg(feature = "quic")]
    quic: Vec<quic::Fragment>,
    /// Bytes of the packets the QUIC sniffer took so far; a flow that sends more without a
    /// whole ClientHello is not sniffed, so that neither it nor the caller's queue grows.
    #[cfg(feature = "quic")]
    quic_bytes: usize,
}

/// CRYPTO data fits in the 16-bit length of the TLS record the QUIC sniffer assembles it into.
#[cfg(feature = "quic")]
const QUIC_BYTES: usize = u16::MAX as usize;

/// Tries the sniffers in order on one packet of a flow.
pub fn packet(
    _packet: &[u8],
    sniffers: &[Sniffer],
    _state: &mut PacketState,
    _sniffed: &mut Sniffed,
) -> Result<(), Error> {
    let mut errors = Vec::new();
    for sniffer in sniffers {
        let result = match sniffer {
            #[cfg(feature = "dns")]
            Sniffer::Dns => dns::sniff_packet(_packet, _sniffed),
            #[cfg(feature = "quic")]
            Sniffer::Quic => {
                _state.quic_bytes += _packet.len();
                if _state.quic_bytes > QUIC_BYTES {
                    _state.quic.clear();
                    Err(Error::invalid("no QUIC ClientHello in 64 KiB"))
                } else {
                    quic::sniff(_packet, &mut _state.quic, _sniffed)
                }
            }
            #[cfg(feature = "stun")]
            Sniffer::Stun => simple::stun(_packet, _sniffed),
            #[cfg(feature = "bittorrent")]
            Sniffer::Utp => simple::utp(_packet, _sniffed),
            #[cfg(feature = "bittorrent")]
            Sniffer::UdpTracker => simple::udp_tracker(_packet, _sniffed),
            #[cfg(feature = "dtls")]
            Sniffer::Dtls => simple::dtls(_packet, _sniffed),
            #[cfg(feature = "ntp")]
            Sniffer::Ntp => simple::ntp(_packet, _sniffed),
            stream => Err(Error::invalid(format!(
                "{stream:?} sniffs streams, not packets"
            ))),
        };
        match result {
            Ok(()) => return Ok(()),
            Err(error) => errors.push(error),
        }
    }
    Err(combine(errors))
}

/// The domain part of a host as sing-box takes it (`M.ParseSocksaddrHostPort(host, 0).Fqdn`):
/// nothing when the host is an IP address.
#[cfg(any(feature = "http", feature = "tls"))]
fn domain_of(host: &str) -> Option<String> {
    let unwrapped = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() || unwrapped.parse::<std::net::IpAddr>().is_ok() {
        None
    } else {
        Some(host.to_string())
    }
}

/// A big-endian reader over a byte slice.
#[allow(
    dead_code,
    reason = "feature subsets may compile without a binary sniffer"
)]
#[derive(Clone, Copy)]
struct Reader<'a> {
    data: &'a [u8],
}

#[allow(dead_code, reason = "each sniffer uses a subset of the reader methods")]
impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    fn len(&self) -> usize {
        self.data.len()
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.data.len() < n {
            return None;
        }
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.bytes(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.bytes(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24(&mut self) -> Option<u32> {
        self.bytes(3)
            .map(|b| u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }

    fn u32(&mut self) -> Option<u32> {
        self.bytes(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u8_prefixed(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.bytes(usize::from(n))
    }

    fn u16_prefixed(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.bytes(usize::from(n))
    }

    /// A QUIC variable-length integer.
    fn varint(&mut self) -> Option<u64> {
        let first = self.u8()?;
        let len = 1usize << (first >> 6);
        let mut value = u64::from(first & 0x3f);
        for _ in 1..len {
            value = (value << 8) | u64::from(self.u8()?);
        }
        Some(value)
    }
}

/// Every sniffer name, built in or not: the protocols a sniffer can tell.
pub const KNOWN: &[&str] = &[
    "tls",
    "http",
    "quic",
    "dns",
    "stun",
    "bittorrent",
    "dtls",
    "ssh",
    "rdp",
    "ntp",
];

/// Configurable sniffer names available in this build.
pub const AVAILABLE: &[&str] = &[
    #[cfg(feature = "tls")]
    "tls",
    #[cfg(feature = "http")]
    "http",
    #[cfg(feature = "bittorrent")]
    "bittorrent",
    #[cfg(feature = "ssh")]
    "ssh",
    #[cfg(feature = "rdp")]
    "rdp",
    #[cfg(feature = "quic")]
    "quic",
    #[cfg(feature = "dns")]
    "dns",
    #[cfg(feature = "stun")]
    "stun",
    #[cfg(feature = "dtls")]
    "dtls",
    #[cfg(feature = "ntp")]
    "ntp",
];

#[cfg(all(test, feature = "dns"))]
mod feature_tests {
    #[test]
    fn implicit_dns_sniffers_remain_available_without_named_sniffers() {
        assert!(super::by_names(&[]).is_ok());
        assert!(super::STREAM_DEFAULT.contains(&super::Sniffer::StreamDns));
        assert!(super::PACKET_DEFAULT.contains(&super::Sniffer::Dns));
    }

    /// `dns` names the DNS sniffers of both networks; `quic` names QUIC alone.
    #[test]
    fn dns_and_quic_are_named_apart() {
        use super::Sniffer::{Dns, StreamDns};
        assert_eq!(
            super::by_names(&["dns".to_string()]).unwrap(),
            (vec![StreamDns], vec![Dns])
        );
        #[cfg(feature = "quic")]
        assert_eq!(
            super::by_names(&["quic".to_string()]).unwrap(),
            (vec![], vec![super::Sniffer::Quic])
        );
    }
}
