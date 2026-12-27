//! The part of miekg/dns v1.1.72 that logs a record as sing-box does: `UnpackRR` and
//! `RR.String()`.
//!
//! The miekg/dns part is a port: Copyright (c) 2009, The Go Authors; extensions copyright (c)
//! 2011, Miek Gieben; BSD-3-Clause, see `LICENSES/miekg-dns.txt` and `NOTICE`.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use ours_api::options::DNSQueryType;
use ours_codec::types::base64_encode;

/// A resource record; names are kept in presentation format, escapes included.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DNSRecord {
    pub name: String,
    pub rrtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: RData,
}

#[derive(Clone, Debug, PartialEq)]
pub enum RData {
    /// The fields of a type miekg knows, in the order of its struct.
    Fields(Vec<Field>),
    /// RFC 3597 data of a type miekg does not know, as written: hex, not validated.
    Unknown(String),
}

impl Default for RData {
    fn default() -> Self {
        RData::Unknown(String::new())
    }
}

/// One field of a record. Strings hold the presentation format, as miekg keeps them.
#[derive(Clone, Debug, PartialEq)]
pub enum Field {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    /// `net.IP`: `None` is nil; otherwise 4 or 16 bytes.
    Ip(Option<Vec<u8>>),
    Name(String),
    Str(String),
    /// Raw bytes: miekg's `octet` and `any` strings.
    Bytes(Vec<u8>),
    Txt(Vec<String>),
    Names(Vec<String>),
    Types(Vec<u16>),
    Apl(Vec<AplPrefix>),
    Svcb(Vec<SvcbParam>),
    Opt(Vec<EdnsOption>),
    /// The gateway of IPSECKEY and AMTRELAY: an address or a host name, by gateway type.
    Gateway(Option<Vec<u8>>, String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct AplPrefix {
    pub negation: bool,
    /// The network address, 4 or 16 bytes.
    pub ip: Vec<u8>,
    pub prefix: u8,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SvcbParam {
    pub key: u16,
    pub value: SvcbValue,
}

#[derive(Clone, Debug, PartialEq)]
pub enum SvcbValue {
    Mandatory(Vec<u16>),
    Alpn(Vec<Vec<u8>>),
    NoDefaultAlpn,
    Port(u16),
    Ipv4Hint(Vec<Vec<u8>>),
    Ech(Vec<u8>),
    Ipv6Hint(Vec<Vec<u8>>),
    DohPath(Vec<u8>),
    Ohttp,
    Local(Vec<u8>),
}

/// An EDNS0 option, its data already as miekg packs it again after unpacking it.
#[derive(Clone, Debug, PartialEq)]
pub struct EdnsOption {
    pub code: u16,
    pub data: Vec<u8>,
}

/// How miekg's generated code packs and unpacks a field (its `dns:"..."` struct tag).
#[derive(Clone, Copy, Debug)]
enum K {
    U8,
    U16,
    U32,
    U48,
    U64,
    A,
    Aaaa,
    Name,
    Str,
    Txt,
    Octet,
    Hex,
    Base64,
    Any,
    /// `size-hex` with the index of the length field.
    SizeHex(usize),
    /// `size-hex:SaltLength`, where the salt `-` packs as nothing.
    SaltHex(usize),
    SizeBase32(usize),
    SizeBase64(usize),
    Nsec,
    Names,
    Apl,
    Pairs,
    Opt,
    /// `ipsechost`/`amtrelayhost` with the index of the gateway type field.
    Gateway(usize),
}

impl K {
    /// Generated unpack code stops quietly at the end of the data after any field but these.
    fn checks_end(self) -> bool {
        !matches!(
            self,
            K::SizeHex(_)
                | K::SaltHex(_)
                | K::SizeBase32(_)
                | K::SizeBase64(_)
                | K::Txt
                | K::Nsec
                | K::Names
                | K::Apl
                | K::Pairs
                | K::Opt
        )
    }

    fn zero(self) -> Field {
        match self {
            K::U8 => Field::U8(0),
            K::U16 => Field::U16(0),
            K::U32 => Field::U32(0),
            K::U48 | K::U64 => Field::U64(0),
            K::A | K::Aaaa => Field::Ip(None),
            K::Name => Field::Name(String::new()),
            K::Str
            | K::Hex
            | K::Base64
            | K::SizeHex(_)
            | K::SaltHex(_)
            | K::SizeBase32(_)
            | K::SizeBase64(_) => Field::Str(String::new()),
            K::Octet | K::Any => Field::Bytes(Vec::new()),
            K::Txt => Field::Txt(Vec::new()),
            K::Names => Field::Names(Vec::new()),
            K::Nsec => Field::Types(Vec::new()),
            K::Apl => Field::Apl(Vec::new()),
            K::Pairs => Field::Svcb(Vec::new()),
            K::Opt => Field::Opt(Vec::new()),
            K::Gateway(_) => Field::Gateway(None, String::new()),
        }
    }
}

/// The field layout of every type in miekg's `TypeToRR`.
fn schema(rrtype: u16) -> Option<&'static [K]> {
    use K::*;
    Some(match rrtype {
        1 => &[A],
        2 | 3 | 4 | 5 | 7 | 8 | 9 | 12 | 23 | 39 => &[Name],
        6 => &[Name, Name, U32, U32, U32, U32, U32],
        10 => &[Any],
        13 | 20 => &[Str, Str],
        14 | 17 | 58 => &[Name, Name],
        15 | 18 | 21 | 36 | 107 => &[U16, Name],
        16 | 56 | 99 | 258 | 261 => &[Txt],
        19 | 100 => &[Str],
        24 | 46 => &[U16, U8, U8, U32, U32, U32, U16, Name, Base64],
        25 | 48 | 57 | 60 => &[U16, U8, U8, Base64],
        26 => &[U16, Name, Name],
        27 => &[Str, Str, Str],
        28 => &[Aaaa],
        29 => &[U8, U8, U8, U8, U32, U32, U32],
        30 | 47 => &[Name, Nsec],
        31 | 32 => &[Hex],
        33 => &[U16, U16, U16, Name],
        35 => &[U16, U16, Str, Str, Str, Name],
        37 => &[U16, U16, U8, Base64],
        41 => &[Opt],
        42 => &[Apl],
        43 | 59 | 32768 | 32769 => &[U16, U8, U8, Hex],
        44 => &[U8, U8, Hex],
        45 => &[U8, U8, U8, Gateway(1), Base64],
        49 | 61 => &[Base64],
        50 => &[U8, U8, U16, U8, SaltHex(3), U8, SizeBase32(5), Nsec],
        51 => &[U8, U8, U16, U8, SaltHex(3)],
        52 | 53 => &[U8, U8, U8, Hex],
        55 => &[U8, U8, U16, SizeHex(0), SizeBase64(2), Names],
        62 => &[U32, U16, Nsec],
        63 => &[U32, U8, U8, Hex],
        64 | 65 => &[U16, Name, Pairs],
        101 | 102 => &[U32],
        104 | 106 => &[U16, U64],
        105 => &[U16, A],
        108 => &[U48],
        109 => &[U64],
        128 | 255 => &[],
        249 => &[Name, U32, U32, U16, U16, U16, SizeHex(5), U16, SizeHex(7)],
        250 => &[Name, U48, U16, U16, SizeHex(3), U16, U16, U16, SizeHex(7)],
        256 => &[U16, U16, Octet],
        257 => &[U8, Str, Octet],
        260 => &[U8, U8, Gateway(1)],
        _ => return None,
    })
}

fn zero_fields(schema: &[K]) -> Vec<Field> {
    schema.iter().map(|kind| kind.zero()).collect()
}

fn num(field: &Field) -> u64 {
    match field {
        Field::U8(value) => u64::from(*value),
        Field::U16(value) => u64::from(*value),
        Field::U32(value) => u64::from(*value),
        Field::U64(value) => *value,
        _ => 0,
    }
}

fn text(field: &Field) -> &str {
    match field {
        Field::Name(value) | Field::Str(value) => value,
        _ => "",
    }
}

fn bytes_of(field: &Field) -> &[u8] {
    match field {
        Field::Bytes(value) => value,
        _ => &[],
    }
}

fn type_name(rrtype: u16) -> String {
    match DNSQueryType(rrtype).name() {
        Some(name) => name.to_string(),
        None => format!("TYPE{rrtype}"),
    }
}

const CLASS_NAMES: &[(u16, &str)] = &[
    (1, "IN"),
    (2, "CS"),
    (3, "CH"),
    (4, "HS"),
    (254, "NONE"),
    (255, "ANY"),
];

fn class_name(class: u16) -> String {
    match CLASS_NAMES.iter().find(|(value, _)| *value == class) {
        // Only names that are not also a type name, so `ANY` is written as a number.
        Some(&(_, name)) if DNSQueryType::from_name(name).is_none() => name.to_string(),
        _ => format!("CLASS{class}"),
    }
}

/// miekg `AlgorithmToString`.
const ALGORITHMS: &[(u8, &str)] = &[
    (1, "RSAMD5"),
    (2, "DH"),
    (3, "DSA"),
    (5, "RSASHA1"),
    (6, "DSA-NSEC3-SHA1"),
    (7, "RSASHA1-NSEC3-SHA1"),
    (8, "RSASHA256"),
    (10, "RSASHA512"),
    (12, "ECC-GOST"),
    (13, "ECDSAP256SHA256"),
    (14, "ECDSAP384SHA384"),
    (15, "ED25519"),
    (16, "ED448"),
    (252, "INDIRECT"),
    (253, "PRIVATEDNS"),
    (254, "PRIVATEOID"),
];

/// miekg `CertTypeToString`.
const CERT_TYPES: &[(u16, &str)] = &[
    (1, "PKIX"),
    (2, "SPKI"),
    (3, "PGP"),
    (4, "IPIX"),
    (5, "ISPKI"),
    (6, "IPGP"),
    (7, "ACPKIX"),
    (8, "IACPKIX"),
    (253, "URI"),
    (254, "OID"),
];

/// miekg `TimeToString`: RFC 1982 serial arithmetic around the current time.
#[expect(
    clippy::disallowed_methods,
    reason = "the time only picks the serial era, which a clock years off picks alike"
)]
fn time_to_string(t: u32) -> String {
    const YEAR68: i64 = 1 << 31;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64);
    let modulus = ((i64::from(t) - now) / YEAR68 - 1).max(0);
    format_utc(i64::from(t) - modulus * YEAR68)
}

fn format_utc(seconds: i64) -> String {
    let days = seconds.div_euclid(86400);
    let rest = seconds.rem_euclid(86400);
    let (year, month, day) = ours_clock::civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Go's `net.IP.String`.
fn ip_string(ip: Option<&[u8]>) -> String {
    match ip {
        None => "<nil>".into(),
        Some([]) => "<nil>".into(),
        Some(ip) => match to4(ip) {
            Some(v4) => Ipv4Addr::from(v4).to_string(),
            None => match <[u8; 16]>::try_from(ip) {
                Ok(v6) => Ipv6Addr::from(v6).to_string(),
                Err(_) => format!("?{}", hex_encode(ip)),
            },
        },
    }
}

/// Go's `net.IP.To4`.
fn to4(ip: &[u8]) -> Option<[u8; 4]> {
    match ip.len() {
        4 => Some([ip[0], ip[1], ip[2], ip[3]]),
        16 if ip[..10].iter().all(|&b| b == 0) && ip[10] == 0xff && ip[11] == 0xff => {
            Some([ip[12], ip[13], ip[14], ip[15]])
        }
        _ => None,
    }
}

fn header(record: &DNSRecord) -> String {
    let prefix = if record.rrtype == 41 { ";" } else { "" };
    format!(
        "{prefix}{}\t{}\t{}\t{}\t",
        sprint_name(&record.name),
        record.ttl,
        class_name(record.class),
        type_name(record.rrtype)
    )
}

impl fmt::Display for DNSRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fields = match &self.data {
            RData::Unknown(rdata) => {
                return write!(
                    f,
                    "{}\t{}\tCLASS{}\tTYPE{}\t\\# {} {rdata}",
                    sprint_name(&self.name),
                    self.ttl,
                    self.class,
                    self.rrtype,
                    rdata.len() / 2
                );
            }
            RData::Fields(fields) => fields,
        };
        match self.rrtype {
            10 => write!(
                f,
                ";{}{}",
                header(self),
                String::from_utf8_lossy(bytes_of(&fields[0]))
            ),
            41 => f.write_str(&opt_string(self)),
            249 => write!(
                f,
                ";{} {} {} {} {} {} {} {} {} {}",
                header(self),
                text(&fields[0]),
                time_to_string(num(&fields[1]) as u32),
                time_to_string(num(&fields[2]) as u32),
                num(&fields[3]),
                num(&fields[4]),
                num(&fields[5]),
                text(&fields[6]),
                num(&fields[7]),
                text(&fields[8])
            ),
            250 => write!(
                f,
                "\n;; TSIG PSEUDOSECTION:\n; {} {} {} {} {} {} {} {} {} {}",
                header(self),
                text(&fields[0]),
                format_utc(num(&fields[1]) as i64),
                num(&fields[2]),
                num(&fields[3]),
                text(&fields[4]).to_uppercase(),
                num(&fields[5]),
                num(&fields[6]),
                num(&fields[7]),
                text(&fields[8])
            ),
            _ => write!(f, "{}{}", header(self), rdata_string(self.rrtype, fields)),
        }
    }
}

fn opt_string(record: &DNSRecord) -> String {
    let ttl = record.ttl;
    let mut s = format!(
        "\n;; OPT PSEUDOSECTION:\n; EDNS: version {}; flags:",
        (ttl >> 16) & 0xff
    );
    if ttl & 0x8000 != 0 {
        s.push_str(" do");
    }
    if ttl & 0x4000 != 0 {
        s.push_str(" co");
    }
    s.push_str("; ");
    let z = ttl & 0x3fff;
    if z != 0 {
        s.push_str(&format!("MBZ: 0x{z:04x}, "));
    }
    s.push_str(&format!("udp: {}", record.class));
    s
}

fn types_string(types: &[u16]) -> String {
    types
        .iter()
        .map(|&rrtype| format!(" {}", type_name(rrtype)))
        .collect()
}

fn node_id(value: u64, upper: bool) -> String {
    let node = if upper {
        format!("{value:016X}")
    } else {
        format!("{value:016x}")
    };
    format!(
        "{}:{}:{}:{}",
        &node[0..4],
        &node[4..8],
        &node[8..12],
        &node[12..16]
    )
}

fn eui_string(value: u64, bits: u32) -> String {
    let hex = if bits == 48 {
        format!("{value:012x}")
    } else {
        format!("{value:016x}")
    };
    hex.as_bytes()
        .chunks(2)
        .map(|pair| String::from_utf8_lossy(pair).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

fn cm_to_m(x: u8) -> String {
    let mut m = (x & 0xf0) >> 4;
    let mut e = x & 0x0f;
    if e < 2 {
        if e == 1 {
            m *= 10;
        }
        return format!("0.{m:02}");
    }
    let mut s = m.to_string();
    while e > 2 {
        s.push('0');
        e -= 1;
    }
    s
}

fn loc_string(f: &[Field]) -> String {
    const EQUATOR: u32 = 1 << 31;
    const HOURS: u32 = 60 * 1000;
    const DEGREES: u32 = 60 * HOURS;
    let coordinate = |value: u32, positive: &str, negative: &str| {
        let (value, side) = if value > EQUATOR {
            (value - EQUATOR, positive)
        } else {
            (EQUATOR - value, negative)
        };
        format!(
            "{:02} {:02} {:.3} {side} ",
            value / DEGREES,
            value % DEGREES / HOURS,
            f64::from(value % DEGREES % HOURS) / 1000.0
        )
    };
    let mut s = coordinate(num(&f[4]) as u32, "N", "S");
    s += &coordinate(num(&f[5]) as u32, "E", "W");
    let altitude = num(&f[6]) as u32;
    let meters = f64::from(altitude) / 100.0 - 100000.0;
    if !altitude.is_multiple_of(100) {
        s += &format!("{meters:.2}m ");
    } else {
        s += &format!("{meters:.0}m ");
    }
    format!(
        "{s}{}m {}m {}m",
        cm_to_m(num(&f[1]) as u8),
        cm_to_m(num(&f[2]) as u8),
        cm_to_m(num(&f[3]) as u8)
    )
}

fn gateway_string(gateway_type: u64, field: &Field) -> String {
    let Field::Gateway(addr, host) = field else {
        return ".".into();
    };
    match gateway_type {
        1 | 2 => ip_string(addr.as_deref()),
        3 => host.clone(),
        _ => ".".into(),
    }
}

fn apl_string(prefix: &AplPrefix) -> String {
    let mut s = String::new();
    if prefix.negation {
        s.push('!');
    }
    match prefix.ip.len() {
        4 => s.push('1'),
        16 => s.push('2'),
        _ => {}
    }
    s.push(':');
    match prefix.ip.len() {
        4 => s.push_str(&ip_string(Some(&prefix.ip))),
        16 => {
            if to4(&prefix.ip).is_some() {
                s.push_str("::ffff:");
            }
            s.push_str(&ip_string(Some(&prefix.ip)));
        }
        _ => {}
    }
    format!("{s}/{}", prefix.prefix)
}

/// The presentation format of the rdata, after the header.
fn rdata_string(rrtype: u16, f: &[Field]) -> String {
    let n = |i: usize| num(&f[i]);
    let t = |i: usize| text(&f[i]).to_string();
    let name = |i: usize| sprint_name(text(&f[i]));
    match rrtype {
        1 | 28 => match &f[0] {
            Field::Ip(None) => String::new(),
            Field::Ip(Some(ip)) if rrtype == 28 && to4(ip).is_some() => {
                format!("::ffff:{}", ip_string(Some(ip)))
            }
            Field::Ip(Some(ip)) => ip_string(Some(ip)),
            _ => String::new(),
        },
        2 | 3 | 4 | 5 | 7 | 8 | 9 | 12 | 23 | 39 => name(0),
        6 => format!(
            "{} {} {} {} {} {} {}",
            name(0),
            name(1),
            n(2),
            n(3),
            n(4),
            n(5),
            n(6)
        ),
        13 | 20 => sprint_txt(&[t(0), t(1)]),
        14 | 17 | 58 => format!("{} {}", name(0), name(1)),
        15 | 18 | 21 | 36 | 107 => format!("{} {}", n(0), name(1)),
        16 | 56 | 99 | 258 | 261 => match &f[0] {
            Field::Txt(txt) => sprint_txt(txt),
            _ => String::new(),
        },
        19 => t(0),
        100 => sprint_txt(&[t(0)]),
        24 | 46 => format!(
            "{} {} {} {} {} {} {} {} {}",
            type_name(n(0) as u16),
            n(1),
            n(2),
            n(3),
            time_to_string(n(4) as u32),
            time_to_string(n(5) as u32),
            n(6),
            name(7),
            t(8)
        ),
        25 | 48 | 57 | 60 => format!("{} {} {} {}", n(0), n(1), n(2), t(3)),
        26 => format!("{} {} {}", n(0), name(1), name(2)),
        27 => format!("{} {} {}", t(0), t(1), t(2)),
        29 => loc_string(f),
        30 | 47 => match &f[1] {
            Field::Types(types) => format!("{}{}", name(0), types_string(types)),
            _ => name(0),
        },
        31 | 32 => t(0).to_uppercase(),
        33 => format!("{} {} {} {}", n(0), n(1), n(2), name(3)),
        35 => format!(
            "{} {} \"{}\" \"{}\" \"{}\" {}",
            n(0),
            n(1),
            t(2),
            t(3),
            t(4),
            t(5)
        ),
        37 => {
            let cert_type = CERT_TYPES
                .iter()
                .find(|(value, _)| u64::from(*value) == n(0))
                .map_or_else(|| n(0).to_string(), |(_, known)| known.to_string());
            let algorithm = ALGORITHMS
                .iter()
                .find(|(value, _)| u64::from(*value) == n(2))
                .map_or_else(|| n(2).to_string(), |(_, known)| known.to_string());
            format!("{cert_type} {} {algorithm} {}", n(1), t(3))
        }
        42 => match &f[0] {
            Field::Apl(prefixes) => prefixes
                .iter()
                .map(apl_string)
                .collect::<Vec<_>>()
                .join(" "),
            _ => String::new(),
        },
        43 | 59 | 32768 | 32769 => format!("{} {} {} {}", n(0), n(1), n(2), t(3).to_uppercase()),
        44 => format!("{} {} {}", n(0), n(1), t(2).to_uppercase()),
        45 => format!(
            "{} {} {} {} {}",
            n(0),
            n(1),
            n(2),
            gateway_string(n(1), &f[3]),
            t(4)
        ),
        49 | 61 => t(0),
        50 => {
            let salt = if t(4).is_empty() {
                "-".to_string()
            } else {
                t(4).to_uppercase()
            };
            let types = match &f[7] {
                Field::Types(types) => types_string(types),
                _ => String::new(),
            };
            format!("{} {} {} {salt} {}{types}", n(0), n(1), n(2), t(6))
        }
        51 => {
            let salt = if t(4).is_empty() {
                "-".to_string()
            } else {
                t(4).to_uppercase()
            };
            format!("{} {} {} {salt}", n(0), n(1), n(2))
        }
        52 => format!("{} {} {} {}", n(0), n(1), n(2), t(3)),
        53 => {
            let certificate = t(3);
            let parts: Vec<&str> = if certificate.len() < 1024 {
                vec![&certificate]
            } else {
                certificate
                    .as_bytes()
                    .chunks(1024)
                    .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
                    .collect()
            };
            format!("{} {} {} {}", n(0), n(1), n(2), parts.join(" "))
        }
        55 => {
            let mut s = format!("{} {} {}", n(1), t(3), t(4));
            if let Field::Names(names) = &f[5] {
                for server in names {
                    s += &format!(" {}", sprint_name(server));
                }
            }
            s
        }
        62 => match &f[2] {
            Field::Types(types) => format!("{} {}{}", n(0), n(1), types_string(types)),
            _ => String::new(),
        },
        63 => format!("{} {} {} {}", n(0), n(1), n(2), t(3)),
        64 | 65 => {
            let mut s = format!("{} {}", n(0), name(1));
            if let Field::Svcb(params) = &f[2] {
                for param in params {
                    s += &format!(
                        " {}=\"{}\"",
                        svcb_key_string(param.key),
                        svcb_value_string(&param.value)
                    );
                }
            }
            s
        }
        101 | 102 => n(0).to_string(),
        104 => format!("{} {}", n(0), node_id(n(1), false)),
        106 => format!("{} {}", n(0), node_id(n(1), true)),
        105 => match &f[1] {
            Field::Ip(Some(ip)) => format!("{} {}", n(0), ip_string(Some(ip))),
            _ => n(0).to_string(),
        },
        108 => eui_string(n(0), 48),
        109 => eui_string(n(0), 64),
        256 => format!("{} {} {}", n(0), n(1), sprint_txt_octet(bytes_of(&f[2]))),
        257 => format!("{} {} {}", n(0), t(1), sprint_txt_octet(bytes_of(&f[2]))),
        260 => {
            let gateway_type = n(1);
            let discovery = if gateway_type & 0x80 != 0 { "1" } else { "0" };
            format!(
                "{} {discovery} {} {}",
                n(0),
                gateway_type & 0x7f,
                gateway_string(gateway_type & 0x7f, &f[2])
            )
        }
        _ => String::new(),
    }
}

const SVCB_KEYS: &[(u16, &str)] = &[
    (0, "mandatory"),
    (1, "alpn"),
    (2, "no-default-alpn"),
    (3, "port"),
    (4, "ipv4hint"),
    (5, "ech"),
    (6, "ipv6hint"),
    (7, "dohpath"),
    (8, "ohttp"),
];

fn svcb_key_string(key: u16) -> String {
    match SVCB_KEYS.iter().find(|(value, _)| *value == key) {
        Some((_, name)) => name.to_string(),
        None if key == 65535 => String::new(),
        None => format!("key{key}"),
    }
}

fn svcb_make(key: u16) -> Option<SvcbValue> {
    Some(match key {
        0 => SvcbValue::Mandatory(Vec::new()),
        1 => SvcbValue::Alpn(Vec::new()),
        2 => SvcbValue::NoDefaultAlpn,
        3 => SvcbValue::Port(0),
        4 => SvcbValue::Ipv4Hint(Vec::new()),
        5 => SvcbValue::Ech(Vec::new()),
        6 => SvcbValue::Ipv6Hint(Vec::new()),
        7 => SvcbValue::DohPath(Vec::new()),
        8 => SvcbValue::Ohttp,
        65535 => return None,
        _ => SvcbValue::Local(Vec::new()),
    })
}

fn svcb_param_to_str(s: &[u8]) -> String {
    let mut out = Vec::new();
    for &b in s {
        if (b' '..=b'~').contains(&b) {
            if matches!(b, b'"' | b';' | b' ' | b'\\') {
                out.push(b'\\');
            }
            out.push(b);
        } else {
            escape_byte(&mut out, b);
        }
    }
    lossy(out)
}

fn svcb_value_string(value: &SvcbValue) -> String {
    match value {
        SvcbValue::Mandatory(codes) => codes
            .iter()
            .map(|&code| svcb_key_string(code))
            .collect::<Vec<_>>()
            .join(","),
        SvcbValue::Alpn(alpn) => {
            let mut out = Vec::new();
            for (index, id) in alpn.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                for &e in id {
                    if !(b' '..=b'~').contains(&e) {
                        escape_byte(&mut out, e);
                        continue;
                    }
                    match e {
                        b'"' | b';' | b' ' => out.extend_from_slice(&[b'\\', e]),
                        b',' => out.extend_from_slice(b"\\\\\\044"),
                        b'\\' => out.extend_from_slice(b"\\\\\\092"),
                        _ => out.push(e),
                    }
                }
            }
            lossy(out)
        }
        SvcbValue::NoDefaultAlpn | SvcbValue::Ohttp => String::new(),
        SvcbValue::Port(port) => port.to_string(),
        SvcbValue::Ipv4Hint(hints) => {
            let mut out = Vec::new();
            for hint in hints {
                match to4(hint) {
                    Some(v4) => out.push(Ipv4Addr::from(v4).to_string()),
                    None => return "<nil>".into(),
                }
            }
            out.join(",")
        }
        SvcbValue::Ech(ech) => base64_encode(ech),
        SvcbValue::Ipv6Hint(hints) => {
            let mut out = Vec::new();
            for hint in hints {
                if to4(hint).is_some() {
                    return "<nil>".into();
                }
                out.push(ip_string(Some(hint)));
            }
            out.join(",")
        }
        SvcbValue::DohPath(data) | SvcbValue::Local(data) => svcb_param_to_str(data),
    }
}

fn is_ddd(s: &[u8]) -> bool {
    s.len() >= 3 && s[..3].iter().all(u8::is_ascii_digit)
}

fn ddd_to_byte(s: &[u8]) -> u8 {
    ((u32::from(s[0] - b'0') * 100 + u32::from(s[1] - b'0') * 10 + u32::from(s[2] - b'0')) & 0xff)
        as u8
}

fn next_byte(s: &[u8], offset: usize) -> (u8, usize) {
    if offset >= s.len() {
        return (0, 0);
    }
    if s[offset] != b'\\' {
        return (s[offset], 1);
    }
    match s.len() - offset {
        1 => return (0, 0),
        2 | 3 => {}
        _ => {
            if is_ddd(&s[offset + 1..]) {
                return (ddd_to_byte(&s[offset + 1..]), 4);
            }
        }
    }
    (s[offset + 1], 2)
}

fn escape_byte(out: &mut Vec<u8>, b: u8) {
    out.extend_from_slice(format!("\\{b:03}").as_bytes());
}

fn is_label_special(b: u8) -> bool {
    matches!(
        b,
        b'.' | b' ' | b'\'' | b'@' | b';' | b'(' | b')' | b'"' | b'\\'
    )
}

fn lossy(bytes: Vec<u8>) -> String {
    String::from_utf8_lossy_owned(bytes)
}

/// miekg `sprintName`.
fn sprint_name(name: &str) -> String {
    let s = name.as_bytes();
    let mut dst: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'.' {
            if !dst.is_empty() {
                dst.push(b'.');
            }
            i += 1;
            continue;
        }
        let (b, n) = next_byte(s, i);
        if n == 0 {
            if dst.is_empty() {
                return lossy(s[..i].to_vec());
            }
            break;
        }
        if is_label_special(b) {
            if dst.is_empty() {
                dst.extend_from_slice(&s[..i]);
            }
            dst.push(b'\\');
            dst.push(b);
        } else if !(b' '..=b'~').contains(&b) {
            if dst.is_empty() {
                dst.extend_from_slice(&s[..i]);
            }
            escape_byte(&mut dst, b);
        } else if !dst.is_empty() {
            dst.push(b);
        }
        i += n;
    }
    if dst.is_empty() {
        return name.to_string();
    }
    lossy(dst)
}

fn write_txt_byte(out: &mut Vec<u8>, b: u8) {
    if b == b'"' || b == b'\\' {
        out.push(b'\\');
        out.push(b);
    } else if !(b' '..=b'~').contains(&b) {
        escape_byte(out, b);
    } else {
        out.push(b);
    }
}

fn sprint_txt(txt: &[String]) -> String {
    let mut out = Vec::new();
    for (index, s) in txt.iter().enumerate() {
        out.extend_from_slice(if index > 0 { b" \"" } else { b"\"" });
        let s = s.as_bytes();
        let mut j = 0;
        while j < s.len() {
            let (b, n) = next_byte(s, j);
            if n == 0 {
                break;
            }
            write_txt_byte(&mut out, b);
            j += n;
        }
        out.push(b'"');
    }
    lossy(out)
}

fn sprint_txt_octet(s: &[u8]) -> String {
    let mut out = vec![b'"'];
    let mut i = 0;
    while i < s.len() {
        if i + 1 < s.len() && s[i] == b'\\' && s[i + 1] == b'.' {
            out.extend_from_slice(&s[i..i + 2]);
            i += 2;
            continue;
        }
        let (b, n) = next_byte(s, i);
        if n == 0 {
            i += 1;
        } else {
            write_txt_byte(&mut out, b);
        }
        i += n;
    }
    out.push(b'"');
    lossy(out)
}

fn mask_ip(ip: &[u8], prefix: usize) -> Vec<u8> {
    ip.iter()
        .enumerate()
        .map(|(index, &b)| {
            let bits = prefix.saturating_sub(index * 8).min(8);
            if bits == 0 {
                0
            } else {
                b & (0xffu8 << (8 - bits))
            }
        })
        .collect()
}

type UnpackResult<T> = std::result::Result<T, String>;

fn take<'m>(msg: &'m [u8], off: usize, length: usize, what: &str) -> UnpackResult<&'m [u8]> {
    msg.get(off..off + length)
        .ok_or_else(|| format!("dns: overflow unpacking {what}"))
}

fn be(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0, |value, &b| (value << 8) | u64::from(b))
}

/// miekg `UnpackDomainName`: the name in presentation format, compression pointers followed.
fn unpack_domain_name(msg: &[u8], mut off: usize) -> UnpackResult<(String, usize)> {
    let mut s: Vec<u8> = Vec::new();
    let mut off1 = 0;
    let mut budget: i64 = 255;
    let mut pointers = 0;
    loop {
        let c = *msg.get(off).ok_or("dns: buffer size too small")? as usize;
        off += 1;
        match c & 0xC0 {
            0x00 => {
                if c == 0 {
                    break;
                }
                if off + c > msg.len() {
                    return Err("dns: buffer size too small".into());
                }
                budget -= c as i64 + 1;
                if budget <= 0 {
                    return Err("dns: domain name exceeded 255 wire-format octets".into());
                }
                for &b in &msg[off..off + c] {
                    if is_label_special(b) {
                        s.push(b'\\');
                        s.push(b);
                    } else if !(b' '..=b'~').contains(&b) {
                        escape_byte(&mut s, b);
                    } else {
                        s.push(b);
                    }
                }
                s.push(b'.');
                off += c;
            }
            0xC0 => {
                let c1 = *msg.get(off).ok_or("dns: buffer size too small")? as usize;
                off += 1;
                if pointers == 0 {
                    off1 = off;
                }
                pointers += 1;
                if pointers > 126 {
                    return Err("dns: too many compression pointers".into());
                }
                off = ((c ^ 0xC0) << 8) | c1;
            }
            _ => return Err("dns: bad rdata".into()),
        }
    }
    if pointers == 0 {
        off1 = off;
    }
    if s.is_empty() {
        return Ok((".".into(), off1));
    }
    Ok((lossy(s), off1))
}

/// miekg `unpackString`: a character string, escaped for presentation.
fn unpack_string(msg: &[u8], off: usize) -> UnpackResult<(String, usize)> {
    let length = *msg.get(off).ok_or("dns: overflow unpacking txt")? as usize;
    let off = off + 1;
    let bytes = msg
        .get(off..off + length)
        .ok_or("dns: overflow unpacking txt")?;
    let mut s = Vec::with_capacity(length);
    for &b in bytes {
        if b == b'"' || b == b'\\' {
            s.push(b'\\');
            s.push(b);
        } else if !(b' '..=b'~').contains(&b) {
            escape_byte(&mut s, b);
        } else {
            s.push(b);
        }
    }
    Ok((lossy(s), off + length))
}

fn unpack_nsec(msg: &[u8], mut off: usize) -> UnpackResult<(Vec<u16>, usize)> {
    let mut types = Vec::new();
    let mut last_window: i64 = -1;
    while off < msg.len() {
        if off + 2 > msg.len() {
            return Err("dns: overflow unpacking NSEC(3)".into());
        }
        let window = i64::from(msg[off]);
        let length = usize::from(msg[off + 1]);
        off += 2;
        if window <= last_window {
            return Err("dns: out of order NSEC(3) block in type bitmap".into());
        }
        if length == 0 {
            return Err("dns: empty NSEC(3) block in type bitmap".into());
        }
        if length > 32 {
            return Err("dns: NSEC(3) block too long in type bitmap".into());
        }
        if off + length > msg.len() {
            return Err("dns: overflowing NSEC(3) block in type bitmap".into());
        }
        for (j, &b) in msg[off..off + length].iter().enumerate() {
            for bit in 0..8 {
                if b & (0x80 >> bit) != 0 {
                    types.push((window as usize * 256 + j * 8 + bit) as u16);
                }
            }
        }
        off += length;
        last_window = window;
    }
    Ok((types, off))
}

fn unpack_apl(msg: &[u8], mut off: usize) -> UnpackResult<(Vec<AplPrefix>, usize)> {
    let mut prefixes = Vec::new();
    while off < msg.len() {
        let header = msg
            .get(off..off + 4)
            .ok_or("dns: overflow unpacking APL prefix")?;
        let family = u16::from_be_bytes([header[0], header[1]]);
        let prefix = header[2];
        let nlen = header[3];
        off += 4;
        let length = match family {
            1 => 4,
            2 => 16,
            _ => return Err("dns: unrecognized APL address family".into()),
        };
        if usize::from(prefix) > 8 * length {
            return Err("dns: APL prefix too long".into());
        }
        let afdlen = usize::from(nlen & 0x7f);
        if afdlen > length {
            return Err("dns: APL length too long".into());
        }
        let data = msg
            .get(off..off + afdlen)
            .ok_or("dns: overflow unpacking APL address")?;
        if data.last() == Some(&0) {
            return Err("dns: extra APL address bits".into());
        }
        let mut ip = vec![0; length];
        ip[..afdlen].copy_from_slice(data);
        off += afdlen;
        prefixes.push(AplPrefix {
            negation: nlen & 0x80 != 0,
            ip,
            prefix,
        });
    }
    Ok((prefixes, off))
}

fn unpack_svcb_value(key: u16, b: &[u8]) -> UnpackResult<SvcbValue> {
    let mut value = svcb_make(key).ok_or("dns: bad SVCB key")?;
    match &mut value {
        SvcbValue::Mandatory(codes) => {
            if !b.len().is_multiple_of(2) {
                return Err("bad svcbmandatory: value length is not a multiple of 2".into());
            }
            *codes = b
                .chunks(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
        }
        SvcbValue::Alpn(alpn) => {
            let mut i = 0;
            while i < b.len() {
                let length = usize::from(b[i]);
                i += 1;
                if i + length > b.len() {
                    return Err("bad svcbalpn: alpn array overflowing".into());
                }
                alpn.push(b[i..i + length].to_vec());
                i += length;
            }
        }
        SvcbValue::NoDefaultAlpn | SvcbValue::Ohttp => {
            if !b.is_empty() {
                return Err("must have no value".into());
            }
        }
        SvcbValue::Port(port) => {
            if b.len() != 2 {
                return Err("bad svcbport: port length is not exactly 2 octets".into());
            }
            *port = u16::from_be_bytes([b[0], b[1]]);
        }
        SvcbValue::Ipv4Hint(hints) => {
            if b.is_empty() || !b.len().is_multiple_of(4) {
                return Err("bad svcbipv4hint".into());
            }
            *hints = b.chunks(4).map(<[u8]>::to_vec).collect();
        }
        SvcbValue::Ech(ech) => *ech = b.to_vec(),
        SvcbValue::Ipv6Hint(hints) => {
            if b.is_empty() || !b.len().is_multiple_of(16) {
                return Err("bad svcbipv6hint".into());
            }
            for chunk in b.chunks(16) {
                if to4(chunk).is_some() {
                    return Err("bad svcbipv6hint: expected ipv6, got ipv4".into());
                }
                hints.push(chunk.to_vec());
            }
        }
        SvcbValue::DohPath(data) | SvcbValue::Local(data) => *data = b.to_vec(),
    }
    Ok(value)
}

fn unpack_svcb(msg: &[u8], mut off: usize) -> UnpackResult<(Vec<SvcbParam>, usize)> {
    let mut params: Vec<SvcbParam> = Vec::new();
    while off < msg.len() {
        let header = msg
            .get(off..off + 4)
            .ok_or("dns: overflow unpacking SVCB")?;
        let key = u16::from_be_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        off += 4;
        let data = msg
            .get(off..off + length)
            .ok_or("dns: overflow unpacking SVCB")?;
        let value = unpack_svcb_value(key, data)?;
        if params.last().is_some_and(|last| key <= last.key) {
            return Err("dns: SVCB keys not in strictly increasing order".into());
        }
        params.push(SvcbParam { key, value });
        off += length;
    }
    Ok((params, off))
}

/// An EDNS0 option unpacked and packed again the way miekg does for its type.
fn normalize_edns_option(code: u16, b: &[u8]) -> UnpackResult<Vec<u8>> {
    let short = || "dns: buffer size too small".to_string();
    Ok(match code {
        1 => {
            if b.len() < 18 {
                return Err(short());
            }
            b[..18].to_vec()
        }
        2 => match b.len() {
            4 => b.to_vec(),
            8 if b[4..8] == [0, 0, 0, 0] => b[..4].to_vec(),
            8 => b.to_vec(),
            _ => return Err(short()),
        },
        8 => {
            if b.len() < 4 {
                return Err(short());
            }
            let family = u16::from_be_bytes([b[0], b[1]]);
            let (netmask, scope) = (b[2], b[3]);
            let length = match family {
                0 => {
                    if netmask != 0 {
                        return Err("bad address family".into());
                    }
                    return Ok(vec![0, 0, 0, scope]);
                }
                1 => 4,
                2 => 16,
                _ => return Err("bad address family".into()),
            };
            if usize::from(netmask) > length * 8 || usize::from(scope) > length * 8 {
                return Err("bad netmask".into());
            }
            let mut addr = vec![0; length];
            let available = (b.len() - 4).min(length);
            addr[..available].copy_from_slice(&b[4..4 + available]);
            let need = usize::from(netmask).div_ceil(8);
            let mut out = vec![b[0], b[1], netmask, scope];
            out.extend_from_slice(&mask_ip(&addr, usize::from(netmask))[..need]);
            out
        }
        9 => match b.len() {
            0 => Vec::new(),
            1..=3 => return Err(short()),
            _ => b[..4].to_vec(),
        },
        11 => match b.len() {
            0 => Vec::new(),
            2 if b == [0, 0] => Vec::new(),
            2 => b.to_vec(),
            length => return Err(format!("length mismatch, want 0/2 but got {length}")),
        },
        15 | 19 => {
            if b.len() < 2 {
                return Err(short());
            }
            b.to_vec()
        }
        18 => {
            let (domain, _) =
                unpack_domain_name(b, 0).map_err(|error| format!("bad agent domain: {error}"))?;
            let mut out = Vec::new();
            pack_domain_name(&mut out, &domain);
            out
        }
        _ => b.to_vec(),
    })
}

fn unpack_opt(msg: &[u8], mut off: usize) -> UnpackResult<(Vec<EdnsOption>, usize)> {
    let mut options = Vec::new();
    while off < msg.len() {
        let header = msg.get(off..off + 4).ok_or("dns: overflow unpacking opt")?;
        let code = u16::from_be_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        off += 4;
        let data = msg
            .get(off..off + length)
            .ok_or("dns: overflow unpacking opt")?;
        options.push(EdnsOption {
            code,
            data: normalize_edns_option(code, data)?,
        });
        off += length;
    }
    Ok((options, off))
}

/// The fields of a type from `msg[off..]`, `msg` ending where the rdata does, as miekg's
/// generated `unpack` reads them.
fn unpack_fields(schema: &[K], msg: &[u8], mut off: usize) -> UnpackResult<(Vec<Field>, usize)> {
    let end = msg.len();
    let mut fields = zero_fields(schema);
    for (index, &kind) in schema.iter().enumerate() {
        let size = |i: usize, fields: &[Field]| num(&fields[i]) as usize;
        let (value, next) = match kind {
            K::U8 => (Field::U8(take(msg, off, 1, "uint8")?[0]), off + 1),
            K::U16 => (Field::U16(be(take(msg, off, 2, "uint16")?) as u16), off + 2),
            K::U32 => (Field::U32(be(take(msg, off, 4, "uint32")?) as u32), off + 4),
            K::U48 => (
                Field::U64(be(take(msg, off, 6, "uint64 as uint48")?)),
                off + 6,
            ),
            K::U64 => (Field::U64(be(take(msg, off, 8, "uint64")?)), off + 8),
            K::A => (Field::Ip(Some(take(msg, off, 4, "a")?.to_vec())), off + 4),
            K::Aaaa => (
                Field::Ip(Some(take(msg, off, 16, "aaaa")?.to_vec())),
                off + 16,
            ),
            K::Name => {
                let (name, next) = unpack_domain_name(msg, off)?;
                (Field::Name(name), next)
            }
            K::Str => {
                let (s, next) = unpack_string(msg, off)?;
                (Field::Str(s), next)
            }
            K::Txt => {
                let mut txt = Vec::new();
                let mut next = off;
                while next < end {
                    let (s, after) = unpack_string(msg, next)?;
                    txt.push(s);
                    next = after;
                }
                (Field::Txt(txt), next)
            }
            K::Octet | K::Any => (Field::Bytes(msg[off.min(end)..].to_vec()), end),
            K::Hex => (
                Field::Str(hex_encode(
                    msg.get(off..).ok_or("dns: overflow unpacking hex")?,
                )),
                end,
            ),
            K::Base64 => (
                Field::Str(base64_encode(
                    msg.get(off..).ok_or("dns: overflow unpacking base64")?,
                )),
                end,
            ),
            K::SizeHex(i) | K::SaltHex(i) => {
                let length = size(i, &fields);
                (
                    Field::Str(hex_encode(take(msg, off, length, "hex")?)),
                    off + length,
                )
            }
            K::SizeBase32(i) => {
                let length = size(i, &fields);
                (
                    Field::Str(base32_encode(take(msg, off, length, "base32")?)),
                    off + length,
                )
            }
            K::SizeBase64(i) => {
                let length = size(i, &fields);
                (
                    Field::Str(base64_encode(take(msg, off, length, "base64")?)),
                    off + length,
                )
            }
            K::Nsec => {
                let (types, next) = unpack_nsec(msg, off)?;
                (Field::Types(types), next)
            }
            K::Names => {
                let mut names = Vec::new();
                let mut next = off;
                while next < end {
                    let (name, after) = unpack_domain_name(msg, next)?;
                    names.push(name);
                    next = after;
                }
                (Field::Names(names), next)
            }
            K::Apl => {
                let (prefixes, next) = unpack_apl(msg, off)?;
                (Field::Apl(prefixes), next)
            }
            K::Pairs => {
                let (params, next) = unpack_svcb(msg, off)?;
                (Field::Svcb(params), next)
            }
            K::Opt => {
                let (options, next) = unpack_opt(msg, off)?;
                (Field::Opt(options), next)
            }
            K::Gateway(i) => match num(&fields[i]) {
                1 => (
                    Field::Gateway(Some(take(msg, off, 4, "a")?.to_vec()), String::new()),
                    off + 4,
                ),
                2 => (
                    Field::Gateway(Some(take(msg, off, 16, "aaaa")?.to_vec()), String::new()),
                    off + 16,
                ),
                3 => {
                    let (name, next) = unpack_domain_name(msg, off)?;
                    (Field::Gateway(None, name), next)
                }
                _ => (Field::Gateway(None, String::new()), off),
            },
        };
        fields[index] = value;
        off = next;
        if index + 1 < schema.len() && kind.checks_end() && off == end {
            return Ok((fields, off));
        }
    }
    Ok((fields, off))
}

/// miekg `UnpackRR(msg, 0)`.
fn unpack_rr(msg: &[u8]) -> UnpackResult<DNSRecord> {
    if msg.is_empty() {
        return Ok(DNSRecord {
            rrtype: 0,
            class: 0,
            ..Default::default()
        });
    }
    let (name, off) = unpack_domain_name(msg, 0)?;
    let header = take(msg, off, 10, "header")?;
    let rrtype = be(&header[0..2]) as u16;
    let class = be(&header[2..4]) as u16;
    let ttl = be(&header[4..8]) as u32;
    let rdlength = be(&header[8..10]) as usize;
    let off = off + 10;
    let end = off + rdlength;
    let msg = msg.get(..end).ok_or("dns: overflowing header size")?;
    let data = match schema(rrtype) {
        Some(schema) if rdlength == 0 => RData::Fields(zero_fields(schema)),
        Some(schema) => {
            let (fields, next) = unpack_fields(schema, msg, off)?;
            if next != end {
                return Err("dns: bad rdlength".into());
            }
            RData::Fields(fields)
        }
        None => RData::Unknown(hex_encode(&msg[off..])),
    };
    Ok(DNSRecord {
        name,
        rrtype,
        class,
        ttl,
        data,
    })
}

/// A presentation-format name in wire format, uncompressed; the empty name is nothing at all.
fn pack_domain_name(out: &mut Vec<u8>, name: &str) {
    if name.is_empty() {
        return;
    }
    if name == "." {
        out.push(0);
        return;
    }
    let s = name.as_bytes();
    let mut label = Vec::new();
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'\\' if is_ddd(&s[i + 1..]) => {
                label.push(ddd_to_byte(&s[i + 1..]));
                i += 4;
            }
            b'\\' if i + 1 < s.len() => {
                label.push(s[i + 1]);
                i += 2;
            }
            b'.' => {
                out.push(label.len() as u8);
                out.append(&mut label);
                i += 1;
            }
            b => {
                label.push(b);
                i += 1;
            }
        }
    }
    if !label.is_empty() {
        out.push(label.len() as u8);
        out.append(&mut label);
    }
    out.push(0);
}

impl DNSRecord {
    /// miekg `UnpackRR`: one record in wire format, names uncompressed.
    pub fn unpack(bytes: &[u8]) -> std::result::Result<DNSRecord, String> {
        unpack_rr(bytes)
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const BASE32_HEX: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";

/// Go's `base32.HexEncoding.WithPadding(base32.NoPadding)`.
fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32_HEX[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(
            BASE32_HEX[((buffer << (5 - bits)) & 31) as usize],
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(rrtype: u16, rdata: &[u8]) -> String {
        let mut wire = b"\x07example\x03com\x00".to_vec();
        wire.extend_from_slice(&rrtype.to_be_bytes());
        wire.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        wire.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(rdata);
        DNSRecord::unpack(&wire).unwrap().to_string()
    }

    #[test]
    fn records_print_as_miekg_does() {
        assert_eq!(text(1, &[1, 1, 1, 1]), "example.com.\t60\tIN\tA\t1.1.1.1");
        assert_eq!(
            text(15, b"\x00\x0a\x04mail\x07example\x03com\x00"),
            "example.com.\t60\tIN\tMX\t10 mail.example.com."
        );
        assert_eq!(
            text(16, b"\x03a b\x02dA"),
            "example.com.\t60\tIN\tTXT\t\"a b\" \"dA\""
        );
        assert!(DNSRecord::unpack(&[0; 3]).is_err());
    }

    #[test]
    fn base32_is_hex_without_padding() {
        // RFC 4648, section 10.
        for (bytes, text) in [
            ("", ""),
            ("f", "CO"),
            ("fo", "CPNG"),
            ("foo", "CPNMU"),
            ("foob", "CPNMUOG"),
            ("fooba", "CPNMUOJ1"),
            ("foobar", "CPNMUOJ1E8"),
        ] {
            assert_eq!(base32_encode(bytes.as_bytes()), text);
        }
        assert_eq!(format_utc(1709210096), "20240229123456");
    }
}
