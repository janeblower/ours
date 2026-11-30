//! `DNSRecordOptions`, with the part of miekg/dns v1.1.72 it relies on: the zone
//! file parser for a single record, `RR.String()`, and `UnpackRR`/`PackRR`.
//!
//! The miekg/dns part is a port: Copyright (c) 2009, The Go Authors; extensions copyright (c)
//! 2011, Miek Gieben; BSD-3-Clause, see `LICENSES/miekg-dns.txt` and `NOTICE`.

use std::collections::VecDeque;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use ours_json::{Node, Value};

use ours_api::options::DNSQueryType;
use ours_codec::types::{base64_decode, base64_encode};
use ours_codec::{Cx, Decode, Encode, Result};

/// A DNS record, written in zone file format or as the base64 of its wire format.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DNSRecordOptions {
    pub record: Option<DNSRecord>,
    /// Whether the record came from base64, which is how it is then written back.
    pub from_base64: bool,
}

impl Decode for DNSRecordOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut text = String::new();
        text.decode(node, cx)?;
        if let Ok(binary) = base64_decode(&text) {
            let record =
                unpack_rr(&binary).map_err(|_| cx.error(node, "parse binary DNS record"))?;
            self.record = Some(record);
            self.from_base64 = true;
            return Ok(());
        }
        // Go leaves `fromBase64` as it was here, which matters when decoding into an existing value.
        let record = parse_record(&text).map_err(|error| cx.error(node, error))?;
        self.record = Some(record.ok_or_else(|| cx.error(node, "empty DNS record"))?);
        Ok(())
    }
}

impl Encode for DNSRecordOptions {
    fn encode(&self) -> Value {
        let Some(record) = &self.record else {
            return Value::String(String::new());
        };
        if !self.from_base64 {
            return Value::String(record.to_string());
        }
        // `sing-box format` packs the record, reads it back and packs it again; when either pack
        // fails Go fails to encode the configuration. A string that is neither base64 nor a
        // record makes reading this one back fail instead.
        let packed = record.pack().and_then(|bytes| match unpack_rr(&bytes) {
            Ok(again) => again.pack().map(|_| bytes),
            Err(_) => Ok(bytes),
        });
        match packed {
            Ok(bytes) => Value::String(base64_encode(&bytes)),
            Err(error) => Value::String(format!("\"pack DNS record: {error}")),
        }
    }
}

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

fn algorithm_from_name(name: &str) -> Option<u8> {
    ALGORITHMS
        .iter()
        .find(|(_, known)| *known == name)
        .map(|&(value, _)| value)
}

/// miekg `TimeToString`: RFC 1982 serial arithmetic around the current time.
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
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// miekg `StringToTime`: Go's `time.Parse("20060102150405", s)`, then serial arithmetic.
fn string_to_time(s: &str) -> Option<u32> {
    const YEAR68: i64 = 1 << 31;
    let b = s.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = b.get(range)?;
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0, |n, &d| n * 10 + i64::from(d - b'0')))
    };
    let year = digits(0..4)?;
    let month = digits(4..6)?;
    let day = digits(6..8)?;
    // The hour is the one field Go also takes as a single digit.
    let (hour, rest) = match digits(8..10) {
        Some(hour) => (hour, 10),
        None => (digits(8..9)?, 9),
    };
    let minute = digits(rest..rest + 2)?;
    let second = digits(rest + 2..rest + 4)?;
    let tail = &b[rest + 4..];
    // Go accepts fractional seconds the layout does not mention.
    let fraction_ok = tail.is_empty()
        || (tail.len() >= 2
            && matches!(tail[0], b'.' | b',')
            && tail[1..].iter().all(u8::is_ascii_digit));
    if !fraction_ok || !(1..=12).contains(&month) || hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ][month as usize - 1];
    if day < 1 || day > month_days {
        return None;
    }
    let unix = days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second;
    let modulus = (unix / YEAR68 - 1).max(0);
    Some((unix - modulus * YEAR68) as u32)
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

/// Go's `net.ParseIP`: 16 bytes, or `None`.
fn parse_ip(s: &str) -> Option<Vec<u8>> {
    if s.contains(':') {
        s.parse::<Ipv6Addr>().ok().map(|ip| ip.octets().to_vec())
    } else {
        s.parse::<Ipv4Addr>()
            .ok()
            .map(|ip| ip.to_ipv6_mapped().octets().to_vec())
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

fn svcb_key_from_string(s: &str) -> u16 {
    if let Some(number) = s.strip_prefix("key") {
        return match parse_uint(number, 16) {
            Some(value) if value != 65535 && !number.starts_with('0') => {
                let key = value as u16;
                if SVCB_KEYS.iter().any(|(known, _)| *known == key) {
                    65535
                } else {
                    key
                }
            }
            _ => 65535,
        };
    }
    SVCB_KEYS
        .iter()
        .find(|(_, name)| *name == s)
        .map_or(65535, |&(key, _)| key)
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

fn svcb_parse_param(b: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let mut data = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            data.push(b[i]);
            i += 1;
            continue;
        }
        if i + 1 == b.len() {
            return Err("escape unterminated".into());
        }
        if b[i + 1].is_ascii_digit() {
            // miekg wants a byte after the three digits too.
            if i + 3 < b.len() && b[i + 2].is_ascii_digit() && b[i + 3].is_ascii_digit() {
                let value = u32::from(b[i + 1] - b'0') * 100
                    + u32::from(b[i + 2] - b'0') * 10
                    + u32::from(b[i + 3] - b'0');
                if let Ok(byte) = u8::try_from(value) {
                    i += 4;
                    data.push(byte);
                    continue;
                }
            }
            return Err("bad escaped octet".into());
        }
        data.push(b[i + 1]);
        i += 2;
    }
    Ok(data)
}

/// The items of a comma-separated list the way miekg cuts it: a trailing comma adds no item.
fn go_cut_list(mut b: &str) -> Vec<&str> {
    let mut items = Vec::new();
    while !b.is_empty() {
        let (item, rest) = b.split_once(',').unwrap_or((b, ""));
        items.push(item);
        b = rest;
    }
    items
}

fn svcb_value_parse(value: &mut SvcbValue, b: &str) -> std::result::Result<(), String> {
    match value {
        SvcbValue::Mandatory(codes) => {
            codes.extend(go_cut_list(b).into_iter().map(svcb_key_from_string))
        }
        SvcbValue::Alpn(alpn) => {
            let s = b.as_bytes();
            let mut current = Vec::new();
            let mut p = 0;
            while p < s.len() {
                let (mut c, q) = next_byte(s, p);
                if q == 0 {
                    return Err("bad svcbalpn: unterminated escape".into());
                }
                p += q;
                if c == b',' {
                    if current.is_empty() {
                        return Err("bad svcbalpn: empty protocol identifier".into());
                    }
                    alpn.push(std::mem::take(&mut current));
                    continue;
                }
                if c == b'\\' {
                    let (dc, dq) = next_byte(s, p);
                    if dq == 0 {
                        return Err(
                            "bad svcbalpn: unterminated escape decoding comma-separated list"
                                .into(),
                        );
                    }
                    if dc != b'\\' && dc != b',' {
                        return Err(
                            "bad svcbalpn: bad escaped character decoding comma-separated list"
                                .into(),
                        );
                    }
                    p += dq;
                    c = dc;
                }
                current.push(c);
            }
            if s.is_empty() {
                return Ok(());
            }
            if current.is_empty() {
                return Err("bad svcbalpn: last protocol identifier empty".into());
            }
            alpn.push(current);
        }
        SvcbValue::NoDefaultAlpn | SvcbValue::Ohttp => {
            if !b.is_empty() {
                return Err("must have no value".into());
            }
        }
        SvcbValue::Port(port) => {
            *port = parse_uint(b, 16).ok_or("bad svcbport: port out of range")? as u16
        }
        SvcbValue::Ipv4Hint(hints) => {
            if b.is_empty() {
                return Err("bad svcbipv4hint: empty hint".into());
            }
            if b.contains(':') {
                return Err("bad svcbipv4hint: expected ipv4, got ipv6".into());
            }
            for e in go_cut_list(b) {
                let ip = parse_ip(e)
                    .and_then(|ip| to4(&ip))
                    .ok_or("bad svcbipv4hint: bad ip")?;
                hints.push(ip.to_vec());
            }
        }
        SvcbValue::Ech(ech) => {
            *ech = base64_decode(b).map_err(|_| "bad svcbech: bad base64 ech")?
        }
        SvcbValue::Ipv6Hint(hints) => {
            if b.is_empty() {
                return Err("bad svcbipv6hint: empty hint".into());
            }
            for e in go_cut_list(b) {
                let ip = parse_ip(e).ok_or("bad svcbipv6hint: bad ip")?;
                if to4(&ip).is_some() {
                    return Err("bad svcbipv6hint: expected ipv6, got ipv4-mapped-ipv6".into());
                }
                hints.push(ip);
            }
        }
        SvcbValue::DohPath(data) | SvcbValue::Local(data) => {
            *data = svcb_parse_param(b.as_bytes())?
        }
    }
    Ok(())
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

/// miekg `IsFqdn`.
fn is_fqdn(s: &str) -> bool {
    let Some(s) = s.strip_suffix('.') else {
        return false;
    };
    if !s.ends_with('\\') {
        return true;
    }
    let backslashes = s.len() - s.trim_end_matches('\\').len();
    backslashes % 2 == 0
}

/// miekg `IsDomainName`.
fn is_domain_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let owned;
    let s = if is_fqdn(name) {
        name.as_bytes()
    } else {
        owned = format!("{name}.");
        owned.as_bytes()
    };
    let (mut off, mut begin, mut was_dot, mut escape) = (0usize, 0usize, false, false);
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'\\' => {
                escape = !escape;
                if off + 1 > 256 {
                    return false;
                }
                if is_ddd(&s[i + 1..]) {
                    i += 3;
                    begin += 3;
                } else {
                    i += 1;
                    begin += 1;
                }
                was_dot = false;
            }
            b'.' => {
                escape = false;
                if i == 0 && s.len() > 1 {
                    return false;
                }
                if was_dot {
                    return false;
                }
                was_dot = true;
                let label = i.saturating_sub(begin);
                if label >= 64 {
                    return false;
                }
                off += 1 + label;
                if off > 256 {
                    return false;
                }
                begin = i + 1;
            }
            _ => {
                escape = false;
                was_dot = false;
            }
        }
        i += 1;
    }
    !escape
}

/// miekg `toAbsoluteName`.
fn to_absolute_name(name: &str, origin: &str) -> Option<String> {
    if name == "@" {
        return (!origin.is_empty()).then(|| origin.to_string());
    }
    if name == "\n" || !is_domain_name(name) {
        return None;
    }
    if is_fqdn(name) {
        return Some(name.to_string());
    }
    if origin.is_empty() {
        return None;
    }
    Some(if origin == "." {
        format!("{name}{origin}")
    } else {
        format!("{name}.{origin}")
    })
}

/// Go's `strconv.ParseUint(s, 10, bits)`.
fn parse_uint(s: &str, bits: u32) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>()
        .ok()
        .filter(|&value| bits == 64 || value >> bits == 0)
}

/// Go's `strconv.ParseUint(s, 16, bits)`.
fn parse_hex_uint(s: &str, bits: u32) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(s, 16)
        .ok()
        .filter(|&value| bits == 64 || value >> bits == 0)
}

/// Go's `strconv.ParseInt(s, 10, 64)`.
fn parse_int(s: &str) -> Option<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

/// Go's `underscoreOK`: underscores only between digits (a base prefix counts as one).
fn underscores_ok(s: &str) -> bool {
    let s = s.strip_prefix(['+', '-']).unwrap_or(s).as_bytes();
    let (mut saw, mut i, mut hex) = (b'^', 0, false);
    if s.len() >= 2 && s[0] == b'0' && matches!(s[1].to_ascii_lowercase(), b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = s[1].eq_ignore_ascii_case(&b'x');
    }
    while i < s.len() {
        let c = s[i];
        i += 1;
        if c.is_ascii_digit() || (hex && c.is_ascii_hexdigit()) {
            saw = b'0';
        } else if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else {
            if saw == b'_' {
                return false;
            }
            saw = b'!';
        }
    }
    saw != b'_'
}

/// Go's `strconv.ParseFloat(s, 64)`.
fn parse_float(s: &str) -> Option<f64> {
    if s.contains('_') {
        return if underscores_ok(s) {
            parse_float(&s.replace('_', ""))
        } else {
            None
        };
    }
    let (negative, body) = match s.as_bytes().first() {
        Some(b'+') => (false, &s[1..]),
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    let sign = if negative { -1.0 } else { 1.0 };
    if body.eq_ignore_ascii_case("inf") || body.eq_ignore_ascii_case("infinity") {
        return Some(sign * f64::INFINITY);
    }
    if body.eq_ignore_ascii_case("nan") {
        // Go takes no sign on NaN.
        return (body.len() == s.len()).then_some(f64::NAN);
    }
    if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        let (mantissa, exponent) = hex.split_once(['p', 'P'])?;
        let exponent: i32 = parse_int(exponent).and_then(|e| i32::try_from(e).ok())?;
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        if whole.is_empty() && fraction.is_empty() {
            return None;
        }
        let mut value = 0.0f64;
        for c in whole.chars().chain(fraction.chars()) {
            value = value * 16.0 + f64::from(c.to_digit(16)?);
        }
        let value = sign * value * 2f64.powi(exponent - 4 * fraction.len() as i32);
        return value.is_finite().then_some(value);
    }
    if body.is_empty()
        || !body
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
    {
        return None;
    }
    let value: f64 = s.parse().ok()?;
    // Go reports a range error for values too large for a float64.
    value.is_finite().then_some(value)
}

/// Go's conversion of a float64 to uint32 on amd64, which goes through int64.
fn float_to_u32(value: f64) -> u32 {
    if value.is_nan() || value.abs() >= i64::MAX as f64 {
        return 0;
    }
    value as i64 as u32
}

/// miekg `stringToTTL`: seconds with optional `s`, `m`, `h`, `d` and `w` units.
fn string_to_ttl(token: &str) -> Option<u32> {
    let (mut s, mut i) = (0u64, 0u64);
    for c in token.chars() {
        let unit = match c {
            's' | 'S' => 1,
            'm' | 'M' => 60,
            'h' | 'H' => 3600,
            'd' | 'D' => 86400,
            'w' | 'W' => 604800,
            '0'..='9' => {
                i = i.wrapping_mul(10).wrapping_add(u64::from(c as u8 - b'0'));
                continue;
            }
            _ => return None,
        };
        s = s.wrapping_add(i.wrapping_mul(unit));
        i = 0;
    }
    u32::try_from(s.wrapping_add(i)).ok()
}

/// miekg `stringToCm`.
fn string_to_cm(token: &str) -> Option<(u8, u8)> {
    let token = token.strip_suffix(['M', 'm']).unwrap_or(token);
    let atoi =
        |s: &str| parse_int(s).filter(|_| s.as_bytes().first().is_some_and(u8::is_ascii_digit));
    let (meters_text, cm_text) = match token.split_once('.') {
        Some((meters, cm)) => (meters, Some(cm)),
        None => (token, None),
    };
    let mut cmeters = 0;
    if let Some(cm) = cm_text {
        let value = atoi(cm)?;
        if cm.len() > 2 {
            return None;
        }
        cmeters = if cm.len() == 1 { value * 10 } else { value };
    }
    let mut meters = 0;
    if cm_text.is_none() || !meters_text.is_empty() {
        meters = atoi(meters_text)?;
        if meters > 90_000_000 || (meters == 90_000_000 && cmeters != 0) {
            return None;
        }
    }
    let (mut e, mut val) = if meters > 0 {
        (2u8, meters)
    } else {
        (0u8, cmeters)
    };
    while val >= 10 {
        e += 1;
        val /= 10;
    }
    Some((e, val as u8))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Token {
    #[default]
    Eof,
    String,
    Blank,
    Quote,
    Newline,
    Rrtype,
    Owner,
    Class,
    DirOrigin,
    DirTtl,
    DirInclude,
    DirGenerate,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Lex {
    token: String,
    value: Token,
    torc: u16,
    line: usize,
    column: usize,
    err: bool,
}

/// A miekg zone file parse error. Without a token, the zone parser fills in its current one.
#[derive(Clone, Debug)]
struct ParseError {
    err: String,
    lex: Option<Lex>,
}

impl ParseError {
    fn new(err: impl Into<String>, lex: &Lex) -> Self {
        ParseError {
            err: err.into(),
            lex: Some(lex.clone()),
        }
    }

    fn bare(err: impl Into<String>) -> Self {
        ParseError {
            err: err.into(),
            lex: None,
        }
    }

    /// An error miekg wraps; the zone parser keeps only its unset message.
    fn wrapped(lex: &Lex) -> Self {
        ParseError::new("", lex)
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let lex = self.lex.clone().unwrap_or_default();
        write!(
            f,
            "dns: {}: {} at line: {}:{}",
            self.err,
            quote_ascii(&lex.token),
            lex.line,
            lex.column
        )
    }
}

/// Go's `strconv.QuoteToASCII`.
fn quote_ascii(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            ' '..='~' => out.push(c),
            c if (c as u32) < 0x20 || c == '\x7f' => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push('"');
    out
}

fn class_from_name(name: &str) -> Option<u16> {
    CLASS_NAMES
        .iter()
        .find(|(_, known)| *known == name)
        .map(|&(value, _)| value)
}

fn number_suffix(token: &str, offset: usize) -> Option<u16> {
    let bytes = token.as_bytes();
    if bytes.len() < offset + 1 {
        return None;
    }
    parse_uint(&String::from_utf8_lossy(&bytes[offset..]), 16).map(|value| value as u16)
}

/// A type given by name or as `TYPEnnn`, as in NSEC type bitmaps.
fn type_from_token(token: &str) -> Option<u16> {
    DNSQueryType::from_name(&token.to_uppercase())
        .map(|t| t.0)
        .or_else(|| number_suffix(token, 4))
}

/// miekg's `generateReader`: the `$GENERATE` template expanded for each value in its range.
struct GenerateReader {
    s: Vec<u8>,
    si: usize,
    cur: i64,
    start: i64,
    end: i64,
    step: i64,
    modified: VecDeque<u8>,
    escape: bool,
    eof: bool,
    lex: Lex,
}

impl GenerateReader {
    fn error(&mut self, message: &str, end: usize) -> ParseError {
        self.eof = true;
        let mut lex = self.lex.clone();
        let start = self.si.saturating_sub(1).min(self.s.len());
        lex.token =
            String::from_utf8_lossy(&self.s[start..end.clamp(start, self.s.len())]).into_owned();
        lex.column += self.si;
        ParseError::new(message, &lex)
    }

    fn read_byte(&mut self) -> std::result::Result<Option<u8>, ParseError> {
        if self.eof {
            return Ok(None);
        }
        if let Some(b) = self.modified.pop_front() {
            return Ok(Some(b));
        }
        if self.si >= self.s.len() {
            self.si = 0;
            self.cur += self.step;
            self.eof = self.cur > self.end || self.cur < 0;
            return Ok(Some(b'\n'));
        }
        let si = self.si;
        self.si += 1;
        match self.s[si] {
            b'\\' => {
                if self.escape {
                    self.escape = false;
                    return Ok(Some(b'\\'));
                }
                self.escape = true;
                self.read_byte()
            }
            b'$' => {
                if self.escape {
                    self.escape = false;
                    return Ok(Some(b'$'));
                }
                if si >= self.s.len() - 1 {
                    self.modified.extend(self.cur.to_string().into_bytes());
                    return Ok(self.modified.pop_front());
                }
                if self.s[si + 1] == b'$' {
                    self.si += 1;
                    return Ok(Some(b'$'));
                }
                let mut format = (0usize, b'd');
                let mut offset = 0;
                if self.s[si + 1] == b'{' {
                    let Some(sep) = self.s[si + 2..].iter().position(|&b| b == b'}') else {
                        let end = self.s.len();
                        return Err(self.error("bad modifier in $GENERATE", end));
                    };
                    let modifier =
                        String::from_utf8_lossy(&self.s[si + 2..si + 2 + sep]).into_owned();
                    match mod_to_printf(&modifier) {
                        Ok((width, base, value)) => {
                            format = (width, base);
                            offset = value;
                        }
                        Err(message) => return Err(self.error(message, si + 3 + sep)),
                    }
                    if self.start + offset < 0 || self.end + offset > (1 << 31) - 1 {
                        return Err(self.error("bad offset in $GENERATE", si + 3 + sep));
                    }
                    self.si += 2 + sep;
                }
                let value = self.cur + offset;
                let (width, base) = format;
                let digits = match base {
                    b'o' => format!("{value:o}"),
                    b'x' => format!("{value:x}"),
                    b'X' => format!("{value:X}"),
                    _ => value.to_string(),
                };
                self.modified
                    .extend(format!("{digits:0>width$}").into_bytes());
                Ok(self.modified.pop_front())
            }
            b => {
                if self.escape {
                    self.escape = false;
                    return self.read_byte();
                }
                Ok(Some(b))
            }
        }
    }
}

/// miekg `modToPrintf`: width, base and offset of a `${offset,width,base}` modifier.
fn mod_to_printf(s: &str) -> std::result::Result<(usize, u8, i64), &'static str> {
    let mut parts = s.splitn(4, ',');
    let offset_text = parts.next().unwrap_or("");
    let width_text = parts.next().unwrap_or("0");
    let base = parts.next().unwrap_or("d");
    if parts.next().is_some() {
        return Err("bad modifier in $GENERATE");
    }
    if !matches!(base, "o" | "d" | "x" | "X") {
        return Err("bad base in $GENERATE");
    }
    let offset = parse_int(offset_text).ok_or("bad offset in $GENERATE")?;
    let width = parse_uint(width_text, 8).ok_or("bad width in $GENERATE")?;
    Ok((width as usize, base.as_bytes()[0], offset))
}

enum Source<'a> {
    Bytes(&'a [u8], usize),
    Generate(Box<GenerateReader>),
}

/// miekg `zlexer`.
struct Lexer<'a> {
    source: Source<'a>,
    done: bool,
    read_error: Option<ParseError>,
    line: usize,
    column: usize,
    com_buf: Vec<u8>,
    l: Lex,
    cached: Option<Lex>,
    brace: i32,
    quote: bool,
    space: bool,
    commt: bool,
    rrtype: bool,
    owner: bool,
    next_l: bool,
    eol: bool,
}

impl<'a> Lexer<'a> {
    fn new(source: Source<'a>) -> Self {
        Lexer {
            source,
            done: false,
            read_error: None,
            line: 1,
            column: 0,
            com_buf: Vec::new(),
            l: Lex::default(),
            cached: None,
            brace: 0,
            quote: false,
            space: false,
            commt: false,
            rrtype: false,
            owner: true,
            next_l: false,
            eol: false,
        }
    }

    fn read_byte(&mut self) -> Option<u8> {
        if self.done {
            return None;
        }
        let next = match &mut self.source {
            Source::Bytes(input, pos) => {
                let next = input.get(*pos).copied();
                *pos += 1;
                Ok(next)
            }
            Source::Generate(reader) => reader.read_byte(),
        };
        let c = match next {
            Ok(Some(c)) => c,
            Ok(None) => {
                self.done = true;
                return None;
            }
            Err(error) => {
                self.done = true;
                self.read_error = Some(error);
                return None;
            }
        };
        if self.eol {
            self.line += 1;
            self.column = 0;
            self.eol = false;
        }
        if c == b'\n' {
            self.eol = true;
        } else {
            self.column += 1;
        }
        Some(c)
    }

    fn peek(&mut self) -> Lex {
        if self.next_l {
            return self.l.clone();
        }
        let (l, ok) = self.next();
        if !ok {
            return l;
        }
        if self.next_l {
            self.cached = Some(l.clone());
        } else {
            self.next_l = true;
        }
        l
    }

    fn classify(&mut self, with_prefixes: bool) -> bool {
        if self.rrtype {
            return true;
        }
        let upper = self.l.token.to_uppercase();
        if let Some(DNSQueryType(rrtype)) = DNSQueryType::from_name(&upper) {
            self.l.value = Token::Rrtype;
            self.l.torc = rrtype;
            self.rrtype = true;
        } else if with_prefixes && upper.starts_with("TYPE") {
            let Some(rrtype) = number_suffix(&self.l.token, 4) else {
                self.l.token = "unknown RR type".into();
                self.l.err = true;
                return false;
            };
            self.l.value = Token::Rrtype;
            self.l.torc = rrtype;
            self.rrtype = true;
        }
        if !with_prefixes {
            return true;
        }
        if let Some(class) = class_from_name(&upper) {
            self.l.value = Token::Class;
            self.l.torc = class;
        } else if upper.starts_with("CLASS") {
            let Some(class) = number_suffix(&self.l.token, 5) else {
                self.l.token = "unknown class".into();
                self.l.err = true;
                return false;
            };
            self.l.value = Token::Class;
            self.l.torc = class;
        }
        true
    }

    fn next(&mut self) -> (Lex, bool) {
        if let Some(l) = self.cached.take() {
            return (l, true);
        }
        if self.next_l {
            self.next_l = false;
            return (self.l.clone(), true);
        }
        if self.l.err {
            return (Lex::default(), false);
        }
        let mut s: Vec<u8> = Vec::new();
        let mut com: Vec<u8> = std::mem::take(&mut self.com_buf);
        let mut escape = false;
        while let Some(x) = self.read_byte() {
            self.l.line = self.line;
            self.l.column = self.column;
            match x {
                b' ' | b'\t' => {
                    if escape || self.quote {
                        s.push(x);
                        escape = false;
                        continue;
                    }
                    if self.commt {
                        com.push(x);
                        continue;
                    }
                    let mut ret = None;
                    if s.is_empty() {
                    } else if self.owner {
                        self.l.value = Token::Owner;
                        self.l.token = lossy(s.clone());
                        match self.l.token.to_uppercase().as_str() {
                            "$TTL" => self.l.value = Token::DirTtl,
                            "$ORIGIN" => self.l.value = Token::DirOrigin,
                            "$INCLUDE" => self.l.value = Token::DirInclude,
                            "$GENERATE" => self.l.value = Token::DirGenerate,
                            _ => {}
                        }
                        ret = Some(self.l.clone());
                    } else {
                        self.l.value = Token::String;
                        self.l.token = lossy(s.clone());
                        if !self.classify(true) {
                            return (self.l.clone(), true);
                        }
                        ret = Some(self.l.clone());
                    }
                    self.owner = false;
                    if !self.space {
                        self.space = true;
                        self.l.value = Token::Blank;
                        self.l.token = " ".into();
                        match ret {
                            None => return (self.l.clone(), true),
                            Some(_) => self.next_l = true,
                        }
                    }
                    if let Some(ret) = ret {
                        return (ret, true);
                    }
                }
                b';' => {
                    if escape || self.quote {
                        s.push(x);
                        escape = false;
                        continue;
                    }
                    self.commt = true;
                    self.com_buf.clear();
                    if com.len() > 1 {
                        com.push(b' ');
                    }
                    com.push(b';');
                    if !s.is_empty() {
                        self.com_buf = com;
                        self.l.value = Token::String;
                        self.l.token = lossy(s);
                        return (self.l.clone(), true);
                    }
                }
                b'\r' => {
                    escape = false;
                    if self.quote {
                        s.push(x);
                    }
                }
                b'\n' => {
                    escape = false;
                    if self.quote {
                        s.push(x);
                        continue;
                    }
                    if self.commt {
                        self.commt = false;
                        self.rrtype = false;
                        if self.brace == 0 {
                            self.owner = true;
                            self.l.value = Token::Newline;
                            self.l.token = "\n".into();
                            return (self.l.clone(), true);
                        }
                        self.com_buf = com.clone();
                        continue;
                    }
                    if self.brace == 0 {
                        let mut ret = None;
                        if !s.is_empty() {
                            self.l.value = Token::String;
                            self.l.token = lossy(std::mem::take(&mut s));
                            self.classify(false);
                            ret = Some(self.l.clone());
                        }
                        self.l.value = Token::Newline;
                        self.l.token = "\n".into();
                        self.com_buf.clear();
                        self.rrtype = false;
                        self.owner = true;
                        if let Some(ret) = ret {
                            self.next_l = true;
                            return (ret, true);
                        }
                        return (self.l.clone(), true);
                    }
                }
                b'\\' => {
                    if self.commt {
                        com.push(x);
                        continue;
                    }
                    if escape {
                        s.push(x);
                        escape = false;
                        continue;
                    }
                    s.push(x);
                    escape = true;
                }
                b'"' => {
                    if self.commt {
                        com.push(x);
                        continue;
                    }
                    if escape {
                        s.push(x);
                        escape = false;
                        continue;
                    }
                    self.space = false;
                    let mut ret = None;
                    if !s.is_empty() {
                        self.l.value = Token::String;
                        self.l.token = lossy(std::mem::take(&mut s));
                        ret = Some(self.l.clone());
                    }
                    self.l.value = Token::Quote;
                    self.l.token = "\"".into();
                    self.quote = !self.quote;
                    if let Some(ret) = ret {
                        self.next_l = true;
                        return (ret, true);
                    }
                    return (self.l.clone(), true);
                }
                b'(' | b')' => {
                    if self.commt {
                        com.push(x);
                        continue;
                    }
                    if escape || self.quote {
                        s.push(x);
                        escape = false;
                        continue;
                    }
                    if x == b')' {
                        self.brace -= 1;
                        if self.brace < 0 {
                            self.l.token = "extra closing brace".into();
                            self.l.err = true;
                            return (self.l.clone(), true);
                        }
                    } else {
                        self.brace += 1;
                    }
                }
                _ => {
                    escape = false;
                    if self.commt {
                        com.push(x);
                        continue;
                    }
                    s.push(x);
                    self.space = false;
                }
            }
        }
        if self.read_error.is_some() {
            return (Lex::default(), false);
        }
        let mut ret = None;
        if !s.is_empty() {
            self.l.value = Token::String;
            self.l.token = lossy(s);
            ret = Some(self.l.clone());
            if com.is_empty() {
                return (self.l.clone(), true);
            }
        }
        if !com.is_empty() {
            self.l.value = Token::Newline;
            self.l.token = "\n".into();
            if let Some(ret) = ret {
                self.next_l = true;
                return (ret, true);
            }
            return (self.l.clone(), true);
        }
        if self.brace != 0 {
            self.l.token = "unbalanced brace".into();
            self.l.err = true;
            return (self.l.clone(), true);
        }
        (Lex::default(), false)
    }

    fn tok(&mut self) -> Lex {
        self.next().0
    }
}

type ParseResult<T> = std::result::Result<T, ParseError>;

fn slurp_remainder(c: &mut Lexer) -> ParseResult<()> {
    let l = c.tok();
    match l.value {
        Token::Blank => {
            let l = c.tok();
            if l.value != Token::Newline && l.value != Token::Eof {
                return Err(ParseError::new("garbage after rdata", &l));
            }
        }
        Token::Newline | Token::Eof => {}
        _ => return Err(ParseError::new("garbage after rdata", &l)),
    }
    Ok(())
}

fn ending_to_string(c: &mut Lexer, errstr: &str) -> ParseResult<String> {
    let mut s = String::new();
    let mut l = c.tok();
    while l.value != Token::Newline && l.value != Token::Eof {
        if l.err {
            return Err(ParseError::new(errstr, &l));
        }
        match l.value {
            Token::String => s.push_str(&l.token),
            Token::Blank => {}
            _ => return Err(ParseError::new(errstr, &l)),
        }
        l = c.tok();
    }
    Ok(s)
}

/// miekg `escapedStringOffset`.
fn escaped_string_offset(s: &[u8], desired: usize) -> Option<Option<usize>> {
    let (mut current, mut i) = (0, 0);
    while i < s.len() {
        current += 1;
        if s[i] != b'\\' {
            i += 1;
        } else if is_ddd(&s[i + 1..]) {
            i += 4;
        } else if s.len() - i - 1 < 1 {
            return None;
        } else {
            i += 2;
        }
        if current >= desired {
            return Some(Some(i));
        }
    }
    Some(None)
}

fn ending_to_txt_slice(c: &mut Lexer, errstr: &str) -> ParseResult<Vec<String>> {
    let mut l = c.tok();
    if l.err {
        return Err(ParseError::new(errstr, &l));
    }
    let mut out = Vec::new();
    let (mut quote, mut empty) = (false, false);
    while l.value != Token::Newline && l.value != Token::Eof {
        if l.err {
            return Err(ParseError::new(errstr, &l));
        }
        match l.value {
            Token::String => {
                empty = false;
                let token = l.token.as_bytes();
                let mut p = 0;
                loop {
                    let offset = escaped_string_offset(&token[p..], 255)
                        .ok_or_else(|| ParseError::new(errstr, &l))?;
                    match offset {
                        Some(i) if p + i != token.len() => {
                            out.push(lossy(token[p..p + i].to_vec()));
                            p += i;
                        }
                        _ => {
                            out.push(lossy(token[p..].to_vec()));
                            break;
                        }
                    }
                }
            }
            Token::Blank => {
                if quote {
                    return Err(ParseError::new(errstr, &l));
                }
            }
            Token::Quote => {
                if empty && quote {
                    out.push(String::new());
                }
                quote = !quote;
                empty = true;
            }
            _ => return Err(ParseError::new(errstr, &l)),
        }
        l = c.tok();
    }
    if quote {
        return Err(ParseError::new(errstr, &l));
    }
    Ok(out)
}

fn parse_name(c: &mut Lexer, origin: &str, errstr: &str) -> ParseResult<String> {
    let l = c.tok();
    match to_absolute_name(&l.token, origin) {
        Some(name) if !l.err => Ok(name),
        _ => Err(ParseError::new(errstr, &l)),
    }
}

fn parse_number(c: &mut Lexer, bits: u32, errstr: &str) -> ParseResult<u64> {
    let l = c.tok();
    match parse_uint(&l.token, bits) {
        Some(value) if !l.err => Ok(value),
        _ => Err(ParseError::new(errstr, &l)),
    }
}

/// A quoted NAPTR field: a quote, an optional string, a quote.
fn parse_quoted(c: &mut Lexer, errstr: &str) -> ParseResult<String> {
    c.tok();
    let l = c.tok();
    if l.value != Token::Quote {
        return Err(ParseError::new(errstr, &l));
    }
    let l = c.tok();
    match l.value {
        Token::String => {
            let value = l.token;
            let l = c.tok();
            if l.value != Token::Quote {
                return Err(ParseError::new(errstr, &l));
            }
            Ok(value)
        }
        Token::Quote => Ok(String::new()),
        _ => Err(ParseError::new(errstr, &l)),
    }
}

fn parse_type_bitmap(c: &mut Lexer, errstr: &str) -> ParseResult<Vec<u16>> {
    let mut types = Vec::new();
    let mut l = c.tok();
    while l.value != Token::Newline && l.value != Token::Eof {
        match l.value {
            Token::Blank => {}
            Token::String => {
                types.push(type_from_token(&l.token).ok_or_else(|| ParseError::new(errstr, &l))?)
            }
            _ => return Err(ParseError::new(errstr, &l)),
        }
        l = c.tok();
    }
    Ok(types)
}

/// miekg `stringToNodeID`; `Ok(None)` is the nil error it returns for a lexer error token.
fn parse_node_id(c: &mut Lexer) -> ParseResult<Option<u64>> {
    let l = c.tok();
    let t = l.token.as_bytes();
    let error = || ParseError::new("bad NID/L64 NodeID/Locator64", &l);
    if t.len() < 19 {
        return Err(error());
    }
    if t[4] != b':' && t[9] != b':' && t[14] != b':' {
        return Err(error());
    }
    let digits: Vec<u8> = [&t[0..4], &t[5..9], &t[10..14], &t[15..19]].concat();
    let value = parse_hex_uint(&String::from_utf8_lossy(&digits), 64).ok_or_else(error)?;
    Ok((!l.err).then_some(value))
}

fn parse_dnskey(c: &mut Lexer, typ: &str) -> ParseResult<Vec<Field>> {
    let flags = parse_number(c, 16, &format!("bad {typ} Flags"))? as u16;
    c.tok();
    let protocol = parse_number(c, 8, &format!("bad {typ} Protocol"))? as u8;
    c.tok();
    let algorithm = parse_number(c, 8, &format!("bad {typ} Algorithm"))? as u8;
    let key = ending_to_string(c, &format!("bad {typ} PublicKey"))?;
    Ok(vec![
        Field::U16(flags),
        Field::U8(protocol),
        Field::U8(algorithm),
        Field::Str(key),
    ])
}

fn parse_ds(c: &mut Lexer, typ: &str) -> ParseResult<Vec<Field>> {
    let key_tag = parse_number(c, 16, &format!("bad {typ} KeyTag"))? as u16;
    c.tok();
    let l = c.tok();
    let algorithm = match parse_uint(&l.token, 8) {
        Some(value) => value as u8,
        None => match algorithm_from_name(&l.token.to_uppercase()) {
            Some(value) if !l.err => value,
            _ => return Err(ParseError::new(format!("bad {typ} Algorithm"), &l)),
        },
    };
    c.tok();
    let digest_type = parse_number(c, 8, &format!("bad {typ} DigestType"))? as u8;
    let digest = ending_to_string(c, &format!("bad {typ} Digest"))?;
    Ok(vec![
        Field::U16(key_tag),
        Field::U8(algorithm),
        Field::U8(digest_type),
        Field::Str(digest),
    ])
}

fn parse_rrsig(c: &mut Lexer, origin: &str) -> ParseResult<Vec<Field>> {
    let l = c.tok();
    let upper = l.token.to_uppercase();
    let covered = match DNSQueryType::from_name(&upper) {
        Some(t) => t.0,
        None if upper.starts_with("TYPE") => number_suffix(&l.token, 4)
            .ok_or_else(|| ParseError::new("bad RRSIG Typecovered", &l))?,
        None => return Err(ParseError::new("bad RRSIG Typecovered", &l)),
    };
    c.tok();
    let l = c.tok();
    if l.err {
        return Err(ParseError::new("bad RRSIG Algorithm", &l));
    }
    let algorithm = match parse_uint(&l.token, 8) {
        Some(value) => value as u8,
        None => algorithm_from_name(&l.token)
            .ok_or_else(|| ParseError::new("bad RRSIG Algorithm", &l))?,
    };
    c.tok();
    let labels = parse_number(c, 8, "bad RRSIG Labels")? as u8;
    c.tok();
    let orig_ttl = parse_number(c, 32, "bad RRSIG OrigTtl")? as u32;
    c.tok();
    let mut time = |message: &str| -> ParseResult<u32> {
        let l = c.tok();
        match string_to_time(&l.token) {
            Some(value) => Ok(value),
            None => parse_uint(&l.token, 32)
                .map(|value| value as u32)
                .ok_or_else(|| ParseError::new(message, &l)),
        }
    };
    let expiration = time("bad RRSIG Expiration")?;
    c.tok();
    let l = c.tok();
    let inception = match string_to_time(&l.token) {
        Some(value) => value,
        None => parse_uint(&l.token, 32)
            .map(|value| value as u32)
            .ok_or_else(|| ParseError::new("bad RRSIG Inception", &l))?,
    };
    c.tok();
    let key_tag = parse_number(c, 16, "bad RRSIG KeyTag")? as u16;
    c.tok();
    let signer = parse_name(c, origin, "bad RRSIG SignerName")?;
    let signature = ending_to_string(c, "bad RRSIG Signature")?;
    Ok(vec![
        Field::U16(covered),
        Field::U8(algorithm),
        Field::U8(labels),
        Field::U32(orig_ttl),
        Field::U32(expiration),
        Field::U32(inception),
        Field::U16(key_tag),
        Field::Name(signer),
        Field::Str(signature),
    ])
}

fn parse_loc(c: &mut Lexer) -> ParseResult<Vec<Field>> {
    const EQUATOR: u32 = 1 << 31;
    let check =
        |token: &str, value: u32, positive: &str, negative: &str, limit: u32| -> Option<u32> {
            if value > limit {
                return None;
            }
            if token.eq_ignore_ascii_case(positive) {
                Some(EQUATOR.wrapping_add(value))
            } else if token.eq_ignore_ascii_case(negative) {
                Some(EQUATOR.wrapping_sub(value))
            } else {
                None
            }
        };
    let coordinate =
        |c: &mut Lexer, name: &str, max: u64, positive: &str, negative: &str, sides: &str| {
            let limit = max as u32 * 1000 * 60 * 60;
            let l = c.tok();
            let degrees = match parse_uint(&l.token, 32) {
                Some(value) if !l.err && value <= max => value as u32,
                _ => return Err(ParseError::new(format!("bad LOC {name}"), &l)),
            };
            let mut value = 1000 * 60 * 60 * degrees;
            c.tok();
            let l = c.tok();
            if let Some(done) = check(&l.token, value, positive, negative, limit) {
                return Ok(done);
            }
            match parse_uint(&l.token, 32) {
                Some(minutes) if !l.err && minutes <= 59 => value += 1000 * 60 * minutes as u32,
                _ => return Err(ParseError::new(format!("bad LOC {name} minutes"), &l)),
            }
            c.tok();
            let l = c.tok();
            match parse_float(&l.token) {
                Some(seconds) if !l.err && !(seconds < 0.0 || seconds >= 60.0) => {
                    value = value.wrapping_add(float_to_u32(1000.0 * seconds));
                }
                _ => return Err(ParseError::new(format!("bad LOC {name} seconds"), &l)),
            }
            c.tok();
            let l = c.tok();
            check(&l.token, value, positive, negative, limit)
                .ok_or_else(|| ParseError::new(format!("bad LOC {name} {sides}"), &l))
        };
    let latitude = coordinate(c, "Latitude", 90, "n", "s", "North/South")?;
    c.tok();
    let longitude = coordinate(c, "Longitude", 180, "e", "w", "East/West")?;
    c.tok();
    let l = c.tok();
    if l.token.is_empty() || l.err {
        return Err(ParseError::new("bad LOC Altitude", &l));
    }
    let token = l.token.strip_suffix(['M', 'm']).unwrap_or(&l.token);
    let altitude = parse_float(token).ok_or_else(|| ParseError::new("bad LOC Altitude", &l))?;
    let altitude = float_to_u32(altitude * 100.0 + 10_000_000.0 + 0.5);
    let (mut size, mut horiz, mut vert) = (0x12u8, 0x16u8, 0x13u8);
    let mut count = 0;
    let mut l = c.tok();
    while l.value != Token::Newline && l.value != Token::Eof {
        match l.value {
            Token::String => {
                let (target, name) = match count {
                    0 => (Some(&mut size), "bad LOC Size"),
                    1 => (Some(&mut horiz), "bad LOC HorizPre"),
                    2 => (Some(&mut vert), "bad LOC VertPre"),
                    _ => (None, ""),
                };
                if let Some(target) = target {
                    let (e, m) = string_to_cm(&l.token).ok_or_else(|| ParseError::new(name, &l))?;
                    *target = (e & 0x0f) | ((m << 4) & 0xf0);
                }
                count += 1;
            }
            Token::Blank => {}
            _ => return Err(ParseError::new("bad LOC Size, HorizPre or VertPre", &l)),
        }
        l = c.tok();
    }
    Ok(vec![
        Field::U8(0),
        Field::U8(size),
        Field::U8(horiz),
        Field::U8(vert),
        Field::U32(latitude),
        Field::U32(longitude),
        Field::U32(altitude),
    ])
}

/// miekg `parseAddrHostUnion` for IPSECKEY and AMTRELAY gateways.
fn parse_gateway(l: &Lex, origin: &str, gateway_type: u8) -> ParseResult<Field> {
    let (mut addr, mut host) = (None, String::new());
    match gateway_type {
        0 => {
            if l.token != "." {
                return Err(ParseError::wrapped(l));
            }
        }
        1 | 2 => {
            let ip = parse_ip(&l.token).ok_or_else(|| ParseError::wrapped(l))?;
            if to4(&ip).is_none() == (gateway_type == 1) {
                return Err(ParseError::wrapped(l));
            }
            addr = Some(ip);
        }
        3 => host = to_absolute_name(&l.token, origin).ok_or_else(|| ParseError::wrapped(l))?,
        _ => {}
    }
    Ok(Field::Gateway(addr, host))
}

fn parse_apl(c: &mut Lexer) -> ParseResult<Vec<Field>> {
    let mut prefixes: Option<Vec<AplPrefix>> = None;
    loop {
        let l = c.tok();
        if l.value == Token::Newline || l.value == Token::Eof {
            break;
        }
        if l.value == Token::Blank && prefixes.is_some() {
            continue;
        }
        if l.value != Token::String {
            return Err(ParseError::new("unexpected APL field", &l));
        }
        let (family, cidr) = l
            .token
            .split_once(':')
            .ok_or_else(|| ParseError::new("missing colon in APL field", &l))?;
        let (negation, family) = match family.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, family),
        };
        let afi = parse_uint(family, 16).ok_or_else(|| ParseError::wrapped(&l))?;
        let length = match afi {
            1 => 4,
            2 => 16,
            _ => return Err(ParseError::new("unrecognized APL family", &l)),
        };
        let (address, bits) = cidr
            .split_once('/')
            .ok_or_else(|| ParseError::wrapped(&l))?;
        let ip = if address.contains(':') {
            address
                .parse::<Ipv6Addr>()
                .ok()
                .map(|ip| ip.octets().to_vec())
        } else {
            address
                .parse::<Ipv4Addr>()
                .ok()
                .map(|ip| ip.octets().to_vec())
        }
        .ok_or_else(|| ParseError::wrapped(&l))?;
        let prefix = parse_uint(bits, 64)
            .filter(|&n| n <= ip.len() as u64 * 8)
            .ok_or_else(|| ParseError::wrapped(&l))?;
        let masked = mask_ip(&ip, prefix as usize);
        if masked != ip {
            return Err(ParseError::new("extra bits in APL address", &l));
        }
        if masked.len() != length {
            return Err(ParseError::new("address mismatch with the APL family", &l));
        }
        prefixes.get_or_insert_with(Vec::new).push(AplPrefix {
            negation,
            ip: masked,
            prefix: prefix as u8,
        });
    }
    Ok(vec![Field::Apl(prefixes.unwrap_or_default())])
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

fn parse_svcb(c: &mut Lexer, origin: &str) -> ParseResult<Vec<Field>> {
    let l = c.tok();
    let priority = match parse_uint(&l.token, 16) {
        Some(value) if !l.err => value as u16,
        _ => return Err(ParseError::new("bad SVCB priority", &l)),
    };
    c.tok();
    let target = parse_name(c, origin, "bad SVCB Target")?;
    let mut params = Vec::new();
    let mut can_have_next_key = true;
    let mut l = c.tok();
    while l.value != Token::Newline && l.value != Token::Eof {
        match l.value {
            Token::String => {
                if !can_have_next_key {
                    return Err(ParseError::new("bad SVCB value quotation", &l));
                }
                let (key, mut value) = match l.token.find('=') {
                    None => (l.token.clone(), String::new()),
                    Some(0) => return Err(ParseError::new("bad SVCB key", &l)),
                    Some(index) => (
                        l.token[..index].to_string(),
                        l.token[index + 1..].to_string(),
                    ),
                };
                if l.token.contains('=') && value.is_empty() {
                    l = c.tok();
                    if l.value == Token::Quote {
                        can_have_next_key = false;
                        l = c.tok();
                        match l.value {
                            Token::String => {
                                value = l.token.clone();
                                l = c.tok();
                                if l.value != Token::Quote {
                                    return Err(ParseError::new("SVCB unterminated value", &l));
                                }
                            }
                            Token::Quote => {}
                            _ => return Err(ParseError::new("bad SVCB value", &l)),
                        }
                    }
                }
                let code = svcb_key_from_string(&key);
                let mut parsed =
                    svcb_make(code).ok_or_else(|| ParseError::new("bad SVCB key", &l))?;
                svcb_value_parse(&mut parsed, &value).map_err(|_| ParseError::wrapped(&l))?;
                params.push(SvcbParam {
                    key: code,
                    value: parsed,
                });
            }
            Token::Quote => {
                return Err(ParseError::new("SVCB key can't contain double quotes", &l));
            }
            Token::Blank => can_have_next_key = true,
            _ => return Err(ParseError::new("bad SVCB values", &l)),
        }
        l = c.tok();
    }
    Ok(vec![
        Field::U16(priority),
        Field::Name(target),
        Field::Svcb(params),
    ])
}

/// The rdata of a type, parsed as miekg's `parse` method of its struct does.
fn parse_rdata(rrtype: u16, c: &mut Lexer, o: &str) -> ParseResult<Vec<Field>> {
    let tn = type_name(rrtype);
    let fields = match rrtype {
        1 => {
            let l = c.tok();
            let ip = if l.token.contains(':') {
                None
            } else {
                l.token.parse::<Ipv4Addr>().ok()
            };
            match ip {
                // sing-box unmaps the address, so it is kept as 4 bytes.
                Some(ip) if !l.err => vec![Field::Ip(Some(ip.octets().to_vec()))],
                _ => return Err(ParseError::new("bad A A", &l)),
            }
        }
        28 => {
            let l = c.tok();
            let ip = if l.token.contains(':') {
                l.token.parse::<Ipv6Addr>().ok()
            } else {
                None
            };
            match ip {
                Some(ip) if !l.err => vec![Field::Ip(Some(ip.octets().to_vec()))],
                _ => return Err(ParseError::new("bad AAAA AAAA", &l)),
            }
        }
        2 | 3 | 4 | 5 | 7 | 8 | 9 | 12 | 23 | 39 => {
            let field = match rrtype {
                2 => "Ns",
                3 => "Md",
                4 => "Mf",
                7 => "Mb",
                8 => "Mg",
                9 => "Mr",
                12 | 23 => "Ptr",
                _ => "Target",
            };
            vec![Field::Name(parse_name(c, o, &format!("bad {tn} {field}"))?)]
        }
        6 => {
            let ns = parse_name(c, o, "bad SOA Ns")?;
            c.tok();
            let mbox = parse_name(c, o, "bad SOA Mbox")?;
            c.tok();
            let mut fields = vec![Field::Name(ns), Field::Name(mbox)];
            for index in 0..5 {
                let l = c.tok();
                if l.err {
                    return Err(ParseError::new("bad SOA zone parameter", &l));
                }
                let value = match parse_uint(&l.token, 32) {
                    Some(number) => number as u32,
                    // Every field but the serial may be a duration with units.
                    None if index > 0 => string_to_ttl(&l.token)
                        .ok_or_else(|| ParseError::new("bad SOA zone parameter", &l))?,
                    None => return Err(ParseError::new("bad SOA zone parameter", &l)),
                };
                fields.push(Field::U32(value));
                if index < 4 {
                    c.tok();
                }
            }
            fields
        }
        10 | 41 | 128 | 250 | 255 => {
            return Err(ParseError::bare(format!(
                "{tn} records do not have a presentation format"
            )));
        }
        13 | 20 => {
            let message = if rrtype == 13 {
                "bad HINFO Fields"
            } else {
                "bad ISDN Fields"
            };
            let mut chunks = ending_to_txt_slice(c, message)?;
            if chunks.is_empty() {
                return Ok(vec![Field::Str(String::new()), Field::Str(String::new())]);
            }
            if chunks.len() == 1 {
                let fields: Vec<String> =
                    chunks[0].split_whitespace().map(str::to_string).collect();
                if fields.len() > 1 {
                    chunks = fields;
                } else {
                    chunks.push(String::new());
                }
            }
            return Ok(vec![
                Field::Str(chunks[0].clone()),
                Field::Str(chunks[1..].join(" ")),
            ]);
        }
        14 | 17 | 58 => {
            let names = match rrtype {
                14 => ["Rmail", "Email"],
                17 => ["Mbox", "Txt"],
                _ => ["PreviousName", "NextName"],
            };
            let first = parse_name(c, o, &format!("bad {tn} {}", names[0]))?;
            c.tok();
            vec![
                Field::Name(first),
                Field::Name(parse_name(c, o, &format!("bad {tn} {}", names[1]))?),
            ]
        }
        15 | 18 | 21 | 36 | 107 => {
            let names = match rrtype {
                15 => ["Pref", "Mx"],
                18 => ["Subtype", "Hostname"],
                21 => ["Preference", "Host"],
                36 => ["Pref", "Exchanger"],
                _ => ["Preference", "Fqdn"],
            };
            let preference = parse_number(c, 16, &format!("bad {tn} {}", names[0]))? as u16;
            c.tok();
            vec![
                Field::U16(preference),
                Field::Name(parse_name(c, o, &format!("bad {tn} {}", names[1]))?),
            ]
        }
        16 | 56 | 99 | 258 | 261 => {
            let message = match rrtype {
                56 => "bad NINFO ZSData".to_string(),
                261 => "bad RESINFO Resinfo".to_string(),
                _ => format!("bad {tn} Txt"),
            };
            return Ok(vec![Field::Txt(ending_to_txt_slice(c, &message)?)]);
        }
        19 => {
            let l = c.tok();
            if l.err {
                return Err(ParseError::new("bad X25 PSDNAddress", &l));
            }
            vec![Field::Str(l.token)]
        }
        100 => {
            let txt = ending_to_txt_slice(c, "bad UINFO Uinfo")?;
            return Ok(vec![Field::Str(txt.into_iter().next().unwrap_or_default())]);
        }
        24 | 46 => return parse_rrsig(c, o),
        25 | 48 | 57 | 60 => return parse_dnskey(c, &tn),
        26 => {
            let preference = parse_number(c, 16, "bad PX Preference")? as u16;
            c.tok();
            let map822 = parse_name(c, o, "bad PX Map822")?;
            c.tok();
            vec![
                Field::U16(preference),
                Field::Name(map822),
                Field::Name(parse_name(c, o, "bad PX Mapx400")?),
            ]
        }
        27 => {
            let mut fields = Vec::new();
            for (index, name) in ["Longitude", "Latitude", "Altitude"].iter().enumerate() {
                if index > 0 {
                    c.tok();
                }
                let l = c.tok();
                if parse_float(&l.token).is_none() || l.err {
                    return Err(ParseError::new(format!("bad GPOS {name}"), &l));
                }
                fields.push(Field::Str(l.token));
            }
            fields
        }
        29 => return parse_loc(c),
        30 | 47 => {
            let next = parse_name(c, o, "bad NSEC NextDomain")?;
            return Ok(vec![
                Field::Name(next),
                Field::Types(parse_type_bitmap(c, "bad NSEC TypeBitMap")?),
            ]);
        }
        31 | 32 => {
            let message = if rrtype == 31 {
                "bad EID Endpoint"
            } else {
                "bad NIMLOC Locator"
            };
            return Ok(vec![Field::Str(ending_to_string(c, message)?)]);
        }
        33 => {
            let priority = parse_number(c, 16, "bad SRV Priority")? as u16;
            c.tok();
            let weight = parse_number(c, 16, "bad SRV Weight")? as u16;
            c.tok();
            let port = parse_number(c, 16, "bad SRV Port")? as u16;
            c.tok();
            let target = parse_name(c, o, "bad SRV Target")?;
            vec![
                Field::U16(priority),
                Field::U16(weight),
                Field::U16(port),
                Field::Name(target),
            ]
        }
        35 => {
            let order = parse_number(c, 16, "bad NAPTR Order")? as u16;
            c.tok();
            let preference = parse_number(c, 16, "bad NAPTR Preference")? as u16;
            let flags = parse_quoted(c, "bad NAPTR Flags")?;
            let service = parse_quoted(c, "bad NAPTR Service")?;
            let regexp = parse_quoted(c, "bad NAPTR Regexp")?;
            c.tok();
            let replacement = parse_name(c, o, "bad NAPTR Replacement")?;
            vec![
                Field::U16(order),
                Field::U16(preference),
                Field::Str(flags),
                Field::Str(service),
                Field::Str(regexp),
                Field::Name(replacement),
            ]
        }
        37 => {
            let l = c.tok();
            let cert_type = match CERT_TYPES.iter().find(|(_, name)| *name == l.token) {
                Some(&(value, _)) => value,
                None => parse_uint(&l.token, 16)
                    .ok_or_else(|| ParseError::new("bad CERT Type", &l))?
                    as u16,
            };
            c.tok();
            let key_tag = parse_number(c, 16, "bad CERT KeyTag")? as u16;
            c.tok();
            let l = c.tok();
            let algorithm = match algorithm_from_name(&l.token) {
                Some(value) => value,
                None => parse_uint(&l.token, 8)
                    .ok_or_else(|| ParseError::new("bad CERT Algorithm", &l))?
                    as u8,
            };
            let certificate = ending_to_string(c, "bad CERT Certificate")?;
            return Ok(vec![
                Field::U16(cert_type),
                Field::U16(key_tag),
                Field::U8(algorithm),
                Field::Str(certificate),
            ]);
        }
        42 => return parse_apl(c),
        43 | 59 | 32768 | 32769 => return parse_ds(c, &tn),
        44 => {
            let algorithm = parse_number(c, 8, "bad SSHFP Algorithm")? as u8;
            c.tok();
            let kind = parse_number(c, 8, "bad SSHFP Type")? as u8;
            c.tok();
            let fingerprint = ending_to_string(c, "bad SSHFP Fingerprint")?;
            return Ok(vec![
                Field::U8(algorithm),
                Field::U8(kind),
                Field::Str(fingerprint),
            ]);
        }
        45 => {
            let precedence = parse_number(c, 8, "bad IPSECKEY value")? as u8;
            c.tok();
            let gateway_type = parse_number(c, 8, "bad IPSECKEY value")? as u8;
            c.tok();
            let algorithm = parse_number(c, 8, "bad IPSECKEY value")? as u8;
            c.tok();
            let l = c.tok();
            if l.err {
                return Err(ParseError::new("bad IPSECKEY gateway", &l));
            }
            let gateway = parse_gateway(&l, o, gateway_type)?;
            c.tok();
            let key = ending_to_string(c, "bad IPSECKEY PublicKey")?;
            vec![
                Field::U8(precedence),
                Field::U8(gateway_type),
                Field::U8(algorithm),
                gateway,
                Field::Str(key),
            ]
        }
        49 => return Ok(vec![Field::Str(ending_to_string(c, "bad DHCID Digest")?)]),
        61 => {
            return Ok(vec![Field::Str(ending_to_string(
                c,
                "bad OPENPGPKEY PublicKey",
            )?)]);
        }
        50 | 51 => {
            let hash = parse_number(c, 8, &format!("bad {tn} Hash"))? as u8;
            c.tok();
            let flags = parse_number(c, 8, &format!("bad {tn} Flags"))? as u8;
            c.tok();
            let iterations = parse_number(c, 16, &format!("bad {tn} Iterations"))? as u16;
            c.tok();
            let l = c.tok();
            if rrtype == 50 && (l.token.is_empty() || l.err) {
                return Err(ParseError::new("bad NSEC3 Salt", &l));
            }
            let (salt_length, salt) = if l.token == "-" {
                (0, String::new())
            } else {
                ((l.token.len() as u8) / 2, l.token.clone())
            };
            if rrtype == 51 {
                // NSEC3PARAM divides before it truncates; NSEC3 truncates first.
                let salt_length = if l.token == "-" {
                    0
                } else {
                    (l.token.len() / 2) as u8
                };
                slurp_remainder(c)?;
                return Ok(vec![
                    Field::U8(hash),
                    Field::U8(flags),
                    Field::U16(iterations),
                    Field::U8(salt_length),
                    Field::Str(salt),
                ]);
            }
            c.tok();
            let l = c.tok();
            if l.token.is_empty() || l.err {
                return Err(ParseError::new("bad NSEC3 NextDomain", &l));
            }
            let next = l.token.clone();
            let types = parse_type_bitmap(c, "bad NSEC3 TypeBitMap")?;
            return Ok(vec![
                Field::U8(hash),
                Field::U8(flags),
                Field::U16(iterations),
                Field::U8(salt_length),
                Field::Str(salt),
                Field::U8(20),
                Field::Str(next),
                Field::Types(types),
            ]);
        }
        52 | 53 => {
            let usage = parse_number(c, 8, &format!("bad {tn} Usage"))? as u8;
            c.tok();
            let selector = parse_number(c, 8, &format!("bad {tn} Selector"))? as u8;
            c.tok();
            let matching = parse_number(c, 8, &format!("bad {tn} MatchingType"))? as u8;
            let certificate = ending_to_string(c, &format!("bad {tn} Certificate"))?;
            return Ok(vec![
                Field::U8(usage),
                Field::U8(selector),
                Field::U8(matching),
                Field::Str(certificate),
            ]);
        }
        55 => {
            let algorithm = parse_number(c, 8, "bad HIP PublicKeyAlgorithm")? as u8;
            c.tok();
            let l = c.tok();
            if l.token.is_empty() || l.err {
                return Err(ParseError::new("bad HIP Hit", &l));
            }
            let hit = l.token.clone();
            let hit_length = (hit.len() as u8) / 2;
            c.tok();
            let l = c.tok();
            if l.token.is_empty() || l.err {
                return Err(ParseError::new("bad HIP PublicKey", &l));
            }
            let key = l.token.clone();
            let key_length = base64_decode(&key)
                .map_err(|_| ParseError::new("bad HIP PublicKey", &l))?
                .len() as u16;
            let mut servers = Vec::new();
            let mut l = c.tok();
            while l.value != Token::Newline && l.value != Token::Eof {
                match l.value {
                    Token::String => match to_absolute_name(&l.token, o) {
                        Some(name) if !l.err => servers.push(name),
                        _ => return Err(ParseError::new("bad HIP RendezvousServers", &l)),
                    },
                    Token::Blank => {}
                    _ => return Err(ParseError::new("bad HIP RendezvousServers", &l)),
                }
                l = c.tok();
            }
            return Ok(vec![
                Field::U8(hit_length),
                Field::U8(algorithm),
                Field::U16(key_length),
                Field::Str(hit),
                Field::Str(key),
                Field::Names(servers),
            ]);
        }
        62 => {
            let l = c.tok();
            let serial = parse_uint(&l.token, 32)
                .ok_or_else(|| ParseError::new("bad CSYNC serial", &l))?
                as u32;
            c.tok();
            let l = c.tok();
            let flags = parse_uint(&l.token, 16)
                .ok_or_else(|| ParseError::new("bad CSYNC flags", &l))?
                as u16;
            let types = parse_type_bitmap(c, "bad CSYNC TypeBitMap")?;
            return Ok(vec![
                Field::U32(serial),
                Field::U16(flags),
                Field::Types(types),
            ]);
        }
        63 => {
            let serial = parse_number(c, 32, "bad ZONEMD Serial")? as u32;
            c.tok();
            let scheme = parse_number(c, 8, "bad ZONEMD Scheme")? as u8;
            c.tok();
            let hash = parse_number(c, 8, "bad ZONEMD Hash Algorithm")? as u8;
            let digest = ending_to_string(c, "bad ZONEMD Digest")?;
            return Ok(vec![
                Field::U32(serial),
                Field::U8(scheme),
                Field::U8(hash),
                Field::Str(digest),
            ]);
        }
        64 | 65 => return parse_svcb(c, o),
        101 | 102 => {
            let name = if rrtype == 101 {
                "bad UID Uid"
            } else {
                "bad GID Gid"
            };
            vec![Field::U32(parse_number(c, 32, name)? as u32)]
        }
        104 | 106 => {
            let preference = parse_number(c, 16, &format!("bad {tn} Preference"))? as u16;
            c.tok();
            match parse_node_id(c)? {
                Some(node) => vec![Field::U16(preference), Field::U64(node)],
                None => return Ok(vec![Field::U16(preference), Field::U64(0)]),
            }
        }
        105 => {
            let preference = parse_number(c, 16, "bad L32 Preference")? as u16;
            c.tok();
            let l = c.tok();
            match parse_ip(&l.token) {
                Some(ip) if !l.err => vec![Field::U16(preference), Field::Ip(Some(ip))],
                _ => return Err(ParseError::new("bad L32 Locator", &l)),
            }
        }
        108 | 109 => {
            let l = c.tok();
            let (length, groups) = if rrtype == 108 { (17, 6) } else { (23, 8) };
            let message = if rrtype == 108 {
                "bad EUI48 Address"
            } else {
                "bad EUI64 Address"
            };
            let t = l.token.as_bytes();
            if t.len() != length || l.err {
                return Err(ParseError::new(message, &l));
            }
            let mut digits = Vec::new();
            for group in 0..groups {
                digits.extend_from_slice(&t[group * 3..group * 3 + 2]);
                if group + 1 < groups && t[group * 3 + 2] != b'-' {
                    return Err(ParseError::new(message, &l));
                }
            }
            let bits = if rrtype == 108 { 48 } else { 64 };
            let value =
                parse_hex_uint(&String::from_utf8_lossy(&digits), bits).ok_or_else(|| {
                    ParseError::new(
                        if rrtype == 108 {
                            "bad EUI48 Address"
                        } else {
                            "bad EUI68 Address"
                        },
                        &l,
                    )
                })?;
            vec![Field::U64(value)]
        }
        249 => {
            let l = c.tok();
            if l.value != Token::String {
                return Err(ParseError::new("bad TKEY algorithm", &l));
            }
            let algorithm = l.token.clone();
            c.tok();
            let key_size = parse_number(c, 8, "bad TKEY key length")? as u16;
            c.tok();
            let l = c.tok();
            if l.value != Token::String {
                return Err(ParseError::new("bad TKEY key", &l));
            }
            let key = l.token.clone();
            c.tok();
            let other_length = parse_number(c, 8, "bad TKEY otherdata length")? as u16;
            c.tok();
            let l = c.tok();
            if l.value != Token::String {
                return Err(ParseError::new("bad TKEY otherday", &l));
            }
            return Ok(vec![
                Field::Name(algorithm),
                Field::U32(0),
                Field::U32(0),
                Field::U16(0),
                Field::U16(0),
                Field::U16(key_size),
                Field::Str(key),
                Field::U16(other_length),
                Field::Str(l.token),
            ]);
        }
        256 => {
            let priority = parse_number(c, 16, "bad URI Priority")? as u16;
            c.tok();
            let l = c.tok();
            let weight = match parse_uint(&l.token, 16) {
                Some(value) if !l.err => value as u16,
                _ => return Err(ParseError::new("bad URI Weight", &l)),
            };
            c.tok();
            let mut target = ending_to_txt_slice(c, "bad URI Target")?;
            if target.len() != 1 {
                return Err(ParseError::new("bad URI Target", &l));
            }
            return Ok(vec![
                Field::U16(priority),
                Field::U16(weight),
                Field::Bytes(target.remove(0).into_bytes()),
            ]);
        }
        257 => {
            let flag = parse_number(c, 8, "bad CAA Flag")? as u8;
            c.tok();
            let l = c.tok();
            if l.value != Token::String {
                return Err(ParseError::new("bad CAA Tag", &l));
            }
            let tag = l.token.clone();
            c.tok();
            let mut value = ending_to_txt_slice(c, "bad CAA Value")?;
            if value.len() != 1 {
                return Err(ParseError::new("bad CAA Value", &l));
            }
            return Ok(vec![
                Field::U8(flag),
                Field::Str(tag),
                Field::Bytes(value.remove(0).into_bytes()),
            ]);
        }
        260 => {
            let precedence = parse_number(c, 8, "bad AMTRELAY value")? as u8;
            c.tok();
            let l = c.tok();
            if l.err || !(l.token == "0" || l.token == "1") {
                return Err(ParseError::new("bad discovery value", &l));
            }
            let mut gateway_type = if l.token == "1" { 0x80u8 } else { 0 };
            c.tok();
            gateway_type |= parse_number(c, 8, "bad AMTRELAY value")? as u8;
            c.tok();
            let l = c.tok();
            if l.err {
                return Err(ParseError::new("bad AMTRELAY gateway", &l));
            }
            let gateway = parse_gateway(&l, o, gateway_type & 0x7f)?;
            vec![Field::U8(precedence), Field::U8(gateway_type), gateway]
        }
        _ => return Err(ParseError::bare(format!("unknown RR type {tn}"))),
    };
    slurp_remainder(c)?;
    Ok(fields)
}

fn parse_rfc3597(c: &mut Lexer) -> ParseResult<String> {
    let l = c.tok();
    if l.token != "\\#" {
        return Err(ParseError::new("bad RFC3597 Rdata", &l));
    }
    c.tok();
    let l = c.tok();
    let length = match parse_uint(&l.token, 16) {
        Some(length) if !l.err => length as usize,
        _ => return Err(ParseError::new("bad RFC3597 Rdata ", &l)),
    };
    let rdata = ending_to_string(c, "bad RFC3597 Rdata")?;
    if length * 2 != rdata.len() {
        return Err(ParseError::new("bad RFC3597 Rdata", &l));
    }
    Ok(rdata)
}

#[derive(Clone, Copy)]
enum State {
    OwnerDir,
    OwnerBl,
    Any,
    AnyNoClassBl,
    AnyNoClass,
    AnyNoTtlBl,
    AnyNoTtl,
    RrtypeBl,
    Rrtype,
    Rdata,
    DirTtlBl,
    DirTtl,
    DirOriginBl,
    DirOrigin,
    DirIncludeBl,
    DirInclude,
    DirGenerateBl,
    DirGenerate,
}

/// What sing-box gets from `dns.NewZoneParser(text, "", "")` with a default TTL of 3600: the
/// first record, or none.
fn parse_record(text: &str) -> ParseResult<Option<DNSRecord>> {
    let mut input = text.as_bytes().to_vec();
    if input.last().is_some_and(|&last| last != b'\n') {
        input.push(b'\n');
    }
    let mut c = Lexer::new(Source::Bytes(&input, 0));
    zone_next(&mut c, String::new(), false)
}

/// miekg `ZoneParser.Next` for its first record.
fn zone_next(
    c: &mut Lexer,
    mut origin: String,
    in_generate: bool,
) -> ParseResult<Option<DNSRecord>> {
    // The default TTL, and whether a `$TTL` directive set it.
    let mut default_ttl: (u32, bool) = (3600, false);
    let mut h = DNSRecord::default();
    let mut st = State::OwnerDir;
    let set_ttl = |h: &mut DNSRecord, l: &Lex, default_ttl: &mut (u32, bool)| -> ParseResult<()> {
        h.ttl = string_to_ttl(&l.token).ok_or_else(|| ParseError::new("not a TTL", l))?;
        if !default_ttl.1 {
            *default_ttl = (h.ttl, false);
        }
        Ok(())
    };
    loop {
        let (l, ok) = c.next();
        if !ok {
            return match c.read_error.take() {
                Some(error) => Err(error),
                None => Ok(None),
            };
        }
        if l.err {
            return Err(ParseError::new(l.token.clone(), &l));
        }
        st = match st {
            State::OwnerDir => {
                h.ttl = default_ttl.0;
                h.class = 1;
                match l.value {
                    Token::Newline | Token::Blank => State::OwnerDir,
                    Token::Owner => {
                        h.name = to_absolute_name(&l.token, &origin)
                            .ok_or_else(|| ParseError::new("bad owner name", &l))?;
                        State::OwnerBl
                    }
                    Token::DirTtl => State::DirTtlBl,
                    Token::DirOrigin => State::DirOriginBl,
                    Token::DirInclude => State::DirIncludeBl,
                    Token::DirGenerate => State::DirGenerateBl,
                    Token::Rrtype => {
                        h.rrtype = l.torc;
                        State::Rdata
                    }
                    Token::Class => {
                        h.class = l.torc;
                        State::AnyNoClassBl
                    }
                    Token::String => {
                        set_ttl(&mut h, &l, &mut default_ttl)?;
                        State::AnyNoTtlBl
                    }
                    _ => return Err(ParseError::new("syntax error at beginning", &l)),
                }
            }
            State::DirIncludeBl => {
                if l.value != Token::Blank {
                    return Err(ParseError::new("no blank after $INCLUDE-directive", &l));
                }
                State::DirInclude
            }
            State::DirInclude => {
                if l.value != Token::String {
                    return Err(ParseError::new("expecting $INCLUDE value, not this...", &l));
                }
                let next = c.tok();
                match next.value {
                    Token::Blank => {
                        let name = c.tok();
                        if name.value == Token::String
                            && to_absolute_name(&name.token, &origin).is_none()
                        {
                            return Err(ParseError::new("bad origin name", &name));
                        }
                    }
                    Token::Newline | Token::Eof => {}
                    _ => return Err(ParseError::new("garbage after $INCLUDE", &next)),
                }
                return Err(ParseError::new("$INCLUDE directive not allowed", &l));
            }
            State::DirTtlBl => {
                if l.value != Token::Blank {
                    return Err(ParseError::new("no blank after $TTL-directive", &l));
                }
                State::DirTtl
            }
            State::DirTtl => {
                if l.value != Token::String {
                    return Err(ParseError::new("expecting $TTL value, not this...", &l));
                }
                slurp_remainder(c)?;
                let ttl = string_to_ttl(&l.token)
                    .ok_or_else(|| ParseError::new("expecting $TTL value, not this...", &l))?;
                default_ttl = (ttl, true);
                State::OwnerDir
            }
            State::DirOriginBl => {
                if l.value != Token::Blank {
                    return Err(ParseError::new("no blank after $ORIGIN-directive", &l));
                }
                State::DirOrigin
            }
            State::DirOrigin => {
                if l.value != Token::String {
                    return Err(ParseError::new("expecting $ORIGIN value, not this...", &l));
                }
                slurp_remainder(c)?;
                origin = to_absolute_name(&l.token, &origin)
                    .ok_or_else(|| ParseError::new("bad origin name", &l))?;
                State::OwnerDir
            }
            State::DirGenerateBl => {
                if l.value != Token::Blank {
                    return Err(ParseError::new("no blank after $GENERATE-directive", &l));
                }
                State::DirGenerate
            }
            State::DirGenerate => {
                if in_generate {
                    return Err(ParseError::new(
                        "nested $GENERATE directive not allowed",
                        &l,
                    ));
                }
                if l.value != Token::String {
                    return Err(ParseError::new(
                        "expecting $GENERATE value, not this...",
                        &l,
                    ));
                }
                if let Some(record) = generate(c, &l, &origin)? {
                    return Ok(Some(record));
                }
                State::OwnerDir
            }
            State::OwnerBl => {
                if l.value != Token::Blank {
                    return Err(ParseError::new("no blank after owner", &l));
                }
                State::Any
            }
            State::Any => match l.value {
                Token::Rrtype => {
                    h.rrtype = l.torc;
                    State::Rdata
                }
                Token::Class => {
                    h.class = l.torc;
                    State::AnyNoClassBl
                }
                Token::String => {
                    set_ttl(&mut h, &l, &mut default_ttl)?;
                    State::AnyNoTtlBl
                }
                _ => {
                    return Err(ParseError::new(
                        "expecting RR type, TTL or class, not this...",
                        &l,
                    ));
                }
            },
            State::AnyNoClassBl => {
                if l.value != Token::Blank {
                    return Err(ParseError::new("no blank before class", &l));
                }
                State::AnyNoClass
            }
            State::AnyNoTtlBl => {
                if l.value != Token::Blank {
                    return Err(ParseError::new("no blank before TTL", &l));
                }
                State::AnyNoTtl
            }
            State::AnyNoTtl => match l.value {
                Token::Class => {
                    h.class = l.torc;
                    State::RrtypeBl
                }
                Token::Rrtype => {
                    h.rrtype = l.torc;
                    State::Rdata
                }
                _ => {
                    return Err(ParseError::new(
                        "expecting RR type or class, not this...",
                        &l,
                    ));
                }
            },
            State::AnyNoClass => match l.value {
                Token::String => {
                    set_ttl(&mut h, &l, &mut default_ttl)?;
                    State::RrtypeBl
                }
                Token::Rrtype => {
                    h.rrtype = l.torc;
                    State::Rdata
                }
                _ => return Err(ParseError::new("expecting RR type or TTL, not this...", &l)),
            },
            State::RrtypeBl => {
                if l.value != Token::Blank {
                    return Err(ParseError::new("no blank before RR type", &l));
                }
                State::Rrtype
            }
            State::Rrtype => {
                if l.value != Token::Rrtype {
                    return Err(ParseError::new("unknown RR type", &l));
                }
                h.rrtype = l.torc;
                State::Rdata
            }
            State::Rdata => {
                return parse_rdata_state(c, &l, h, &origin)
                    .map(Some)
                    .map_err(|error| ParseError {
                        lex: Some(error.lex.filter(|lex| *lex != Lex::default()).unwrap_or(l)),
                        ..error
                    });
            }
        };
    }
}

/// miekg `ZoneParser.generate`: the first record the expanded template yields.
fn generate(c: &mut Lexer, l: &Lex, origin: &str) -> ParseResult<Option<DNSRecord>> {
    let mut token = l.token.as_str();
    let mut step = 1i64;
    if let Some(index) = token.find('/') {
        if index + 1 == token.len() {
            return Err(ParseError::new("bad step in $GENERATE range", l));
        }
        step = parse_int(&token[index + 1..])
            .filter(|&s| s > 0)
            .ok_or_else(|| ParseError::new("bad step in $GENERATE range", l))?;
        token = &token[..index];
    }
    let (start, end) = token
        .split_once('-')
        .ok_or_else(|| ParseError::new("bad start-stop in $GENERATE range", l))?;
    let start =
        parse_int(start).ok_or_else(|| ParseError::new("bad start in $GENERATE range", l))?;
    let end = parse_int(end).ok_or_else(|| ParseError::new("bad stop in $GENERATE range", l))?;
    if end < 0 || start < 0 || end < start || (end - start) / step > 65535 {
        return Err(ParseError::new("bad range in $GENERATE range", l));
    }
    let (blank, ok) = c.next();
    if !ok || blank.value != Token::Blank {
        return Err(ParseError::new("garbage after $GENERATE range", &blank));
    }
    let mut template = String::new();
    loop {
        let (next, ok) = c.next();
        if !ok || next.value == Token::Newline {
            break;
        }
        if next.err {
            return Err(ParseError::new("bad data in $GENERATE directive", &next));
        }
        template.push_str(&next.token);
    }
    let reader = GenerateReader {
        s: template.into_bytes(),
        si: 0,
        cur: start,
        start,
        end,
        step,
        modified: VecDeque::new(),
        escape: false,
        eof: false,
        lex: blank,
    };
    let mut sub = Lexer::new(Source::Generate(Box::new(reader)));
    zone_next(&mut sub, origin.to_string(), true)
}

fn parse_rdata_state(
    c: &mut Lexer,
    l: &Lex,
    mut h: DNSRecord,
    origin: &str,
) -> ParseResult<DNSRecord> {
    let schema = schema(h.rrtype);
    let as_rfc3597 = schema.is_some() && c.peek().token == "\\#";
    if c.peek().token.is_empty() {
        slurp_remainder(c)?;
        h.data = match schema {
            Some(schema) => RData::Fields(zero_fields(schema)),
            None => RData::Unknown(String::new()),
        };
        return Ok(h);
    }
    if l.value == Token::Newline {
        return Err(ParseError::new("unexpected newline", l));
    }
    h.data = match schema {
        None => RData::Unknown(parse_rfc3597(c)?),
        Some(schema) if as_rfc3597 => {
            let rdata = parse_rfc3597(c)?;
            if rdata.is_empty() {
                RData::Fields(zero_fields(schema))
            } else {
                let bytes = hex_decode(&rdata).map_err(|error| ParseError::new(error, l))?;
                // Unlike `UnpackRR`, trailing bytes are not an error here.
                let (fields, _) =
                    unpack_fields(schema, &bytes, 0).map_err(|error| ParseError::new(error, l))?;
                RData::Fields(fields)
            }
        }
        Some(_) => RData::Fields(parse_rdata(h.rrtype, c, origin)?),
    };
    Ok(h)
}

type UnpackResult<T> = std::result::Result<T, String>;

fn take<'m>(msg: &'m [u8], off: usize, length: usize, what: &str) -> UnpackResult<&'m [u8]> {
    msg.get(off..off + length)
        .ok_or_else(|| format!("dns: overflow unpacking {what}"))
}

fn be(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |value, &b| value << 8 | u64::from(b))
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
                off = (c ^ 0xC0) << 8 | c1;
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

fn pack_nsec(out: &mut Vec<u8>, types: &[u16]) -> UnpackResult<()> {
    if types.is_empty() {
        return Ok(());
    }
    let mut off = out.len();
    let (mut last_window, mut last_length) = (0u16, 0u16);
    for &t in types {
        let window = t / 256;
        let length = (t - window * 256) / 8 + 1;
        if window > last_window && last_length != 0 {
            off += usize::from(last_length) + 2;
            last_length = 0;
        }
        if window < last_window || length < last_length {
            return Err("dns: nsec bits out of order".into());
        }
        let needed = off + 2 + usize::from(length);
        if out.len() < needed {
            out.resize(needed, 0);
        }
        out[off] = window as u8;
        out[off + 1] = length as u8;
        out[off + 1 + usize::from(length)] |= 1 << (7 - t % 8);
        last_window = window;
        last_length = length;
    }
    out.truncate(off + usize::from(last_length) + 2);
    Ok(())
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

fn pack_apl(out: &mut Vec<u8>, prefixes: &[AplPrefix]) -> UnpackResult<()> {
    for prefix in prefixes {
        let family: u16 = match prefix.ip.len() {
            4 => 1,
            16 => 2,
            _ => return Err("dns: unrecognized address family".into()),
        };
        let bits = usize::from(prefix.prefix);
        let mut addr = mask_ip(&prefix.ip, bits);
        addr.truncate(bits.div_ceil(8));
        while addr.last() == Some(&0) {
            addr.pop();
        }
        out.extend_from_slice(&family.to_be_bytes());
        out.push(prefix.prefix);
        out.push(if prefix.negation { 0x80 } else { 0 } | (addr.len() as u8 & 0x7f));
        out.extend_from_slice(&addr);
    }
    Ok(())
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

fn pack_svcb_value(value: &SvcbValue) -> UnpackResult<Vec<u8>> {
    Ok(match value {
        SvcbValue::Mandatory(codes) => {
            let mut codes = codes.clone();
            codes.sort_unstable();
            codes.iter().flat_map(|code| code.to_be_bytes()).collect()
        }
        SvcbValue::Alpn(alpn) => {
            let mut out = Vec::new();
            for id in alpn {
                if id.is_empty() {
                    return Err("bad svcbalpn: empty alpn-id".into());
                }
                if id.len() > 255 {
                    return Err("bad svcbalpn: alpn-id too long".into());
                }
                out.push(id.len() as u8);
                out.extend_from_slice(id);
            }
            out
        }
        SvcbValue::NoDefaultAlpn | SvcbValue::Ohttp => Vec::new(),
        SvcbValue::Port(port) => port.to_be_bytes().to_vec(),
        SvcbValue::Ipv4Hint(hints) => {
            let mut out = Vec::new();
            for hint in hints {
                out.extend_from_slice(
                    &to4(hint).ok_or("bad svcbipv4hint: expected ipv4, hint is ipv6")?,
                );
            }
            out
        }
        SvcbValue::Ipv6Hint(hints) => {
            let mut out = Vec::new();
            for hint in hints {
                if hint.len() != 16 || to4(hint).is_some() {
                    return Err("bad svcbipv6hint: expected ipv6, hint is ipv4".into());
                }
                out.extend_from_slice(hint);
            }
            out
        }
        SvcbValue::Ech(data) | SvcbValue::DohPath(data) | SvcbValue::Local(data) => data.clone(),
    })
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

fn pack_svcb(out: &mut Vec<u8>, params: &[SvcbParam]) -> UnpackResult<()> {
    let mut sorted: Vec<&SvcbParam> = params.iter().collect();
    sorted.sort_by_key(|param| param.key);
    let mut previous = 65535;
    for param in sorted {
        if param.key == previous {
            return Err("dns: repeated SVCB keys are not allowed".into());
        }
        previous = param.key;
        let packed = pack_svcb_value(&param.value)?;
        out.extend_from_slice(&param.key.to_be_bytes());
        out.extend_from_slice(&(packed.len() as u16).to_be_bytes());
        out.extend_from_slice(&packed);
    }
    Ok(())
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

/// miekg `packOctetString`: the bytes of an escaped string.
fn pack_octets(out: &mut Vec<u8>, s: &[u8]) {
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' {
            i += 1;
            if i == s.len() {
                break;
            }
            if is_ddd(&s[i..]) {
                out.push(ddd_to_byte(&s[i..]));
                i += 2;
            } else {
                out.push(s[i]);
            }
        } else {
            out.push(s[i]);
        }
        i += 1;
    }
}

fn pack_string(out: &mut Vec<u8>, s: &str) -> UnpackResult<()> {
    let start = out.len();
    out.push(0);
    pack_octets(out, s.as_bytes());
    let length = out.len() - start - 1;
    if length > 255 {
        return Err("dns: string exceeded 255 bytes in txt".into());
    }
    out[start] = length as u8;
    Ok(())
}

fn pack_ip(out: &mut Vec<u8>, ip: &Option<Vec<u8>>, v6: bool) -> UnpackResult<()> {
    match ip.as_deref() {
        None | Some([]) => {}
        Some(ip) if v6 => {
            if ip.len() != 16 {
                return Err("dns: overflow packing aaaa".into());
            }
            out.extend_from_slice(ip);
        }
        Some(ip) if ip.len() == 4 || ip.len() == 16 => {
            out.extend_from_slice(&to4(ip).unwrap_or_default())
        }
        Some(_) => return Err("dns: overflow packing a".into()),
    }
    Ok(())
}

fn pack_fields(out: &mut Vec<u8>, schema: &[K], fields: &[Field]) -> UnpackResult<()> {
    // Go packs into a buffer of `dns.Len(rr)` bytes, which counts strings by their escaped
    // length; at the very end of that buffer an empty TXT list or octet string is an error.
    let mut slack = 0;
    for (&kind, field) in schema.iter().zip(fields) {
        match (kind, field) {
            (K::U8, _) => out.push(num(field) as u8),
            (K::U16, _) => out.extend_from_slice(&(num(field) as u16).to_be_bytes()),
            (K::U32, _) => out.extend_from_slice(&(num(field) as u32).to_be_bytes()),
            (K::U48, _) => out.extend_from_slice(&num(field).to_be_bytes()[2..]),
            (K::U64, _) => out.extend_from_slice(&num(field).to_be_bytes()),
            (K::A, Field::Ip(ip)) => pack_ip(out, ip, false)?,
            (K::Aaaa, Field::Ip(ip)) => pack_ip(out, ip, true)?,
            (K::Name, _) => pack_domain_name(out, text(field)),
            (K::Str, _) => {
                let start = out.len();
                pack_string(out, text(field))?;
                slack += text(field).len() + 1 - (out.len() - start);
            }
            (K::Txt, Field::Txt(txt)) => {
                if txt.is_empty() {
                    return Err("dns: buffer size too small".into());
                }
                for s in txt {
                    pack_string(out, s)?;
                }
            }
            (K::Octet, _) => {
                if bytes_of(field).is_empty() && slack == 0 {
                    return Err("dns: buffer size too small".into());
                }
                pack_octets(out, bytes_of(field));
            }
            (K::Any, _) => out.extend_from_slice(bytes_of(field)),
            (K::Hex | K::SizeHex(_), _) => out.extend(hex_decode(text(field))?),
            (K::SaltHex(_), _) => {
                if text(field) != "-" {
                    out.extend(hex_decode(text(field))?);
                }
            }
            (K::Base64 | K::SizeBase64(_), _) => out.extend(
                base64_decode(text(field))
                    .map_err(|offset| format!("illegal base64 data at input byte {offset}"))?,
            ),
            (K::SizeBase32(_), _) => out.extend(base32_decode(text(field))?),
            (K::Nsec, Field::Types(types)) => pack_nsec(out, types)?,
            (K::Names, Field::Names(names)) => {
                names.iter().for_each(|name| pack_domain_name(out, name))
            }
            (K::Apl, Field::Apl(prefixes)) => pack_apl(out, prefixes)?,
            (K::Pairs, Field::Svcb(params)) => pack_svcb(out, params)?,
            (K::Opt, Field::Opt(options)) => {
                for option in options {
                    out.extend_from_slice(&option.code.to_be_bytes());
                    out.extend_from_slice(&(option.data.len() as u16).to_be_bytes());
                    out.extend_from_slice(&option.data);
                }
            }
            (K::Gateway(i), Field::Gateway(addr, host)) => match num(&fields[i]) {
                1 => pack_ip(out, addr, false)?,
                2 => pack_ip(out, addr, true)?,
                3 => pack_domain_name(out, host),
                _ => {}
            },
            _ => {}
        }
    }
    Ok(())
}

impl DNSRecord {
    /// miekg `UnpackRR`: one record in wire format, names uncompressed.
    pub fn unpack(bytes: &[u8]) -> std::result::Result<DNSRecord, String> {
        unpack_rr(bytes)
    }

    /// miekg `PackRR` without compression.
    pub fn pack(&self) -> std::result::Result<Vec<u8>, String> {
        let mut out = Vec::new();
        pack_domain_name(&mut out, &self.name);
        out.extend_from_slice(&self.rrtype.to_be_bytes());
        out.extend_from_slice(&self.class.to_be_bytes());
        out.extend_from_slice(&self.ttl.to_be_bytes());
        let length_at = out.len();
        out.extend_from_slice(&[0, 0]);
        let start = out.len();
        match &self.data {
            RData::Fields(fields) => {
                if let Some(schema) = schema(self.rrtype) {
                    pack_fields(&mut out, schema, fields)?;
                }
            }
            RData::Unknown(rdata) => out.extend(hex_decode(rdata)?),
        }
        let length = u16::try_from(out.len() - start).map_err(|_| "dns: bad rdata".to_string())?;
        out[length_at..start].copy_from_slice(&length.to_be_bytes());
        Ok(out)
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> std::result::Result<Vec<u8>, String> {
    let digit = |c: char| {
        c.to_digit(16)
            .ok_or_else(|| format!("encoding/hex: invalid byte: U+{:04X} {c:?}", c as u32))
    };
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::with_capacity(chars.len() / 2);
    for pair in chars.chunks(2) {
        if pair.len() == 1 {
            digit(pair[0])?;
            return Err("encoding/hex: odd length hex string".into());
        }
        out.push((digit(pair[0])? << 4 | digit(pair[1])?) as u8);
    }
    Ok(out)
}

const BASE32_HEX: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";

/// Go's `base32.HexEncoding.WithPadding(base32.NoPadding)`.
fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for &b in bytes {
        buffer = buffer << 8 | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32_HEX[(buffer >> bits & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(BASE32_HEX[(buffer << (5 - bits) & 31) as usize]));
    }
    out
}

fn base32_decode(text: &str) -> std::result::Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for (index, c) in text.bytes().enumerate() {
        if c == b'\r' || c == b'\n' {
            continue;
        }
        let value = BASE32_HEX
            .iter()
            .position(|&known| known == c.to_ascii_uppercase())
            .ok_or_else(|| format!("illegal base32 data at input byte {index}"))?;
        buffer = buffer << 5 | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    if matches!(text.len() % 8, 1 | 3 | 6) {
        return Err(format!("illegal base32 data at input byte {}", text.len()));
    }
    Ok(out)
}

impl ours_codec::References for DNSRecordOptions {}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_codec::decode_new;

    fn record(text: &str) -> Result<DNSRecordOptions> {
        let json = Value::String(text.to_string());
        decode_new(&Node::new(json), &mut Cx::new())
    }

    fn formatted(text: &str) -> String {
        match record(text).unwrap().encode() {
            Value::String(text) => text,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn text_records() {
        let cases = [
            (
                "example.com. IN A 1.1.1.1",
                "example.com.\t3600\tIN\tA\t1.1.1.1",
            ),
            ("example.com. IN A", "example.com.\t3600\tIN\tA\t"),
            (
                "example.com. 60 CH A 1.2.3.4",
                "example.com.\t60\tCH\tA\t1.2.3.4",
            ),
            (
                "example.com. IN AAAA ::ffff:1.2.3.4",
                "example.com.\t3600\tIN\tAAAA\t::ffff:1.2.3.4",
            ),
            (
                "example.com. IN AAAA ::1.2.3.4",
                "example.com.\t3600\tIN\tAAAA\t::102:304",
            ),
            (
                "Example.COM. IN TXT \"a b\" c \"\" d\\065",
                "Example.COM.\t3600\tIN\tTXT\t\"a b\" \"c\" \"\" \"dA\"",
            ),
            (
                "example.com. IN TYPE999 \\# 2 ZZZZ",
                "example.com.\t3600\tCLASS1\tTYPE999\t\\# 2 ZZZZ",
            ),
            (
                "example.com. IN A \\# 4 01020304",
                "example.com.\t3600\tIN\tA\t1.2.3.4",
            ),
            (
                "$TTL 5m\nexample.com. A 1.1.1.1",
                "example.com.\t300\tIN\tA\t1.1.1.1",
            ),
            (
                "$ORIGIN com.\nexample A 1.1.1.1",
                "example.com.\t3600\tIN\tA\t1.1.1.1",
            ),
            (
                "example.com. IN SOA ( ns.example.com. hm.example.com. 1 1h 2 3 4w )",
                "example.com.\t3600\tIN\tSOA\tns.example.com. hm.example.com. 1 3600 2 3 2419200",
            ),
            (
                "example.com. IN HTTPS 1 . alpn=h2",
                "example.com.\t3600\tIN\tHTTPS\t1 . alpn=\"h2\"",
            ),
            (
                "example.com. IN EUI48 00-00-5e-00-53-2a",
                "example.com.\t3600\tIN\tEUI48\t00-00-5e-00-53-2a",
            ),
            ("$GENERATE 1-3 host$ A 10.0.0.$", ""),
        ];
        for (text, expected) in cases {
            if expected.is_empty() {
                assert!(record(text).is_err(), "{text}");
                continue;
            }
            assert_eq!(formatted(text), expected, "{text}");
        }
        assert_eq!(
            formatted("$GENERATE 7-9 host${1,3,x}.example. A 10.0.0.$"),
            "host008.example.\t3600\tIN\tA\t10.0.0.7"
        );
    }

    #[test]
    fn rejected_text_records() {
        for text in [
            "@ IN A 1.1.1.1",
            "www IN CNAME example.com.",
            "example.com. IN CNAME @",
            "example.com. IN CNAME www",
            "example.com. IN MX 10 mail",
            "example.com. IN A 01.1.1.1",
            "example.com IN A 1.1.1.1",
            "example.com. IN A 1.1.1.1 garbage",
            "\"x\"",
        ] {
            assert!(record(text).is_err(), "{text}");
        }
        assert_eq!(
            record("@ IN A 1.1.1.1").unwrap_err().message,
            "dns: bad owner name: \"@\" at line: 1:2"
        );
        assert_eq!(
            record("example.com. IN TXT \"open").unwrap_err().message,
            "dns: bad TXT Txt: \" \" at line: 1:20"
        );
    }

    #[test]
    fn binary_records() {
        assert_eq!(formatted("AAABAAEAAAAAAAQBAQEB"), "AAABAAEAAAAAAAQBAQEB");
        assert_eq!(formatted(""), "AAAAAAAAAAAAAA==");
        assert!(record("AAAAAAAAAAAAAA==").is_err());
        let text = record("example.com. IN MX 10 mail.example.com.").unwrap();
        let binary = base64_encode(&text.record.as_ref().unwrap().pack().unwrap());
        assert_eq!(record(&binary).unwrap().record, text.record);
        assert_eq!(formatted(&binary), binary);
    }

    #[test]
    fn encodings() {
        assert_eq!(
            base32_encode(&[0xff; 20]),
            "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        );
        assert_eq!(
            base32_decode("VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV").unwrap(),
            vec![0xff; 20]
        );
        assert_eq!(string_to_time("20240229123456"), Some(1709210096));
        assert_eq!(string_to_time("20230229123456"), None);
        assert_eq!(format_utc(1709210096), "20240229123456");
    }
}
