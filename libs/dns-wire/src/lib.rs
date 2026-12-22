//! DNS messages (RFC 1035). Reading expands compressed names, inside record data too, so a
//! record can be kept, compared and written again on its own; writing compresses names where
//! RFC 1035 lets a reader expect it, as miekg/dns does.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;

pub const CLASS_INET: u16 = 1;

pub const RCODE_SUCCESS: u16 = 0;
pub const RCODE_FORMAT_ERROR: u16 = 1;
pub const RCODE_SERVER_FAILURE: u16 = 2;
pub const RCODE_NAME_ERROR: u16 = 3;
pub const RCODE_REFUSED: u16 = 5;

/// EDNS0 options.
pub const OPTION_CLIENT_SUBNET: u16 = 8;
pub const OPTION_PADDING: u16 = 12;

const MAX_NAME: usize = 255;
/// miekg's `maxCompressionPointers`: enough for any valid name, few enough to stop a loop.
const MAX_POINTERS: usize = 126;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn error<T>(message: &str) -> Result<T, Error> {
    Err(Error(format!("dns: {message}")))
}

/// A domain name in wire format, uncompressed, ending with the root label.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Name(Vec<u8>);

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Name>() == 24);

impl Default for Name {
    fn default() -> Self {
        Name::root()
    }
}

impl Name {
    pub fn root() -> Name {
        Name(vec![0])
    }

    /// From presentation format, with or without the final dot; `\X` and `\DDD` escape a byte.
    pub fn parse(text: &str) -> Result<Name, Error> {
        if text == "." || text.is_empty() {
            return Ok(Name::root());
        }
        let finish = |label: &mut Vec<u8>, wire: &mut Vec<u8>| {
            if label.is_empty() {
                return error("empty label");
            }
            if label.len() > 63 {
                return error("label too long");
            }
            wire.push(label.len() as u8);
            wire.append(label);
            Ok(())
        };
        let mut wire = Vec::with_capacity(text.len() + 2);
        let mut label = Vec::new();
        let bytes = text.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'.' => {
                    finish(&mut label, &mut wire)?;
                    index += 1;
                }
                b'\\' => {
                    let digits = bytes
                        .get(index + 1..index + 4)
                        .filter(|digits| digits.iter().all(u8::is_ascii_digit));
                    if let Some(digits) = digits {
                        let value = digits
                            .iter()
                            .fold(0u32, |value, digit| value * 10 + u32::from(digit - b'0'));
                        label.push(u8::try_from(value).or_else(|_| error("bad escape"))?);
                        index += 4;
                    } else {
                        label.push(
                            *bytes
                                .get(index + 1)
                                .ok_or_else(|| Error("dns: bad escape".to_string()))?,
                        );
                        index += 2;
                    }
                }
                byte => {
                    label.push(byte);
                    index += 1;
                }
            }
        }
        if !label.is_empty() {
            finish(&mut label, &mut wire)?;
        }
        wire.push(0);
        if wire.len() > MAX_NAME {
            return error("domain name too long");
        }
        Ok(Name(wire))
    }

    pub fn wire(&self) -> &[u8] {
        &self.0
    }

    pub fn labels(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = &self.0[..];
        std::iter::from_fn(move || {
            let length = usize::from(*rest.first()?);
            if length == 0 {
                return None;
            }
            let label = &rest[1..=length];
            rest = &rest[length + 1..];
            Some(label)
        })
    }

    /// Without the final dot, as sing-box's `FqdnToDomain` gives it; the root is empty.
    pub fn domain(&self) -> String {
        let mut text = self.to_string();
        text.pop();
        text
    }

    pub fn eq_ignore_case(&self, other: &Name) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }

    /// The name in lower case: label lengths stay below `A`, so the wire bytes can be folded whole.
    pub fn to_ascii_lowercase(&self) -> Name {
        Name(self.0.to_ascii_lowercase())
    }
}

impl fmt::Display for Name {
    /// Presentation format with the final dot, escaped as miekg writes it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.len() == 1 {
            return f.write_str(".");
        }
        let mut text = String::with_capacity(self.0.len());
        for label in self.labels() {
            for &byte in label {
                match byte {
                    b'.' | b' ' | b'\'' | b'@' | b';' | b'(' | b')' | b'"' | b'\\' => {
                        text.push('\\');
                        text.push(char::from(byte));
                    }
                    byte if !(b' '..=b'~').contains(&byte) => {
                        text.push_str(&format!("\\{byte:03}"))
                    }
                    byte => text.push(char::from(byte)),
                }
            }
            text.push('.');
        }
        f.write_str(&text)
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Question>() == 32);

impl Question {
    pub fn new(name: Name, qtype: u16) -> Question {
        Question {
            name,
            qtype,
            qclass: CLASS_INET,
        }
    }
}

/// A resource record; its data holds the names in it uncompressed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Record>() == 56);

/// Where names are in a type's record data.
#[derive(Clone, Copy)]
enum Part {
    Name,
    Fixed(usize),
    /// A character string: a length byte, then that many bytes.
    Text,
    Rest,
}

/// The types with names in their data that miekg reads, which may come compressed.
fn layout(rtype: u16) -> Option<&'static [Part]> {
    use Part::*;
    Some(match rtype {
        // NS MD MF CNAME MB MG MR PTR DNAME
        2 | 3 | 4 | 5 | 7 | 8 | 9 | 12 | 39 => &[Name],
        // SOA
        6 => &[Name, Name, Rest],
        // MINFO RP TALINK
        14 | 17 | 58 => &[Name, Name],
        // MX AFSDB RT KX LP
        15 | 18 | 21 | 36 | 107 => &[Fixed(2), Name],
        // PX
        26 => &[Fixed(2), Name, Name],
        // SRV
        33 => &[Fixed(6), Name],
        // NAPTR
        35 => &[Fixed(4), Text, Text, Text, Name],
        // NSEC TKEY TSIG
        47 | 249 | 250 => &[Name, Rest],
        // SIG RRSIG
        24 | 46 => &[Fixed(18), Name, Rest],
        // SVCB HTTPS
        64 | 65 => &[Fixed(2), Name, Rest],
        _ => return None,
    })
}

/// The types RFC 1035 defines with names that writers may compress (miekg's `cdomain-name`).
fn compressible(rtype: u16) -> bool {
    matches!(rtype, 2..=9 | 12 | 14 | 15)
}

impl Record {
    pub fn opt(udp_size: u16) -> Record {
        Record {
            name: Name::root(),
            rtype: TYPE_OPT,
            class: udp_size,
            ttl: 0,
            data: Vec::new(),
        }
    }

    /// For a record of an address type, its address.
    pub fn address(&self) -> Option<IpAddr> {
        match self.rtype {
            TYPE_A => Some(IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(&self.data[..]).ok()?,
            ))),
            TYPE_AAAA => Some(
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&self.data[..]).ok()?))
                    .to_canonical(),
            ),
            _ => None,
        }
    }

    pub fn udp_size(&self) -> u16 {
        self.class
    }

    pub fn dnssec_ok(&self) -> bool {
        self.ttl & 0x8000 != 0
    }

    pub fn edns_version(&self) -> u8 {
        (self.ttl >> 16) as u8
    }

    /// The options of an OPT record, as code and data; stops at the first malformed one.
    pub fn options(&self) -> Vec<(u16, &[u8])> {
        let mut options = Vec::new();
        let mut rest = &self.data[..];
        while rest.len() >= 4 {
            let code = u16::from_be_bytes([rest[0], rest[1]]);
            let length = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
            let Some(data) = rest.get(4..4 + length) else {
                break;
            };
            options.push((code, data));
            rest = &rest[4 + length..];
        }
        options
    }

    /// Keeps the options whose code `keep` takes, in their order.
    pub fn retain_options(&mut self, keep: impl Fn(u16) -> bool) {
        let mut data = Vec::with_capacity(self.data.len());
        for (code, value) in self.options() {
            if keep(code) {
                data.extend_from_slice(&code.to_be_bytes());
                data.extend_from_slice(&(value.len() as u16).to_be_bytes());
                data.extend_from_slice(value);
            }
        }
        self.data = data;
    }

    pub fn set_options(&mut self, options: &[(u16, &[u8])]) {
        let mut data = Vec::new();
        for (code, value) in options {
            data.extend_from_slice(&code.to_be_bytes());
            data.extend_from_slice(&(value.len() as u16).to_be_bytes());
            data.extend_from_slice(value);
        }
        self.data = data;
    }

    /// One record in wire format, as [`Record::pack`] writes it.
    pub fn unpack(bytes: &[u8]) -> Result<Record, Error> {
        Reader {
            message: bytes,
            at: 0,
        }
        .record()
    }

    /// The record alone in wire format, uncompressed.
    pub fn pack(&self) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new());
        writer.name(self.name.wire(), false);
        writer.u16(self.rtype);
        writer.u16(self.class);
        writer.out.extend_from_slice(&self.ttl.to_be_bytes());
        writer.u16(self.data.len() as u16);
        writer.out.extend_from_slice(&self.data);
        writer.out
    }

    /// miekg's `IsDuplicate`: the same record but for its TTL, names compared without case.
    pub fn same_as(&self, other: &Record) -> bool {
        if self.rtype != other.rtype
            || self.class != other.class
            || !self.name.eq_ignore_case(&other.name)
        {
            return false;
        }
        let Some(parts) = layout(self.rtype) else {
            return self.data == other.data;
        };
        let (mut a, mut b) = (&self.data[..], &other.data[..]);
        for part in parts {
            let (Some((left, rest_a)), Some((right, rest_b))) =
                (split_part(a, *part), split_part(b, *part))
            else {
                return self.data == other.data;
            };
            let equal = match part {
                Part::Name => left.eq_ignore_ascii_case(right),
                _ => left == right,
            };
            if !equal {
                return false;
            }
            (a, b) = (rest_a, rest_b);
        }
        a == b
    }
}

/// Splits one part off the front of uncompressed record data.
fn split_part(data: &[u8], part: Part) -> Option<(&[u8], &[u8])> {
    let length = match part {
        Part::Name => {
            let mut at = 0;
            loop {
                let label = usize::from(*data.get(at)?);
                at += 1 + label;
                if label == 0 {
                    break at;
                }
            }
        }
        Part::Fixed(length) => length,
        Part::Text => 1 + usize::from(*data.first()?),
        Part::Rest => data.len(),
    };
    (length <= data.len()).then(|| data.split_at(length))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    /// The header flags: QR, opcode, AA, TC, RD, RA, Z, AD, CD and the low bits of the rcode.
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Message>() == 104);

const QR: u16 = 1 << 15;
const AA: u16 = 1 << 10;
const TC: u16 = 1 << 9;
const RD: u16 = 1 << 8;
const RA: u16 = 1 << 7;

macro_rules! flag {
    ($get:ident, $set:ident, $bit:expr) => {
        pub fn $get(&self) -> bool {
            self.flags & $bit != 0
        }

        pub fn $set(&mut self, value: bool) {
            if value {
                self.flags |= $bit
            } else {
                self.flags &= !$bit
            }
        }
    };
}

impl Message {
    flag!(response, set_response, QR);
    flag!(authoritative, set_authoritative, AA);
    flag!(truncated, set_truncated, TC);
    flag!(recursion_desired, set_recursion_desired, RD);
    flag!(recursion_available, set_recursion_available, RA);

    /// A query for one question, recursion desired.
    pub fn query(question: Question) -> Message {
        Message {
            flags: RD,
            questions: vec![question],
            ..Message::default()
        }
    }

    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0xf) as u8
    }

    /// The response code, extended by the OPT record as miekg reads it.
    pub fn rcode(&self) -> u16 {
        let extended = self.edns().map_or(0, |opt| (opt.ttl >> 24) as u16);
        (self.flags & 0xf) | (extended << 4)
    }

    pub fn set_rcode(&mut self, rcode: u16) {
        self.flags = (self.flags & !0xf) | (rcode & 0xf);
        if let Some(opt) = self.edns_mut() {
            opt.ttl = (opt.ttl & 0x00ff_ffff) | (u32::from(rcode >> 4) << 24);
        }
    }

    pub fn edns(&self) -> Option<&Record> {
        self.additionals
            .iter()
            .find(|record| record.rtype == TYPE_OPT)
    }

    pub fn edns_mut(&mut self) -> Option<&mut Record> {
        self.additionals
            .iter_mut()
            .find(|record| record.rtype == TYPE_OPT)
    }

    /// The addresses a response answers with: A and AAAA records and the hints of HTTPS ones,
    /// none unless it succeeded (sing-box's `DNSResponseAddresses`).
    pub fn addresses(&self) -> Vec<IpAddr> {
        if self.rcode() != RCODE_SUCCESS {
            return Vec::new();
        }
        let mut addresses = Vec::new();
        for record in &self.answers {
            if let Some(address) = record.address() {
                addresses.push(address);
            } else if record.rtype == TYPE_HTTPS {
                https_hints(record, &mut addresses);
            }
        }
        addresses
    }

    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
    }

    pub fn records_mut(&mut self) -> impl Iterator<Item = &mut Record> {
        self.answers
            .iter_mut()
            .chain(&mut self.authorities)
            .chain(&mut self.additionals)
    }

    pub fn parse(bytes: &[u8]) -> Result<Message, Error> {
        let mut reader = Reader {
            message: bytes,
            at: 0,
        };
        let id = reader.u16()?;
        let flags = reader.u16()?;
        let counts = [reader.u16()?, reader.u16()?, reader.u16()?, reader.u16()?];
        let mut message = Message {
            id,
            flags,
            ..Message::default()
        };
        for _ in 0..counts[0] {
            let name = reader.name()?;
            message.questions.push(Question {
                name,
                qtype: reader.u16()?,
                qclass: reader.u16()?,
            });
        }
        for (count, section) in counts[1..].iter().zip([
            &mut message.answers,
            &mut message.authorities,
            &mut message.additionals,
        ]) {
            for _ in 0..*count {
                section.push(reader.record()?);
            }
        }
        Ok(message)
    }

    /// miekg's `Truncate`: drops the records that do not fit in `size` bytes, no fewer than
    /// 512, keeping the OPT record; sets TC when any was dropped.
    pub fn truncate(&mut self, size: usize) {
        let size = size.max(512);
        if self.write().len() <= size {
            return;
        }
        let opt_at = self
            .additionals
            .iter()
            .position(|record| record.rtype == TYPE_OPT);
        let opt = opt_at.map(|at| self.additionals.swap_remove(at));
        let budget = size.saturating_sub(opt.as_ref().map_or(0, |opt| opt.pack().len()));
        // One pass over a single writer: rewriting the message per record is quadratic.
        let mut writer = self.head();
        let mut kept = [0; 3];
        'sections: for (index, records) in [&self.answers, &self.authorities, &self.additionals]
            .into_iter()
            .enumerate()
        {
            for record in records {
                writer.record(record);
                if writer.out.len() > budget {
                    break 'sections;
                }
                kept[index] += 1;
            }
        }
        let mut dropped = false;
        for (index, kept) in kept.into_iter().enumerate() {
            let section = self.section(index);
            dropped |= kept < section.len();
            section.truncate(kept);
        }
        if dropped {
            self.set_truncated(true);
        }
        if let Some(opt) = opt {
            self.additionals.push(opt);
        }
    }

    fn section(&mut self, index: usize) -> &mut Vec<Record> {
        match index {
            0 => &mut self.answers,
            1 => &mut self.authorities,
            _ => &mut self.additionals,
        }
    }

    /// The message in wire format, names compressed.
    pub fn write(&self) -> Vec<u8> {
        let mut writer = self.head();
        for record in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            writer.record(record);
        }
        writer.out
    }

    /// The header and the questions.
    fn head(&self) -> Writer {
        let mut writer = Writer::new(Vec::with_capacity(512));
        writer.u16(self.id);
        writer.u16(self.flags);
        for count in [
            self.questions.len(),
            self.answers.len(),
            self.authorities.len(),
            self.additionals.len(),
        ] {
            writer.u16(count as u16);
        }
        for question in &self.questions {
            writer.name(question.name.wire(), true);
            writer.u16(question.qtype);
            writer.u16(question.qclass);
        }
        writer
    }
}

fn https_hints(record: &Record, addresses: &mut Vec<IpAddr>) {
    let Some((_, rest)) = split_part(&record.data, Part::Fixed(2)) else {
        return;
    };
    let Some((_, mut params)) = split_part(rest, Part::Name) else {
        return;
    };
    while params.len() >= 4 {
        let key = u16::from_be_bytes([params[0], params[1]]);
        let length = usize::from(u16::from_be_bytes([params[2], params[3]]));
        let Some(value) = params.get(4..4 + length) else {
            return;
        };
        match key {
            4 => addresses.extend(
                value
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|ip| IpAddr::V4(Ipv4Addr::from(*ip))),
            ),
            6 => addresses.extend(
                value
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|ip| IpAddr::V6(Ipv6Addr::from(*ip)).to_canonical()),
            ),
            _ => {}
        }
        params = &params[4 + length..];
    }
}

fn overflow(what: &str) -> Error {
    Error(format!("dns: overflow unpacking {what}"))
}

struct Reader<'a> {
    message: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn bytes(&mut self, length: usize) -> Result<&[u8], Error> {
        let bytes = self
            .message
            .get(self.at..self.at + length)
            .ok_or_else(|| overflow("message"))?;
        self.at += length;
        Ok(bytes)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let bytes = self.bytes(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn name(&mut self) -> Result<Name, Error> {
        let mut wire = Vec::new();
        self.at = expand_name(self.message, self.at, &mut wire)?;
        Ok(Name(wire))
    }

    fn record(&mut self) -> Result<Record, Error> {
        let name = self.name()?;
        let rtype = self.u16()?;
        let class = self.u16()?;
        let ttl = self.u32()?;
        let length = usize::from(self.u16()?);
        let (start, end) = (self.at, self.at + length);
        if end > self.message.len() {
            return Err(overflow("rdata"));
        }
        let data = match layout(rtype).filter(|_| length > 0) {
            Some(parts) => expand_data(self.message, start, end, parts)?,
            None => self.message[start..end].to_vec(),
        };
        // Names expanded can take data past what a length in a message says.
        if data.len() > usize::from(u16::MAX) {
            return error("rdata too long once its names are expanded");
        }
        self.at = end;
        Ok(Record {
            name,
            rtype,
            class,
            ttl,
            data,
        })
    }
}

/// Appends the name at `at`, compression pointers followed anywhere in the message, to `wire`;
/// returns where the name ends in place.
fn expand_name(message: &[u8], mut at: usize, wire: &mut Vec<u8>) -> Result<usize, Error> {
    let start = wire.len();
    let mut end = None;
    let mut pointers = 0;
    loop {
        let length = *message.get(at).ok_or_else(|| overflow("domain name"))?;
        match length & 0xc0 {
            0x00 => {
                let label = message
                    .get(at..=at + usize::from(length))
                    .ok_or_else(|| overflow("domain name"))?;
                wire.extend_from_slice(label);
                if wire.len() - start > MAX_NAME {
                    return error("domain name too long");
                }
                at += label.len();
                if length == 0 {
                    return Ok(end.unwrap_or(at));
                }
            }
            0xc0 => {
                let low = *message.get(at + 1).ok_or_else(|| overflow("domain name"))?;
                pointers += 1;
                if pointers > MAX_POINTERS {
                    return error("too many compression pointers");
                }
                end.get_or_insert(at + 2);
                at = usize::from(u16::from_be_bytes([length & 0x3f, low]));
            }
            _ => return error("bad label type"),
        }
    }
}

fn expand_data(message: &[u8], start: usize, end: usize, parts: &[Part]) -> Result<Vec<u8>, Error> {
    let region = &message[..end];
    let mut data = Vec::with_capacity(end - start);
    let mut at = start;
    for part in parts {
        match part {
            Part::Name => {
                at = expand_name(message, at, &mut data)?;
                if at > end {
                    return Err(overflow("rdata"));
                }
            }
            Part::Fixed(length) => {
                data.extend_from_slice(
                    region
                        .get(at..at + length)
                        .ok_or_else(|| overflow("rdata"))?,
                );
                at += length;
            }
            Part::Text => {
                let length = usize::from(*region.get(at).ok_or_else(|| overflow("rdata"))?);
                data.extend_from_slice(
                    region
                        .get(at..=at + length)
                        .ok_or_else(|| overflow("rdata"))?,
                );
                at += 1 + length;
            }
            Part::Rest => {}
        }
    }
    data.extend_from_slice(&message[at..end]);
    Ok(data)
}

struct Writer {
    out: Vec<u8>,
    /// Where the first name suffixes written start, for pointers to them, and how long they are;
    /// compared against `out` in place: most messages have no more.
    first: [(u16, usize); 32],
    firsts: usize,
    /// Where each later suffix starts, by the suffix, so that big messages take no quadratic time.
    more: HashMap<Vec<u8>, u16>,
}

impl Writer {
    fn new(out: Vec<u8>) -> Writer {
        Writer {
            out,
            first: [(0, 0); 32],
            firsts: 0,
            more: HashMap::new(),
        }
    }

    /// Whether the name written at `at` is `suffix`.
    fn holds(&self, mut at: usize, suffix: &[u8]) -> bool {
        let mut from = 0;
        loop {
            let Some(&length) = self.out.get(at) else {
                return false;
            };
            if length & 0xc0 == 0xc0 {
                let Some(&low) = self.out.get(at + 1) else {
                    return false;
                };
                // Pointers here only lead back to where a label of an earlier name starts.
                at = usize::from(u16::from_be_bytes([length & 0x3f, low]));
                continue;
            }
            let end = from + 1 + usize::from(length);
            if self.out.get(at..at + end - from) != suffix.get(from..end) {
                return false;
            }
            if length == 0 {
                return true;
            }
            at += end - from;
            from = end;
        }
    }

    fn find(&self, suffix: &[u8]) -> Option<u16> {
        self.first[..self.firsts]
            .iter()
            .find(|&&(offset, length)| {
                length == suffix.len() && self.holds(usize::from(offset), suffix)
            })
            .map(|&(offset, _)| offset)
            .or_else(|| self.more.get(suffix).copied())
    }

    fn u16(&mut self, value: u16) {
        self.out.extend_from_slice(&value.to_be_bytes());
    }

    fn name(&mut self, wire: &[u8], compress: bool) {
        let mut at = 0;
        while wire[at] != 0 {
            let suffix = &wire[at..];
            if compress {
                if let Some(offset) = self.find(suffix) {
                    self.u16(0xc000 | offset);
                    return;
                }
                if let Some(offset) = u16::try_from(self.out.len())
                    .ok()
                    .filter(|&offset| offset < 0x4000)
                {
                    if self.firsts < self.first.len() {
                        self.first[self.firsts] = (offset, suffix.len());
                        self.firsts += 1;
                    } else {
                        self.more.insert(suffix.to_vec(), offset);
                    }
                }
            }
            let length = usize::from(wire[at]);
            self.out.extend_from_slice(&wire[at..=at + length]);
            at += 1 + length;
        }
        self.out.push(0);
    }

    fn record(&mut self, record: &Record) {
        self.name(record.name.wire(), true);
        self.u16(record.rtype);
        self.u16(record.class);
        self.out.extend_from_slice(&record.ttl.to_be_bytes());
        let length_at = self.out.len();
        self.u16(0);
        let start = self.out.len();
        match layout(record.rtype).filter(|_| compressible(record.rtype)) {
            Some(parts) => {
                let mut data = &record.data[..];
                for part in parts {
                    let Some((head, rest)) = split_part(data, *part) else {
                        break;
                    };
                    match part {
                        Part::Name => self.name(head, true),
                        _ => self.out.extend_from_slice(head),
                    }
                    data = rest;
                }
                self.out.extend_from_slice(data);
            }
            None => self.out.extend_from_slice(&record.data),
        }
        let length = (self.out.len() - start) as u16;
        self.out[length_at..start].copy_from_slice(&length.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_read_and_print_as_miekg() {
        let name = Name::parse("Www.Example.com").unwrap();
        assert_eq!(name.wire(), b"\x03Www\x07Example\x03com\x00");
        assert_eq!(name.to_string(), "Www.Example.com.");
        assert_eq!(name.domain(), "Www.Example.com");
        assert_eq!(
            Name::parse("www.example.com.").unwrap(),
            Name::parse("www.example.com").unwrap()
        );
        assert_eq!(Name::parse(".").unwrap(), Name::root());
        assert_eq!(Name::root().domain(), "");
        let odd = Name::parse(r"a\.b\032c.d").unwrap();
        assert_eq!(odd.wire(), b"\x05a.b c\x01d\x00");
        assert_eq!(odd.to_string(), r"a\.b\ c.d.");
        assert!(Name::parse("a..b").is_err());
        assert!(Name::parse(&"a".repeat(64)).is_err());
        assert!(Name::parse(&["a"; 128].join(".")).is_err());
    }

    /// Rdata whose names expand past 65535 bytes would be written with a cut length.
    #[test]
    fn rdata_too_long_once_expanded_is_refused() {
        let long: Vec<u8> = (0..4)
            .flat_map(|_| [62].into_iter().chain([b'a'; 62]))
            .chain([0])
            .collect();
        let rest = 65_535 - 2 * long.len() + 1;
        let mut wire = vec![0, 1, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];
        wire.extend_from_slice(&long);
        wire.extend_from_slice(&[0, 6, 0, 1, 0, 0, 0, 60]);
        wire.extend_from_slice(&u16::try_from(4 + rest).unwrap().to_be_bytes());
        wire.extend_from_slice(&[0xc0, 12, 0xc0, 12]);
        wire.resize(wire.len() + rest, 0);
        assert!(wire.len() <= 65_535, "{} bytes", wire.len());
        assert!(Message::parse(&wire).is_err());
    }

    #[test]
    fn compressed_names_expand_in_records_and_compress_again() {
        let mut message =
            Message::query(Question::new(Name::parse("example.com").unwrap(), TYPE_MX));
        message.id = 0x1234;
        message.set_response(true);
        message.answers.push(Record {
            name: Name::parse("example.com").unwrap(),
            rtype: TYPE_MX,
            class: CLASS_INET,
            ttl: 60,
            data: [
                &[0, 10][..],
                Name::parse("mail.example.com").unwrap().wire(),
            ]
            .concat(),
        });
        let wire = message.write();
        // The answer's owner points at the question, and so does the end of the exchange name.
        assert_eq!(&wire[29..31], &[0xc0, 12]);
        assert_eq!(&wire[43..50], b"\x04mail\xc0\x0c");
        assert_eq!(Message::parse(&wire).unwrap(), message);
    }

    #[test]
    fn many_records_compress_as_before() {
        let name = |text| Name::parse(text).unwrap().wire().to_vec();
        let record = |owner, rtype, data: Vec<u8>| Record {
            name: Name::parse(owner).unwrap(),
            rtype,
            class: CLASS_INET,
            ttl: 300,
            data,
        };
        let mut message = Message::query(Question::new(
            Name::parse("WWW.Example.com").unwrap(),
            TYPE_A,
        ));
        message.set_response(true);
        message.answers = vec![
            record("WWW.Example.com", TYPE_CNAME, name("edge.cdn.example.net")),
            record(
                "edge.cdn.example.net",
                TYPE_CNAME,
                name("a.b.cdn.example.net"),
            ),
            record("a.b.cdn.example.net", TYPE_A, vec![1, 2, 3, 4]),
            record("a.b.cdn.example.net", TYPE_A, vec![5, 6, 7, 8]),
            record(
                "www.example.com",
                TYPE_MX,
                [&[0, 5][..], &name("mail.example.com")].concat(),
            ),
        ];
        message.authorities = vec![
            record("example.net", 2, name("ns1.example.net")),
            record(
                "example.net",
                TYPE_SOA,
                [
                    name("ns1.example.net"),
                    name("hostmaster.Example.net"),
                    vec![0; 20],
                ]
                .concat(),
            ),
        ];
        message.additionals = vec![
            record(
                "4.3.2.1.in-addr.arpa",
                TYPE_PTR,
                name("a.b.cdn.example.net"),
            ),
            Record::opt(1232),
        ];
        let wire = message.write();
        let hex: String = wire.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hex,
            concat!(
                "00008100000100050002000203575757074578616d706c6503636f6d0000010001c00c0005000100",
                "00012c001604656467650363646e076578616d706c65036e657400c02d000500010000012c000601",
                "610162c032c04f000100010000012c000401020304c04f000100010000012c000405060708037777",
                "77076578616d706c65c018000f00010000012c00090005046d61696cc079c036000200010000012c",
                "0006036e7331c036c036000600010000012c002bc0a20a686f73746d6173746572074578616d706c",
                "65c03e0000000000000000000000000000000000000000013401330132013107696e2d6164647204",
                "6172706100000c00010000012c0002c04f00002904d0000000000000",
            )
        );
        assert_eq!(Message::parse(&wire).unwrap(), message);
    }

    #[test]
    fn names_past_the_first_compress_too() {
        let mut message =
            Message::query(Question::new(Name::parse("example.org").unwrap(), TYPE_A));
        for index in 0..=40 {
            message.answers.push(Record {
                name: Name::parse(&format!("h{}.example.org", index.min(39))).unwrap(),
                rtype: TYPE_A,
                class: CLASS_INET,
                ttl: 1,
                data: vec![1, 2, 3, 4],
            });
        }
        let wire = message.write();
        assert_eq!(Message::parse(&wire).unwrap(), message);
        assert_eq!(
            wire[wire.len() - 16] & 0xc0,
            0xc0,
            "the repeated name is a pointer"
        );
    }

    #[test]
    fn names_in_data_of_other_types_stay_uncompressed() {
        let target = Name::parse("svc.example.com").unwrap();
        let mut message = Message::query(Question::new(
            Name::parse("example.com").unwrap(),
            TYPE_HTTPS,
        ));
        message.answers.push(Record {
            name: Name::parse("example.com").unwrap(),
            rtype: TYPE_HTTPS,
            class: CLASS_INET,
            ttl: 1,
            data: [&[0, 1][..], target.wire(), &[0, 4, 0, 4, 1, 2, 3, 4]].concat(),
        });
        let wire = message.write();
        assert!(
            wire.windows(target.wire().len())
                .any(|window| window == target.wire())
        );
        assert_eq!(
            Message::parse(&wire).unwrap().addresses(),
            [IpAddr::from([1, 2, 3, 4])]
        );
    }

    #[test]
    fn pointer_loops_and_overflows_fail() {
        let header = [0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let looped = [&header[..], &[0xc0, 12, 0, 1, 0, 1]].concat();
        assert!(Message::parse(&looped).is_err());
        let short = [&header[..], &[3, b'a', b'b']].concat();
        assert!(Message::parse(&short).is_err());
        assert!(Message::parse(&header[..5]).is_err());
    }

    #[test]
    fn records_compare_without_ttl_and_case() {
        let record = |name: &str, target: &str, ttl| Record {
            name: Name::parse(name).unwrap(),
            rtype: TYPE_CNAME,
            class: CLASS_INET,
            ttl,
            data: Name::parse(target).unwrap().wire().to_vec(),
        };
        assert!(record("A.example", "B.example", 1).same_as(&record(
            "a.example",
            "b.EXAMPLE",
            300
        )));
        assert!(!record("a.example", "b.example", 1).same_as(&record("a.example", "c.example", 1)));
    }

    #[test]
    fn truncating_keeps_what_fits_and_the_opt_record() {
        let mut message =
            Message::query(Question::new(Name::parse("big.example").unwrap(), TYPE_TXT));
        for index in 0..20u8 {
            let text = [&[200][..], &[b'a' + index; 200]].concat();
            message.answers.push(Record {
                name: Name::parse("big.example").unwrap(),
                rtype: TYPE_TXT,
                class: CLASS_INET,
                ttl: 1,
                data: text,
            });
        }
        message.additionals.push(Record::opt(1232));
        message.truncate(1232);
        assert!(message.write().len() <= 1232, "{}", message.write().len());
        assert!(message.truncated());
        assert_eq!(message.answers.len(), 5);
        assert_eq!(
            message.additionals.last().map(|record| record.rtype),
            Some(TYPE_OPT)
        );
        let mut small = Message::query(Question::new(Name::parse("a.example").unwrap(), TYPE_A));
        small.truncate(100);
        assert!(!small.truncated(), "a message that fits is left alone");
    }

    #[test]
    fn truncating_keeps_the_longest_prefix_that_fits() {
        let mut message = Message::query(Question::new(Name::parse("a.example").unwrap(), TYPE_A));
        for index in 0..8000u16 {
            message.answers.push(Record {
                name: Name::parse(&format!("n{index}.a.example")).unwrap(),
                rtype: TYPE_A,
                class: CLASS_INET,
                ttl: 1,
                data: index.to_be_bytes().repeat(2),
            });
        }
        let all = message.answers.clone();
        message.additionals.push(Record::opt(60000));
        message.truncate(60000);
        let kept = message.answers.len();
        assert!(message.truncated() && kept < all.len());
        assert!(message.write().len() <= 60000, "{}", message.write().len());
        message.answers.push(all[kept].clone());
        assert!(
            message.write().len() > 60000,
            "record {kept} would still fit"
        );
    }

    #[test]
    fn options_are_dropped_and_the_rest_keep_their_order() {
        let mut opt = Record::opt(1232);
        opt.set_options(&[(8, &[1, 2]), (12, &[0; 3]), (10, &[9])]);
        opt.retain_options(|code| code != 12);
        assert_eq!(opt.options(), [(8, &[1, 2][..]), (10, &[9][..])]);
    }

    #[test]
    fn truncating_counts_the_whole_opt_record() {
        let mut message = Message::query(Question::new(Name::parse("a.example").unwrap(), TYPE_A));
        message.answers.push(Record {
            name: Name::parse("a.example").unwrap(),
            rtype: TYPE_A,
            class: CLASS_INET,
            ttl: 1,
            data: vec![1, 2, 3, 4],
        });
        let mut opt = Record::opt(1232);
        opt.set_options(&[(65001, &[0; 600])]);
        message.additionals.push(opt);
        message.truncate(512);
        assert!(message.answers.is_empty() && message.truncated());

        let mut message = Message::query(Question::new(Name::parse("a.example").unwrap(), TYPE_A));
        for index in 0..30u8 {
            message.answers.push(Record {
                name: Name::parse("a.example").unwrap(),
                rtype: TYPE_TXT,
                class: CLASS_INET,
                ttl: 1,
                data: [&[100][..], &[index; 100]].concat(),
            });
        }
        let mut opt = Record::opt(1232);
        opt.name = Name::parse("o.example").unwrap();
        message.additionals.push(opt);
        message.truncate(512);
        assert!(message.write().len() <= 512, "{}", message.write().len());
    }

    #[test]
    fn edns_extends_the_rcode() {
        let mut message = Message::default();
        message.additionals.push(Record::opt(1232));
        message.set_rcode(16);
        assert_eq!(message.flags & 0xf, 0);
        assert_eq!(message.rcode(), 16);
        assert_eq!(Message::parse(&message.write()).unwrap().rcode(), 16);
    }
}
