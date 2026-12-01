//! V2Ray/Xray geodata files (`routercommon.proto` of v2fly, `common/geodata/geodat.proto` of
//! Xray): `geosite.dat` is a list of codes, each with its domains; `geoip.dat` a list of codes,
//! each with its address prefixes. Both are protobuf, and an entry is found by its code without
//! decoding the others.

use std::io::{BufRead, ErrorKind, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// What an entry is picked by: `cn`, `google@cn` (domains having every attribute after `@`),
/// `!cn` (addresses outside the code's prefixes), as Xray writes them after `geosite:` and
/// `geoip:`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selector {
    pub code: String,
    pub attrs: Vec<String>,
    pub reverse: bool,
}

impl Selector {
    pub fn parse(text: &str) -> Result<Selector, String> {
        let mut rest = text.trim();
        let mut reverse = false;
        while let Some(stripped) = rest.strip_prefix('!') {
            rest = stripped;
            reverse = !reverse;
        }
        let mut parts = rest.split('@');
        let code = parts.next().unwrap_or_default();
        if code.is_empty() {
            return Err(format!("{text}: empty code"));
        }
        let attrs: Vec<String> = parts.map(str::to_ascii_lowercase).collect();
        if attrs.iter().any(String::is_empty) {
            return Err(format!("{text}: empty attribute"));
        }
        Ok(Selector {
            code: code.to_ascii_uppercase(),
            attrs,
            reverse,
        })
    }
}

/// How a domain of a geosite entry matches (`Domain.Type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainType {
    /// `Substr`: the domain contains the value.
    Keyword,
    Regex,
    /// `Domain`: the value and its subdomains.
    Suffix,
    /// `Full`: the value alone.
    Full,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    pub kind: DomainType,
    pub value: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub ip: IpAddr,
    pub prefix: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Site(Vec<Domain>),
    /// `reverse` is the entry's own `reverse_match` flipped by the selector's `!`.
    Ip {
        cidrs: Vec<Cidr>,
        reverse: bool,
    },
}

/// One domain or prefix of an entry, borrowed from the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record<'a> {
    Domain(DomainType, &'a str),
    Cidr(Cidr),
}

/// What [`visit`] found the entry to hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Site,
    /// `reverse` as in [`Entry::Ip`].
    Ip {
        reverse: bool,
    },
}

/// The entry `selector` names, filtered by its attributes.
pub fn find(data: &[u8], selector: &Selector) -> Result<Entry, String> {
    let (mut domains, mut cidrs) = (Vec::new(), Vec::new());
    let kind = visit(data, selector, |record| {
        match record {
            Record::Domain(kind, value) => domains.push(Domain {
                kind,
                value: value.to_string(),
            }),
            Record::Cidr(cidr) => cidrs.push(cidr),
        }
        Ok(())
    })?;
    Ok(match kind {
        Kind::Site => Entry::Site(domains),
        Kind::Ip { reverse } => Entry::Ip { cidrs, reverse },
    })
}

/// Calls `each` with every record of the entry `selector` names, in the file's order, without
/// copying them; an error from `each` stops the walk. Records already passed to `each` stand
/// even if the entry turns out to be malformed further on.
pub fn visit<'a>(
    data: &'a [u8],
    selector: &Selector,
    each: impl FnMut(Record<'a>) -> Result<(), String>,
) -> Result<Kind, String> {
    let mut fields = Fields(data);
    while let Some((number, value)) = fields.next_field()? {
        let (1, Value::Bytes(entry)) = (number, value) else {
            continue;
        };
        if code(entry)?.is_some_and(|code| code.eq_ignore_ascii_case(&selector.code)) {
            return decode(entry, selector, each);
        }
    }
    Err(format!("no code `{}` in the file", selector.code))
}

/// The codes of the file, in its order.
pub fn codes(data: &[u8]) -> Result<Vec<String>, String> {
    let mut fields = Fields(data);
    let mut codes = Vec::new();
    while let Some((number, value)) = fields.next_field()? {
        if let (1, Value::Bytes(entry)) = (number, value) {
            codes.extend(code(entry)?.map(str::to_string));
        }
    }
    Ok(codes)
}

/// How much of an entry is read to find its code, which Xray writes first.
const HEAD: u64 = 256;

/// A geodata file read an entry at a time: entries not wanted are passed over unread, so no more
/// than the largest wanted one is in memory at once.
pub struct Reader<R> {
    inner: R,
    at: u64,
    end: u64,
    entry: Vec<u8>,
}

impl<R: BufRead + Seek> Reader<R> {
    pub fn new(mut inner: R) -> Result<Reader<R>, String> {
        let at = inner.stream_position().map_err(io)?;
        let end = inner.seek(SeekFrom::End(0)).map_err(io)?;
        inner.seek(SeekFrom::Start(at)).map_err(io)?;
        Ok(Reader {
            inner,
            at,
            end,
            entry: Vec::new(),
        })
    }

    /// The next entry whose code `wanted` takes, with that code, for [`decode`].
    pub fn next(
        &mut self,
        mut wanted: impl FnMut(&str) -> bool,
    ) -> Result<Option<(&str, &[u8])>, String> {
        loop {
            self.entry.clear();
            self.entry.shrink_to(HEAD as usize);
            if self.at == self.end {
                return Ok(None);
            }
            let key = self.varint()?;
            let length = match key & 7 {
                0 => {
                    self.varint()?;
                    continue;
                }
                1 => 8,
                2 => self.varint()?,
                5 => 4,
                other => return Err(format!("unsupported protobuf wire type {other}")),
            };
            if length > self.end - self.at {
                return Err(truncated());
            }
            if key != (1 << 3) | 2 {
                self.skip(length)?;
                continue;
            }
            let head = length.min(HEAD);
            self.read(head)?;
            let take = if head == length {
                code(&self.entry)?.is_some_and(&mut wanted)
            } else {
                match head_code(&self.entry)? {
                    Some(code) => wanted(code),
                    // Protobuf allows the code anywhere in the entry.
                    None => {
                        self.read(length - head)?;
                        code(&self.entry)?.is_some_and(&mut wanted)
                    }
                }
            };
            let rest = length - self.entry.len() as u64;
            if !take {
                self.skip(rest)?;
                continue;
            }
            self.read(rest)?;
            let entry = &self.entry[..];
            return Ok(code(entry)?.map(|code| (code, entry)));
        }
    }

    fn read(&mut self, length: u64) -> Result<(), String> {
        let from = self.entry.len();
        self.entry.resize(from + length as usize, 0);
        self.inner.read_exact(&mut self.entry[from..]).map_err(io)?;
        self.at += length;
        Ok(())
    }

    fn skip(&mut self, length: u64) -> Result<(), String> {
        let offset = i64::try_from(length).map_err(|_| truncated())?;
        self.inner.seek_relative(offset).map_err(io)?;
        self.at += length;
        Ok(())
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut value = 0u64;
        for index in 0..10 {
            if self.at == self.end {
                break;
            }
            let mut byte = [0];
            self.inner.read_exact(&mut byte).map_err(io)?;
            self.at += 1;
            value |= u64::from(byte[0] & 0x7f) << (7 * index);
            if byte[0] < 0x80 {
                return Ok(value);
            }
        }
        Err(truncated())
    }
}

fn io(error: std::io::Error) -> String {
    if error.kind() == ErrorKind::UnexpectedEof {
        truncated()
    } else {
        error.to_string()
    }
}

/// The code in the first bytes of an entry, if they hold it whole.
fn head_code(head: &[u8]) -> Result<Option<&str>, String> {
    let mut fields = Fields(head);
    while let Ok(Some((number, value))) = fields.next_field() {
        if let (1, Value::Bytes(code)) = (number, value) {
            return std::str::from_utf8(code)
                .map(Some)
                .map_err(|_| "a code is not UTF-8".to_string());
        }
    }
    Ok(None)
}

fn code(entry: &[u8]) -> Result<Option<&str>, String> {
    let mut fields = Fields(entry);
    while let Some((number, value)) = fields.next_field()? {
        if let (1, Value::Bytes(code)) = (number, value) {
            return std::str::from_utf8(code)
                .map(Some)
                .map_err(|_| "a code is not UTF-8".to_string());
        }
    }
    Ok(None)
}

/// Calls `each` with every record of an entry as [`visit`] does, for an entry [`Reader`] found.
/// An entry is a `GeoSite` or a `GeoIP`: the same code field, then domains or prefixes, told
/// apart by the wire types of their fields.
pub fn decode<'a>(
    entry: &'a [u8],
    selector: &Selector,
    mut each: impl FnMut(Record<'a>) -> Result<(), String>,
) -> Result<Kind, String> {
    let (mut domains, mut reverse, mut ip) = (false, false, false);
    let mut fields = Fields(entry);
    while let Some((number, value)) = fields.next_field()? {
        match (number, value) {
            (2, Value::Bytes(item)) => match item_kind(item)? {
                Some(ItemKind::Cidr) => {
                    ip = true;
                    each(Record::Cidr(cidr(item)?))?;
                }
                Some(ItemKind::Domain) => {
                    if let Some((kind, value)) = domain(item, &selector.attrs)? {
                        domains = true;
                        each(Record::Domain(kind, value))?;
                    }
                }
                None => {}
            },
            (3, Value::Varint(flag)) => {
                ip = true;
                reverse = flag != 0;
            }
            _ => {}
        }
    }
    if ip && domains {
        return Err(format!(
            "code `{}` holds both domains and addresses",
            selector.code
        ));
    }
    if ip {
        if !selector.attrs.is_empty() {
            return Err(format!(
                "code `{}` holds addresses, which have no attributes",
                selector.code
            ));
        }
        return Ok(Kind::Ip {
            reverse: reverse != selector.reverse,
        });
    }
    if selector.reverse {
        return Err(format!(
            "code `{}` holds domains, which `!` does not invert",
            selector.code
        ));
    }
    Ok(Kind::Site)
}

enum ItemKind {
    Domain,
    Cidr,
}

/// `Domain` has a varint type and a string value; `CIDR` has bytes and a varint prefix. Fields
/// left at their defaults are not written, so whichever comes first tells.
fn item_kind(item: &[u8]) -> Result<Option<ItemKind>, String> {
    let mut fields = Fields(item);
    while let Some((number, value)) = fields.next_field()? {
        return Ok(match (number, value) {
            (1, Value::Varint(_)) | (2, Value::Bytes(_)) | (3, _) => Some(ItemKind::Domain),
            (1, Value::Bytes(_)) | (2, Value::Varint(_)) => Some(ItemKind::Cidr),
            _ => continue,
        });
    }
    Ok(None)
}

fn domain<'a>(item: &'a [u8], wanted: &[String]) -> Result<Option<(DomainType, &'a str)>, String> {
    let (mut kind, mut value, mut has) = (0, "", vec![false; wanted.len()]);
    let mut fields = Fields(item);
    while let Some((number, field)) = fields.next_field()? {
        match (number, field) {
            (1, Value::Varint(number)) => kind = number,
            (2, Value::Bytes(bytes)) => {
                value =
                    std::str::from_utf8(bytes).map_err(|_| "a domain is not UTF-8".to_string())?
            }
            (3, Value::Bytes(attribute)) if !wanted.is_empty() => {
                let mut attribute = Fields(attribute);
                while let Some((number, field)) = attribute.next_field()? {
                    if let (1, Value::Bytes(key)) = (number, field) {
                        for (index, want) in wanted.iter().enumerate() {
                            has[index] |= key == want.as_bytes();
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if has.contains(&false) {
        return Ok(None);
    }
    let kind = match kind {
        0 => DomainType::Keyword,
        1 => DomainType::Regex,
        2 => DomainType::Suffix,
        3 => DomainType::Full,
        other => return Err(format!("unknown domain type {other}: {value}")),
    };
    Ok(Some((kind, value)))
}

fn cidr(item: &[u8]) -> Result<Cidr, String> {
    let (mut ip, mut prefix) = (&[][..], 0u64);
    let mut fields = Fields(item);
    while let Some((number, field)) = fields.next_field()? {
        match (number, field) {
            (1, Value::Bytes(bytes)) => ip = bytes,
            (2, Value::Varint(number)) => prefix = number,
            _ => {}
        }
    }
    let ip = match ip.len() {
        4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(ip).expect("four bytes"))),
        16 => IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(ip).expect("sixteen bytes"),
        )),
        length => return Err(format!("an address of {length} bytes")),
    };
    let width = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > width {
        return Err(format!(
            "{ip}/{prefix}: the prefix is longer than the address"
        ));
    }
    Ok(Cidr {
        ip,
        prefix: prefix as u8,
    })
}

enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed,
}

/// The fields of one protobuf message.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn next_field(&mut self) -> Result<Option<(u64, Value<'a>)>, String> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let key = self.varint()?;
        let value = match key & 7 {
            0 => Value::Varint(self.varint()?),
            1 => {
                self.take(8)?;
                Value::Fixed
            }
            2 => {
                let length = usize::try_from(self.varint()?).map_err(|_| truncated())?;
                Value::Bytes(self.take(length)?)
            }
            5 => {
                self.take(4)?;
                Value::Fixed
            }
            other => return Err(format!("unsupported protobuf wire type {other}")),
        };
        Ok(Some((key >> 3, value)))
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut value = 0u64;
        for (index, &byte) in self.0.iter().enumerate().take(10) {
            value |= u64::from(byte & 0x7f) << (7 * index);
            if byte < 0x80 {
                self.0 = &self.0[index + 1..];
                return Ok(value);
            }
        }
        Err(truncated())
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        if length > self.0.len() {
            return Err(truncated());
        }
        let (taken, rest) = self.0.split_at(length);
        self.0 = rest;
        Ok(taken)
    }
}

fn truncated() -> String {
    "not a geodata file: truncated protobuf".to_string()
}

#[cfg(test)]
mod tests;
