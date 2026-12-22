//! Where a request carries what XHTTP puts in it, as Xray's `splithttp` places it: the session
//! and the sequence number, the padding, and for packet-up the packet itself.
use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use std::fmt::Write;

/// Where the session ID or the sequence number goes (`sessionIDPlacement`, `seqPlacement`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Place {
    Path,
    Query,
    Header,
    Cookie,
}

impl Place {
    fn parse(text: &str, what: &str) -> Result<Place, String> {
        match text {
            "" | "path" => Ok(Place::Path),
            "query" => Ok(Place::Query),
            "header" => Ok(Place::Header),
            "cookie" => Ok(Place::Cookie),
            _ => Err(format!("unsupported XHTTP {what} placement: {text}")),
        }
    }
}

/// Where the padding goes in obfuscation mode (`xPaddingPlacement`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum PadPlace {
    QueryInHeader,
    Header,
    Cookie,
    Query,
}

/// Where a packet's bytes go (`uplinkDataPlacement`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum DataPlace {
    Auto,
    Body,
    Header,
    Cookie,
}

/// How requests are shaped beyond their path.
#[derive(Clone, Debug)]
pub(crate) struct Shape {
    /// The method of uploads: stream-up and stream-one requests and packets.
    pub method: String,
    pub padding: usize,
    /// `xPaddingObfsMode`: the padding where `pad_place` says, else in `Referer`.
    pub obfs: bool,
    pub pad_key: String,
    pub pad_header: String,
    pub pad_place: PadPlace,
    /// `xPaddingMethod: tokenish`: base62 sized by its HPACK Huffman length.
    pub tokenish: bool,
    pub session: Place,
    pub session_key: String,
    pub seq: Place,
    pub seq_key: String,
    /// Characters a session ID is made of, and how many; empty for a UUID.
    pub table: Vec<u8>,
    pub id_length: usize,
    pub data: DataPlace,
    pub data_key: String,
    /// The most of a packet's base64 one header or cookie carries; 0 for Xray's default range.
    pub chunk: usize,
    pub no_grpc: bool,
    pub no_sse: bool,
}

/// Xray's `PredefinedTable` of session ID characters.
const TABLES: &[(&str, &str)] = &[
    ("ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (
        "Alphabet",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    ),
    ("BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (
        "Base62",
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    ),
    ("HEX", "0123456789ABCDEF"),
    ("alphabet", "abcdefghijklmnopqrstuvwxyz"),
    ("base36", "0123456789abcdefghijklmnopqrstuvwxyz"),
    ("hex", "0123456789abcdef"),
    ("number", "0123456789"),
];

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

impl Shape {
    pub fn new(o: &crate::Config, packet_up: bool, padding: usize) -> Result<Shape, String> {
        let method = if o.uplink.method.is_empty() {
            "POST".to_string()
        } else {
            o.uplink.method.to_ascii_uppercase()
        };
        http::Method::from_bytes(method.as_bytes())
            .map_err(|_| format!("invalid XHTTP uplink method: {method}"))?;
        if method == "GET" && !packet_up {
            return Err("XHTTP uplink method GET needs mode packet-up".into());
        }
        let pad_place = match o.padding_obfs.placement.as_str() {
            "" | "queryInHeader" => PadPlace::QueryInHeader,
            "header" => PadPlace::Header,
            "cookie" => PadPlace::Cookie,
            "query" => PadPlace::Query,
            other => return Err(format!("unsupported XHTTP padding placement: {other}")),
        };
        let tokenish = match o.padding_obfs.method.as_str() {
            "" | "repeat-x" => false,
            "tokenish" => true,
            other => return Err(format!("unsupported XHTTP padding method: {other}")),
        };
        let data = match o.uplink.data_placement.as_str() {
            "" | "auto" => DataPlace::Auto,
            "body" => DataPlace::Body,
            "header" => DataPlace::Header,
            "cookie" => DataPlace::Cookie,
            other => return Err(format!("unsupported XHTTP uplink data placement: {other}")),
        };
        if matches!(data, DataPlace::Header | DataPlace::Cookie) && !packet_up {
            return Err("XHTTP uplink data in headers or cookies needs mode packet-up".into());
        }
        let session = Place::parse(&o.session.placement, "session")?;
        let seq = Place::parse(&o.seq.placement, "seq")?;
        let key =
            |configured: &str, place: Place, header: &str, other: &str| match (configured, place) {
                ("", Place::Header) => header.to_string(),
                ("", _) => other.to_string(),
                (key, _) => key.to_string(),
            };
        let table = TABLES
            .iter()
            .find(|(name, _)| *name == o.session.table)
            .map_or(o.session.table.as_str(), |(_, table)| table);
        if !table.is_empty() {
            if !table
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'/' && b != b';' && b != b'&')
            {
                return Err(
                    "XHTTP session ID table: printable ASCII other than `/`, `;` and `&`".into(),
                );
            }
            if o.session.length == 0
                || (table.len() as f64).powi(o.session.length as i32) < f64::from(2u32 << 30)
            {
                return Err("XHTTP session ID table or length is too small".into());
            }
        }
        if o.session.length > 128 {
            return Err("XHTTP session ID length exceeds 128".into());
        }
        let data_key = match (o.uplink.data_key.as_str(), data) {
            ("", DataPlace::Cookie) => "x_data".to_string(),
            ("", _) => "X-Data".to_string(),
            (key, _) => key.to_string(),
        };
        for name in [&data_key, &o.padding_obfs.header] {
            if !name.is_empty() {
                http::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| format!("invalid XHTTP header name: {name}"))?;
            }
        }
        Ok(Shape {
            method,
            padding,
            obfs: o.padding_obfs.on,
            pad_key: if o.padding_obfs.key.is_empty() {
                "x_padding".into()
            } else {
                o.padding_obfs.key.clone()
            },
            pad_header: if o.padding_obfs.header.is_empty() {
                "X-Padding".into()
            } else {
                o.padding_obfs.header.clone()
            },
            pad_place,
            tokenish,
            session_key: key(&o.session.key, session, "X-Session", "x_session"),
            session,
            seq_key: key(&o.seq.key, seq, "X-Seq", "x_seq"),
            seq,
            table: table.as_bytes().to_vec(),
            id_length: o.session.length as usize,
            data,
            data_key,
            chunk: if o.uplink.chunk_size == 0 {
                0
            } else {
                (o.uplink.chunk_size as usize).max(64)
            },
            no_grpc: o.no_grpc_header,
            no_sse: o.no_sse_header,
        })
    }

    /// Whether the base path ends with `/` for an ID or a number after it.
    pub fn in_path(&self) -> bool {
        self.session == Place::Path || self.seq == Place::Path
    }

    /// Whether a response allows credentials, as Xray's does when cookies carry anything.
    fn cookies(&self) -> bool {
        self.session == Place::Cookie
            || self.seq == Place::Cookie
            || self.pad_place == PadPlace::Cookie
            || self.data == DataPlace::Cookie
    }

    /// A new session's ID: `sessionIDTable` characters, else a UUID as Xray's.
    pub fn session_id(&self) -> String {
        if self.table.is_empty() {
            let mut b = [0u8; 16];
            UnwrapErr(SysRng).fill_bytes(&mut b);
            b[6] = (b[6] & 0x0f) | 0x40;
            b[8] = (b[8] & 0x3f) | 0x80;
            let mut id = String::with_capacity(36);
            for (i, v) in b.iter().enumerate() {
                if [4, 6, 8, 10].contains(&i) {
                    id.push('-');
                }
                let _ = write!(id, "{v:02x}");
            }
            return id;
        }
        (0..self.id_length)
            .map(|_| self.table[uniform(self.table.len())] as char)
            .collect()
    }

    /// Padding of `padding` bytes on the wire: `X`s, which HPACK and QPACK code in 8 bits, or
    /// base62 whose Huffman code is about that long.
    fn pad(&self) -> String {
        if !self.tokenish {
            return "X".repeat(self.padding);
        }
        let mut value: String = (0..(self.padding * 5).div_ceil(4).max(1))
            .map(|_| BASE62[uniform(BASE62.len())] as char)
            .collect();
        let mut adjust = 'X';
        for _ in 0..150 {
            let length = ours_h2::hpack::huffman::encoded_len(value.as_bytes());
            if length.abs_diff(self.padding) <= TOLERANCE {
                break;
            }
            if length < self.padding {
                value.push(adjust);
                adjust = if adjust == 'X' { 'Z' } else { 'X' };
            } else if value.len() > 1 {
                value.pop();
            } else {
                break;
            }
        }
        value
    }

    /// The request a client sends: `id` empty for stream-one, `seq` for a packet, whose bytes
    /// go in headers or cookies where `data` says and are taken from it then.
    pub fn request(
        &self,
        base: &Base<'_>,
        method: &str,
        id: &str,
        seq: Option<u64>,
        data: &mut Option<Vec<u8>>,
    ) -> Head {
        let mut target = String::with_capacity(base.path.len() + 64);
        target.push_str(base.path);
        let mut query = String::from(base.query);
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut cookies = String::new();
        let mut cookie = |name: &str, value: &str| {
            if !cookies.is_empty() {
                cookies.push_str("; ");
            }
            cookies.push_str(name);
            cookies.push('=');
            cookies.push_str(value);
        };
        let pad = self.pad();
        let url = |key: &str| format!("{}://{}{}?{key}={pad}", base.scheme, base.host, base.path);
        match (self.obfs, self.pad_place) {
            (false, _) => headers.push(("referer".into(), url("x_padding"))),
            (true, PadPlace::QueryInHeader) => {
                headers.push((self.pad_header.to_ascii_lowercase(), url(&self.pad_key)))
            }
            (true, PadPlace::Header) => {
                headers.push((self.pad_header.to_ascii_lowercase(), pad.clone()))
            }
            (true, PadPlace::Cookie) => cookie(&self.pad_key, &pad),
            (true, PadPlace::Query) => append(&mut query, &self.pad_key, &pad),
        }
        let mut place = |place: Place, key: &str, value: &str, target: &mut String| match place {
            Place::Path => {
                if !target.ends_with('/') {
                    target.push('/');
                }
                target.push_str(value);
            }
            Place::Query => append(&mut query, key, value),
            Place::Header => headers.push((key.to_ascii_lowercase(), value.to_string())),
            Place::Cookie => cookie(key, value),
        };
        if !id.is_empty() {
            place(self.session, &self.session_key, id, &mut target);
        }
        if let Some(seq) = seq {
            place(self.seq, &self.seq_key, &seq.to_string(), &mut target);
        }
        if seq.is_some() && matches!(self.data, DataPlace::Header | DataPlace::Cookie) {
            let encoded = base64url(&data.take().unwrap_or_default());
            let mut rest = encoded.as_str();
            let mut index = 0;
            while !rest.is_empty() {
                let (from, to) = match (self.chunk, self.data) {
                    (0, DataPlace::Cookie) => (2048, 3072),
                    (0, _) => (3000, 4000),
                    (n, _) => (n, n),
                };
                let size = (from + uniform(to - from + 1)).min(rest.len());
                let (chunk, tail) = rest.split_at(size);
                if self.data == DataPlace::Header {
                    headers.push((
                        format!("{}-{index}", self.data_key.to_ascii_lowercase()),
                        chunk.to_string(),
                    ));
                } else {
                    cookie(&format!("{}_{index}", self.data_key), chunk);
                }
                rest = tail;
                index += 1;
            }
        }
        if !query.is_empty() {
            target.push('?');
            target.push_str(&query);
        }
        if !cookies.is_empty() {
            headers.push(("cookie".into(), cookies));
        }
        if seq.is_none() && method != "GET" && !self.no_grpc {
            headers.push(("content-type".into(), "application/grpc".into()));
        }
        Head { target, headers }
    }

    /// Headers every response carries, as Xray's: CORS for its browser dialer, and padding.
    pub fn response(&self, request: &View<'_>) -> Vec<(String, String)> {
        let mut out = vec![(
            "access-control-allow-origin".to_string(),
            request.header("origin").unwrap_or("*").to_string(),
        )];
        if self.cookies() {
            out.push(("access-control-allow-credentials".into(), "true".into()));
        }
        if request.method == "OPTIONS" {
            out.push((
                "access-control-allow-methods".into(),
                request
                    .header("access-control-request-method")
                    .unwrap_or("*")
                    .to_string(),
            ));
            out.push((
                "access-control-allow-headers".into(),
                request
                    .header("access-control-request-headers")
                    .unwrap_or("*")
                    .to_string(),
            ));
        }
        let pad = self.pad();
        match (self.obfs, self.pad_place) {
            (false, _) => out.push(("x-padding".into(), pad)),
            (true, PadPlace::Header) => out.push((self.pad_header.to_ascii_lowercase(), pad)),
            (true, PadPlace::Cookie) => out.push((
                "set-cookie".into(),
                format!("{}={pad}; Path=/", self.pad_key),
            )),
            (true, _) => out.push((
                self.pad_header.to_ascii_lowercase(),
                format!("?{}={pad}", self.pad_key),
            )),
        }
        out
    }

    /// The padding a request carries, where Xray's server looks for it.
    fn padding_of<'a>(&self, request: &View<'a>) -> Option<std::borrow::Cow<'a, str>> {
        if !self.obfs {
            return match request.header("referer") {
                Some(referer) => query_value(referer.split_once('?')?.1, "x_padding"),
                None => query_value(request.query(), "x_padding"),
            };
        }
        if let Some(value) = request.cookie(&self.pad_key).filter(|v| !v.is_empty()) {
            return Some(value.into());
        }
        if let Some(value) = request.header(&self.pad_header).filter(|v| !v.is_empty()) {
            if self.pad_place == PadPlace::Header {
                return Some(value.into());
            }
            return query_value(
                value.split_once('?').map_or("", |(_, query)| query),
                &self.pad_key,
            );
        }
        query_value(request.query(), &self.pad_key).filter(|v| !v.is_empty())
    }

    /// Whether the request's padding is as long as configured, and at most 8192 bytes.
    pub fn padded(&self, request: &View<'_>) -> bool {
        let Some(value) = self.padding_of(request) else {
            return false;
        };
        let length = if self.tokenish {
            ours_h2::hpack::huffman::encoded_len(value.as_bytes())
        } else {
            value.len()
        };
        let least = if self.tokenish {
            self.padding.saturating_sub(TOLERANCE)
        } else {
            self.padding
        };
        !value.is_empty() && length >= least && value.len() <= 8192
    }

    /// The session ID and the sequence number a request names; the path is what follows the
    /// base path.
    pub fn meta<'a>(
        &self,
        request: &View<'a>,
        tail: &'a str,
    ) -> (std::borrow::Cow<'a, str>, Option<std::borrow::Cow<'a, str>>) {
        let mut parts = tail.split('/');
        let mut take = |place: Place, key: &str| -> Option<std::borrow::Cow<'a, str>> {
            match place {
                Place::Path => parts.next().filter(|part| !part.is_empty()).map(Into::into),
                Place::Query => query_value(request.query(), key),
                Place::Header => request.header(key).map(Into::into),
                Place::Cookie => request.cookie(key).map(Into::into),
            }
        };
        let id = take(self.session, &self.session_key).unwrap_or_default();
        let seq = take(self.seq, &self.seq_key).filter(|seq| !seq.is_empty());
        (id, seq)
    }

    /// A packet's bytes that came in headers or cookies, in Xray's order; `None` if they are
    /// not base64url.
    pub fn packet_data(&self, request: &View<'_>) -> Option<Vec<u8>> {
        let mut encoded = String::new();
        if matches!(self.data, DataPlace::Auto | DataPlace::Header) {
            let key = self.data_key.to_ascii_lowercase();
            for index in 0.. {
                let Some(chunk) = request.header(&format!("{key}-{index}")) else {
                    break;
                };
                encoded.push_str(chunk);
            }
        }
        let mut data = unbase64url(&encoded)?;
        if matches!(self.data, DataPlace::Auto | DataPlace::Cookie) {
            let mut encoded = String::new();
            for index in 0.. {
                let Some(chunk) = request.cookie(&format!("{}_{index}", self.data_key)) else {
                    break;
                };
                encoded.push_str(chunk);
            }
            data.extend(unbase64url(&encoded)?);
        }
        Some(data)
    }

    /// Whether a packet's body carries its bytes.
    pub fn body(&self) -> bool {
        matches!(self.data, DataPlace::Auto | DataPlace::Body)
    }

    /// Whether a download's response says it is an event stream.
    pub fn sse(&self) -> bool {
        !self.no_sse
    }
}

/// Xray's tolerance for tokenish padding, in bytes of Huffman code.
const TOLERANCE: usize = 2;

/// A number below `n`, uniformly.
fn uniform(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let limit = u64::MAX - u64::MAX % n as u64;
    loop {
        let v = UnwrapErr(SysRng).next_u64();
        if v < limit {
            return (v % n as u64) as usize;
        }
    }
}

fn append(query: &mut String, key: &str, value: &str) {
    if !query.is_empty() {
        query.push('&');
    }
    query.push_str(key);
    query.push('=');
    query.push_str(value);
}

/// The value of `key` in a URL query, percent-decoded.
fn query_value<'a>(query: &'a str, key: &str) -> Option<std::borrow::Cow<'a, str>> {
    let raw = query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        (name == key).then_some(value)
    })?;
    if !raw.contains(['%', '+']) {
        return Some(raw.into());
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escaped = (bytes[at] == b'%')
            .then(|| bytes.get(at + 1..at + 3))
            .flatten()
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match bytes[at] {
            b'%' if escaped.is_some() => {
                out.push(escaped.unwrap_or_default());
                at += 3;
            }
            b'+' => {
                out.push(b' ');
                at += 1;
            }
            byte => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(out).ok().map(Into::into)
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 with the URL alphabet and no padding, as Go's `RawURLEncoding`.
fn base64url(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | (u32::from(b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

fn unbase64url(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    for chunk in text.as_bytes().chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            let v = ALPHABET.iter().position(|&a| a == c)? as u32;
            n |= v << (18 - 6 * i);
        }
        for i in 0..chunk.len() - 1 {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

/// What a client's requests to one server share.
pub(crate) struct Base<'a> {
    pub scheme: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub query: &'a str,
}

/// A request's target and the headers it adds to the configured ones, names in lower case.
pub(crate) struct Head {
    pub target: String,
    pub headers: Vec<(String, String)>,
}

/// A request as a server reads it, header names in lower case.
pub(crate) struct View<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub headers: Vec<(&'a str, &'a str)>,
}

impl<'a> View<'a> {
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    }

    pub fn path(&self) -> &'a str {
        ours_proto::http1::origin(self.target)
            .split('?')
            .next()
            .unwrap_or("")
    }

    pub fn query(&self) -> &'a str {
        ours_proto::http1::origin(self.target)
            .split_once('?')
            .map_or("", |(_, query)| query)
    }

    /// The value of cookie `name`, from every `cookie` header.
    pub fn cookie(&self, name: &str) -> Option<&'a str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, v)| v.split(';'))
            .find_map(|pair| {
                let (key, value) = pair.trim().split_once('=')?;
                (key == name).then(|| value.trim_matches('"'))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(config: crate::Config) -> Shape {
        Shape::new(&config, config.mode == "packet-up", 100).unwrap()
    }

    fn view<'a>(method: &'a str, head: &'a Head) -> View<'a> {
        View {
            method,
            target: &head.target,
            headers: head
                .headers
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect(),
        }
    }

    const BASE: Base<'static> = Base {
        scheme: "https",
        host: "h",
        path: "/x/",
        query: "a=1",
    };

    #[test]
    fn the_defaults_put_everything_in_the_path_and_the_padding_in_the_referer() {
        let shape = shape(crate::Config::default());
        let head = shape.request(&BASE, "POST", "id", Some(7), &mut None);
        assert_eq!(head.target, "/x/id/7?a=1");
        let referer = head.headers.iter().find(|(n, _)| n == "referer").unwrap();
        assert_eq!(
            referer.1,
            format!("https://h/x/?x_padding={}", "X".repeat(100))
        );
        let view = view("POST", &head);
        assert!(shape.padded(&view));
        let (id, seq) = shape.meta(&view, "id/7");
        assert_eq!((id.as_ref(), seq.as_deref()), ("id", Some("7")));
        assert_eq!(shape.session_id().len(), 36);
    }

    #[test]
    fn placements_round_trip_through_a_request() {
        for (session, seq, pad, data) in [
            ("query", "header", "cookie", "header"),
            ("cookie", "cookie", "query", "cookie"),
            ("header", "query", "header", "auto"),
            ("path", "query", "queryInHeader", "body"),
        ] {
            let config = crate::Config {
                mode: "packet-up".into(),
                session: crate::Session {
                    placement: session.into(),
                    table: "Base62".into(),
                    length: 12,
                    ..Default::default()
                },
                seq: crate::Seq {
                    placement: seq.into(),
                    ..Default::default()
                },
                padding_obfs: crate::PaddingObfs {
                    on: true,
                    placement: pad.into(),
                    method: "tokenish".into(),
                    ..Default::default()
                },
                uplink: crate::Uplink {
                    data_placement: data.into(),
                    chunk_size: 64,
                    ..Default::default()
                },
                ..Default::default()
            };
            let shape = shape(config);
            let id = shape.session_id();
            assert_eq!(id.len(), 12);
            let packet: Vec<u8> = (0..1000u32).map(|n| (n * 7) as u8).collect();
            let mut data_left = Some(packet.clone());
            let head = shape.request(&BASE, "PUT", &id, Some(3), &mut data_left);
            let view = view("PUT", &head);
            assert!(
                shape.padded(&view),
                "{session} {seq} {pad}: {:?}",
                head.headers
            );
            let tail = view.path().strip_prefix("/x/").unwrap();
            let (got, number) = shape.meta(&view, tail);
            assert_eq!(
                (got.as_ref(), number.as_deref()),
                (id.as_str(), Some("3")),
                "{session} {seq}"
            );
            if shape.body() {
                assert_eq!(data_left.as_deref(), Some(&packet[..]), "{data}");
            } else {
                assert!(data_left.is_none());
                assert_eq!(shape.packet_data(&view).unwrap(), packet, "{data}");
            }
        }
    }

    #[test]
    fn xray_limits_are_kept() {
        let refused =
            |config: crate::Config| Shape::new(&config, config.mode == "packet-up", 100).is_err();
        assert!(refused(crate::Config {
            mode: "auto".into(),
            uplink: crate::Uplink {
                method: "get".into(),
                ..Default::default()
            },
            ..Default::default()
        }));
        assert!(!refused(crate::Config {
            mode: "packet-up".into(),
            uplink: crate::Uplink {
                method: "get".into(),
                ..Default::default()
            },
            ..Default::default()
        }));
        assert!(refused(crate::Config {
            uplink: crate::Uplink {
                data_placement: "header".into(),
                ..Default::default()
            },
            ..Default::default()
        }));
        assert!(refused(crate::Config {
            session: crate::Session {
                table: "hex".into(),
                length: 7,
                ..Default::default()
            },
            ..Default::default()
        }));
        assert!(refused(crate::Config {
            padding_obfs: crate::PaddingObfs {
                placement: "body".into(),
                ..Default::default()
            },
            ..Default::default()
        }));
    }

    #[test]
    fn base64url_matches_go_raw_url_encoding() {
        assert_eq!(base64url(b"\xfb\xff\x01"), "-_8B");
        assert_eq!(base64url(b"ab"), "YWI");
        assert_eq!(unbase64url("YWI").unwrap(), b"ab");
        assert!(unbase64url("Y").is_none());
    }
}
