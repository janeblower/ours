//! Header lists of requests and responses (RFC 9113, section 8): kept in one buffer, checked
//! for what makes a message malformed, encoded into header blocks.
use crate::hpack;

/// A decoded header list, pseudo-header fields first, in the order they arrived.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields {
    data: Vec<u8>,
    /// Start of the name, start of the value, end of the value.
    index: Vec<(u32, u32, u32)>,
}

impl Fields {
    pub fn new() -> Self {
        Fields::default()
    }

    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        let start = self.data.len() as u32;
        self.data.extend_from_slice(name);
        let middle = self.data.len() as u32;
        self.data.extend_from_slice(value);
        self.index.push((start, middle, self.data.len() as u32));
    }

    pub fn with(mut self, name: &str, value: &str) -> Self {
        self.push(name.as_bytes(), value.as_bytes());
        self
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.index.iter().map(|&(start, middle, end)| {
            (
                &self.data[start as usize..middle as usize],
                &self.data[middle as usize..end as usize],
            )
        })
    }

    /// The first value of `name`.
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.iter()
            .find(|(n, _)| *n == name.as_bytes())
            .map(|(_, v)| v)
    }

    pub fn get_str(&self, name: &str) -> Option<&str> {
        self.get(name)
            .and_then(|value| std::str::from_utf8(value).ok())
    }

    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.iter()
            .filter(move |(n, _)| *n == name.as_bytes())
            .map(|(_, v)| v)
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// The status of a response.
    pub fn status(&self) -> Option<u16> {
        self.get_str(":status")?.parse().ok()
    }

    pub(crate) fn encode(&self, encoder: &mut hpack::Encoder, out: &mut Vec<u8>) {
        for (name, value) in self.iter() {
            encoder.encode(name, value, out);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Request,
    Response,
    Trailers,
}

const REQUEST_PSEUDO: [&[u8]; 5] = [
    b":method",
    b":scheme",
    b":authority",
    b":path",
    b":protocol",
];
const CONNECTION_SPECIFIC: [&[u8]; 5] = [
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
    b"upgrade",
];

/// Whether `fields` make a well-formed message of `kind`; a malformed one is a stream error of
/// type PROTOCOL_ERROR.
pub(crate) fn well_formed(fields: &Fields, kind: Kind) -> bool {
    let mut regular = false;
    let mut seen = [false; 5];
    let mut status = false;
    let mut length = None;
    for (name, value) in fields.iter() {
        if name.is_empty() || !value_ok(value) {
            return false;
        }
        if name[0] == b':' {
            // Pseudo-header fields come first and only in requests and responses.
            if regular {
                return false;
            }
            match kind {
                Kind::Request => {
                    let Some(at) = REQUEST_PSEUDO.iter().position(|p| *p == name) else {
                        return false;
                    };
                    if std::mem::replace(&mut seen[at], true) {
                        return false;
                    }
                }
                Kind::Response => {
                    if name != b":status" || std::mem::replace(&mut status, true) {
                        return false;
                    }
                    if value.len() != 3 || !value.iter().all(u8::is_ascii_digit) {
                        return false;
                    }
                }
                Kind::Trailers => return false,
            }
            continue;
        }
        regular = true;
        if !name
            .iter()
            .all(|&b| b.is_ascii_graphic() && !b.is_ascii_uppercase())
        {
            return false;
        }
        if CONNECTION_SPECIFIC.contains(&name) || (name == b"te" && value != b"trailers") {
            return false;
        }
        if name == b"content-length" {
            // Repeated, it must say the same (RFC 9110, section 8.6); 19 digits fit a u64.
            if value.is_empty()
                || value.len() > 19
                || !value.iter().all(u8::is_ascii_digit)
                || length.is_some_and(|length| length != value)
            {
                return false;
            }
            length = Some(value);
        }
    }
    match kind {
        Kind::Request => {
            let [method, scheme, authority, path, protocol] = seen;
            let connect = fields.get(":method") == Some(b"CONNECT");
            if connect && !protocol {
                method && authority && !scheme && !path
            } else {
                let path_ok = fields.get(":path").is_some_and(|p| !p.is_empty());
                method && scheme && path_ok && (!protocol || connect)
            }
        }
        Kind::Response => status,
        Kind::Trailers => true,
    }
}

/// The content length a well-formed message declares.
pub(crate) fn content_length(fields: &Fields) -> Option<u64> {
    std::str::from_utf8(fields.get("content-length")?)
        .ok()?
        .parse()
        .ok()
}

/// Field values hold no NUL, CR or LF and do not start or end with whitespace.
fn value_ok(value: &[u8]) -> bool {
    let edge = |b: &u8| *b == b' ' || *b == b'\t';
    !value.iter().any(|&b| b == 0 || b == b'\r' || b == b'\n')
        && !value.first().is_some_and(edge)
        && !value.last().is_some_and(edge)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Fields {
        Fields::new()
            .with(":method", "POST")
            .with(":scheme", "https")
            .with(":authority", "a.example")
            .with(":path", "/x")
            .with("content-type", "application/grpc")
    }

    #[test]
    fn lookups_follow_arrival_order() {
        let fields = request()
            .with("x-forwarded-for", "1.1.1.1")
            .with("x-forwarded-for", "2.2.2.2");
        assert_eq!(fields.get(":path"), Some(&b"/x"[..]));
        assert_eq!(
            fields.get_all("x-forwarded-for").collect::<Vec<_>>(),
            [&b"1.1.1.1"[..], b"2.2.2.2"]
        );
        assert_eq!(fields.get("missing"), None);
        assert_eq!(Fields::new().with(":status", "204").status(), Some(204));
    }

    #[test]
    fn well_formed_requests_and_responses() {
        assert!(well_formed(&request(), Kind::Request));
        assert!(well_formed(
            &Fields::new()
                .with(":method", "CONNECT")
                .with(":authority", "a:443"),
            Kind::Request
        ));
        let extended = Fields::new()
            .with(":method", "CONNECT")
            .with(":protocol", "websocket")
            .with(":scheme", "https")
            .with(":path", "/")
            .with(":authority", "a");
        assert!(well_formed(&extended, Kind::Request));
        assert!(well_formed(
            &Fields::new()
                .with(":status", "200")
                .with("content-type", "x"),
            Kind::Response
        ));
        assert!(well_formed(
            &Fields::new().with("grpc-status", "0"),
            Kind::Trailers
        ));
        assert!(well_formed(
            &request().with("te", "trailers"),
            Kind::Request
        ));
    }

    #[test]
    fn malformed_messages() {
        let cases = [
            (
                Fields::new().with(":method", "GET").with(":path", "/"),
                Kind::Request,
                "no :scheme",
            ),
            (
                Fields::new()
                    .with(":method", "GET")
                    .with(":scheme", "https")
                    .with(":path", ""),
                Kind::Request,
                "empty :path",
            ),
            (
                request().with(":path", "/again"),
                Kind::Request,
                "pseudo after regular",
            ),
            (
                Fields::new()
                    .with(":method", "GET")
                    .with(":method", "GET")
                    .with(":scheme", "https")
                    .with(":path", "/"),
                Kind::Request,
                "duplicate",
            ),
            (
                request().with("Content-Length", "1"),
                Kind::Request,
                "uppercase name",
            ),
            (
                request().with("connection", "close"),
                Kind::Request,
                "connection-specific",
            ),
            (
                request().with("te", "gzip"),
                Kind::Request,
                "te other than trailers",
            ),
            (
                request().with("x", " padded"),
                Kind::Request,
                "leading whitespace",
            ),
            (request().with("x", "a\nb"), Kind::Request, "newline"),
            (
                Fields::new()
                    .with(":method", "CONNECT")
                    .with(":authority", "a")
                    .with(":path", "/"),
                Kind::Request,
                "CONNECT with :path",
            ),
            (
                request().with(":status", "200"),
                Kind::Request,
                "response pseudo in request",
            ),
            (
                Fields::new().with(":status", "20"),
                Kind::Response,
                "short status",
            ),
            (
                Fields::new().with("content-type", "x"),
                Kind::Response,
                "no :status",
            ),
            (
                Fields::new().with(":status", "200"),
                Kind::Trailers,
                "pseudo in trailers",
            ),
            (
                Fields::new()
                    .with(":method", "GET")
                    .with(":scheme", "https")
                    .with(":path", "/")
                    .with(":protocol", "x"),
                Kind::Request,
                ":protocol without CONNECT",
            ),
        ];
        for (fields, kind, case) in cases {
            assert!(!well_formed(&fields, kind), "{case}");
        }
    }
}
