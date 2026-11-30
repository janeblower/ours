//! An HTTP/1 request at the start of a stream. sing-box parses it with Go's
//! `http.ReadRequest`; this follows that function for what decides between a request, more data
//! and garbage, and for where the host comes from.

use crate::{Error, Sniffed, domain_of};

pub(crate) fn sniff(data: &[u8], sniffed: &mut Sniffed) -> Result<(), Error> {
    let host = request_host(data)?;
    sniffed.protocol = Some("http");
    sniffed.domain = domain_of(strip_port(&host));
    Ok(())
}

/// Lines as Go's `bufio.Reader.ReadLine` gives them: without `\n` or `\r\n`, the last one even
/// without a line ending.
fn lines(data: &[u8]) -> impl Iterator<Item = (&[u8], bool)> {
    let mut rest = data;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let (line, complete) = match rest.iter().position(|&b| b == b'\n') {
            Some(end) => {
                let line = &rest[..end];
                rest = &rest[end + 1..];
                (line.strip_suffix(b"\r").unwrap_or(line), true)
            }
            None => (std::mem::take(&mut rest), false),
        };
        Some((line, complete))
    })
}

fn malformed(what: &str) -> Error {
    Error::invalid(format!("malformed {what}"))
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn request_host(data: &[u8]) -> Result<String, Error> {
    let mut lines = lines(data);
    let (request_line, _) = lines.next().ok_or(Error::NeedMoreData)?;
    let request_line = std::str::from_utf8(request_line).map_err(|_| malformed("HTTP request"))?;
    let (method, rest) = request_line
        .split_once(' ')
        .ok_or_else(|| malformed("HTTP request"))?;
    let (uri, proto) = rest
        .split_once(' ')
        .ok_or_else(|| malformed("HTTP request"))?;
    if !valid_version(proto) {
        return Err(malformed("HTTP version"));
    }
    if method.is_empty() || !method.bytes().all(is_token) {
        return Err(Error::invalid("invalid method"));
    }
    let uri_host = request_uri_host(method, uri)?;

    let mut hosts = Vec::new();
    let mut first = true;
    loop {
        let (line, complete) = lines.next().ok_or(Error::NeedMoreData)?;
        if line.is_empty() {
            if !complete {
                return Err(Error::NeedMoreData);
            }
            break;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if first {
                return Err(malformed("MIME header initial line"));
            }
            continue;
        }
        first = false;
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or_else(|| malformed("MIME header line"))?;
        let key = &line[..colon];
        if key.is_empty() || !key.iter().all(|&b| is_token(b)) {
            return Err(malformed("MIME header line"));
        }
        if key.eq_ignore_ascii_case(b"host") {
            let value = String::from_utf8_lossy(&line[colon + 1..]);
            hosts.push(value.trim_matches([' ', '\t']).to_string());
        }
        if !complete {
            return Err(Error::NeedMoreData);
        }
    }
    if hosts.len() > 1 {
        return Err(Error::invalid("too many Host headers"));
    }
    Ok(uri_host
        .filter(|host| !host.is_empty())
        .or(hosts.pop())
        .unwrap_or_default())
}

/// Go's `http.ParseHTTPVersion`.
fn valid_version(proto: &str) -> bool {
    let bytes = proto.as_bytes();
    proto == "HTTP/1.0"
        || proto == "HTTP/1.1"
        || (bytes.len() == 8
            && proto.starts_with("HTTP/")
            && bytes[5].is_ascii_digit()
            && bytes[6] == b'.'
            && bytes[7].is_ascii_digit())
}

/// The host of the request target, as `url.ParseRequestURI` leaves it in `URL.Host`: set only
/// for an absolute URI or the authority of a CONNECT.
fn request_uri_host(method: &str, uri: &str) -> Result<Option<String>, Error> {
    if uri.bytes().any(|b| b < 0x20 || b == 0x7f || b == b' ') {
        return Err(Error::invalid("invalid control character in URL"));
    }
    if method == "CONNECT" && !uri.starts_with('/') {
        return Ok(Some(authority_host(uri)));
    }
    if uri.starts_with('/') || uri == "*" {
        return Ok(None);
    }
    let Some((scheme, rest)) = uri.split_once(':') else {
        return Err(Error::invalid("invalid URI for request"));
    };
    let valid_scheme = scheme
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    if !valid_scheme {
        return Err(Error::invalid("missing protocol scheme"));
    }
    match rest.strip_prefix("//") {
        Some(rest) => {
            let end = rest.find(['/', '?']).unwrap_or(rest.len());
            Ok(Some(authority_host(&rest[..end])))
        }
        None => Ok(None),
    }
}

fn authority_host(authority: &str) -> String {
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
        .to_string()
}

/// The host of `host[:port]`, as `M.ParseSocksaddr` splits it.
fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((address, port)) = rest.split_once(']')
            && (port.is_empty() || port.starts_with(':'))
        {
            return address;
        }
        return host;
    }
    match host.rsplit_once(':') {
        Some((name, _)) if !name.contains(':') => name,
        _ => host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(data: &str) -> Result<Sniffed, Error> {
        let mut sniffed = Sniffed::default();
        sniff(data.as_bytes(), &mut sniffed).map(|()| sniffed)
    }

    fn domain(data: &str) -> Option<String> {
        run(data).unwrap().domain
    }

    // The first two cases are sing-box's own tests.
    #[test]
    fn the_host_header_without_its_port() {
        assert_eq!(
            domain("GET / HTTP/1.1\r\nHost: www.google.com\r\nAccept: */*\r\n\r\n").as_deref(),
            Some("www.google.com")
        );
        assert_eq!(
            domain("GET / HTTP/1.1\r\nHost: www.gov.cn:8080\r\nAccept: */*\r\n\r\n").as_deref(),
            Some("www.gov.cn")
        );
        assert_eq!(
            domain("GET / HTTP/1.1\nhost:a.example\n\n").as_deref(),
            Some("a.example")
        );
        assert_eq!(
            domain("GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n"),
            None
        );
        assert_eq!(
            run("GET / HTTP/1.0\r\n\r\n").unwrap(),
            Sniffed {
                protocol: Some("http"),
                ..Sniffed::default()
            }
        );
    }

    #[test]
    fn an_absolute_uri_or_connect_names_the_host() {
        assert_eq!(
            domain("GET http://u@b.example:81/x HTTP/1.1\r\nHost: c.example\r\n\r\n").as_deref(),
            Some("b.example")
        );
        assert_eq!(
            domain("CONNECT d.example:443 HTTP/1.1\r\n\r\n").as_deref(),
            Some("d.example")
        );
    }

    #[test]
    fn a_request_cut_in_the_headers_needs_more() {
        assert_eq!(
            run("GET / HTTP/1.1\r\nHost: a.example\r\n"),
            Err(Error::NeedMoreData)
        );
        assert_eq!(
            run("GET / HTTP/1.1\r\nHost: a.exam"),
            Err(Error::NeedMoreData)
        );
    }

    #[test]
    fn what_go_rejects() {
        // Cut inside the request line or a header name: Go reads the partial line and fails.
        assert!(matches!(run("GET / HT"), Err(Error::Invalid(_))));
        assert!(matches!(
            run("GET / HTTP/1.1\r\nHos"),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            run("GET / HTTP/1.1\r\nHost: a\r\n\r"),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            run("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(run("\x16\x03\x01"), Err(Error::Invalid(_))));
    }
}
