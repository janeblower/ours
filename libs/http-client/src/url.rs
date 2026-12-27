//! `http` and `https` URLs, split into what a request needs: the scheme, the host and port to
//! reach, and the path and query to ask for.

use std::fmt;

use ours_wire::addr::text;

/// An `http` or `https` URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    /// The scheme is `https`.
    pub https: bool,
    /// The host, without the brackets of an IPv6 address.
    pub host: String,
    pub port: u16,
    /// The path and the query.
    pub target: String,
}

impl Url {
    pub fn parse(text: &str) -> Result<Url, String> {
        let (scheme, rest) = text.split_once("://").ok_or("missing protocol scheme")?;
        let https = match scheme.to_ascii_lowercase().as_str() {
            "http" => false,
            "https" => true,
            other => return Err(format!("unsupported protocol scheme \"{other}\"")),
        };
        let rest = rest.split_once('#').map_or(rest, |(rest, _)| rest);
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(end);
        if authority.contains('@') {
            return Err("credentials in URLs are not supported".to_string());
        }
        let (host, port) = text::split(authority).map_err(|error| match error {
            text::Error::Unclosed => "missing ']' in host".to_string(),
            error => format!("invalid host {authority:?}: {error}"),
        })?;
        if host.is_empty() {
            return Err("no Host in request URL".to_string());
        }
        let port = match port {
            Some(port) => {
                text::port(port).ok_or_else(|| format!("invalid port \":{port}\" after host"))?
            }
            None if https => 443,
            None => 80,
        };
        let target = match target {
            "" => "/".to_string(),
            query if query.starts_with('?') => format!("/{query}"),
            path => path.to_string(),
        };
        // A request line and a header are written by joining these pieces: a control character
        // would start a line of its own, as Go's `net/url` refuses for the same reason.
        for (piece, name) in [
            (scheme, "scheme"),
            (authority, "authority"),
            (target.as_str(), "request-target"),
        ] {
            if piece.bytes().any(|byte| byte < 0x21 || byte == 0x7f) {
                return Err(format!("invalid control character in {name}"));
            }
        }
        Ok(Url {
            https,
            host: host.to_string(),
            port,
            target,
        })
    }

    pub fn origin(&self) -> String {
        format!(
            "{}://{}",
            if self.https { "https" } else { "http" },
            self.authority()
        )
    }

    /// The host and port as the `Host` header has them: the port only when not the default.
    pub fn authority(&self) -> String {
        let host = self.bracketed_host();
        match (self.https, self.port) {
            (true, 443) | (false, 80) => host,
            (_, port) => format!("{host}:{port}"),
        }
    }

    /// The host and port as a dialer needs them, the port always present.
    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.bracketed_host(), self.port)
    }

    fn bracketed_host(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    /// Where a `Location` header sends a request for this URL (RFC 3986 §5.2).
    pub fn join(&self, location: &str) -> String {
        if location.is_empty() {
            return self.to_string();
        }
        // Absolute only with a scheme before the first `/`, `?` or `#` (RFC 3986 §3.1): a
        // relative path may carry a URL in its query.
        let scheme = location
            .split_once(':')
            .map(|(scheme, _)| scheme)
            .filter(|scheme| {
                scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
            });
        if scheme.is_some() {
            location.to_string()
        } else if let Some(rest) = location.strip_prefix("//") {
            format!("{}://{rest}", if self.https { "https" } else { "http" })
        } else if let Some(query) = location.strip_prefix('?') {
            format!("{}{}?{query}", self.origin(), self.path())
        } else if location.starts_with('/') {
            format!("{}{}", self.origin(), without_dot_segments(location))
        } else {
            let path = self.path();
            let directory = &path[..path.rfind('/').map_or(0, |slash| slash + 1)];
            let merged = format!("{directory}{location}");
            format!("{}{}", self.origin(), without_dot_segments(&merged))
        }
    }

    /// `target` without its query.
    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }
}

/// Resolves `.` and `..` in the path of `target`, which starts with `/`, and leaves its query and
/// fragment alone (RFC 3986 §5.2.4).
fn without_dot_segments(target: &str) -> String {
    let end = target.find(['?', '#']).unwrap_or(target.len());
    let (path, rest) = target.split_at(end);
    let mut kept = Vec::new();
    let mut segments = path.split('/').skip(1).peekable();
    while let Some(segment) = segments.next() {
        if segment == ".." {
            kept.pop();
        }
        if !matches!(segment, "." | "..") {
            kept.push(segment);
        } else if segments.peek().is_none() {
            kept.push("");
        }
    }
    format!("/{}{rest}", kept.join("/"))
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.origin(), self.target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_split_as_requests_need() {
        let url = Url::parse("https://example.com/geo/cn.srs?x=1#top").unwrap();
        assert!(url.https);
        assert_eq!(
            (url.host.as_str(), url.port, url.target.as_str()),
            ("example.com", 443, "/geo/cn.srs?x=1")
        );
        assert_eq!(url.authority(), "example.com");
        assert_eq!(url.endpoint(), "example.com:443");
        let url = Url::parse("http://[2001:db8::1]:8080").unwrap();
        assert_eq!(
            (url.host.as_str(), url.port, url.target.as_str()),
            ("2001:db8::1", 8080, "/")
        );
        assert_eq!(url.authority(), "[2001:db8::1]:8080");
        assert_eq!(url.endpoint(), "[2001:db8::1]:8080");
        assert_eq!(Url::parse("http://example.com?q").unwrap().target, "/?q");
        assert_eq!(Url::parse("http://example.com").unwrap().target, "/");
        assert!(Url::parse("ftp://example.com/").is_err());
        assert!(Url::parse("example.com/a").is_err());
        assert!(Url::parse("http://user@example.com/").is_err());
        assert!(Url::parse("http://example.com:x/").is_err());
    }

    #[test]
    fn redirects_resolve_against_the_request() {
        let url = Url::parse("https://example.com:8443/a/b.srs?q").unwrap();
        assert_eq!(url.join("http://other.example/c"), "http://other.example/c");
        assert_eq!(url.join("//cdn.example/c"), "https://cdn.example/c");
        assert_eq!(url.join("/c"), "https://example.com:8443/c");
        assert_eq!(url.join("c.srs"), "https://example.com:8443/a/c.srs");
    }

    /// The examples of RFC 3986 §5.4 that a request can be sent to.
    #[test]
    fn dot_segments_are_resolved() {
        let url = Url::parse("http://a/b/c/d;p?q").unwrap();
        for (location, target) in [
            ("./g", "/b/c/g"),
            ("g/", "/b/c/g/"),
            (".", "/b/c/"),
            ("..", "/b/"),
            ("../g", "/b/g"),
            ("../..", "/"),
            ("../../../g", "/g"),
            ("/./g", "/g"),
            ("/../g", "/g"),
            ("g.", "/b/c/g."),
            ("..g", "/b/c/..g"),
            ("./g/.", "/b/c/g/"),
            ("g/../h", "/b/c/h"),
            ("g?y/../x", "/b/c/g?y/../x"),
            ("g#s/../x", "/b/c/g#s/../x"),
            ("g//h", "/b/c/g//h"),
        ] {
            assert_eq!(
                url.join(location),
                format!("http://a{target}"),
                "{location}"
            );
        }
    }

    #[test]
    fn query_only_and_empty_references_keep_the_path() {
        let url = Url::parse("https://e.com/geo/cn.srs").unwrap();
        assert_eq!(url.join("?v=2"), "https://e.com/geo/cn.srs?v=2");
        assert_eq!(url.join(""), "https://e.com/geo/cn.srs");
    }

    #[test]
    fn a_url_in_the_query_of_a_relative_location_stays_relative() {
        let url = Url::parse("https://e.com/sub/list").unwrap();
        assert_eq!(
            url.join("/login?next=https://example.com/"),
            "https://e.com/login?next=https://example.com/"
        );
        assert_eq!(
            url.join("?u=http://x/"),
            "https://e.com/sub/list?u=http://x/"
        );
        assert_eq!(url.join("HTTP://other.com/a"), "HTTP://other.com/a");
    }

    #[test]
    fn a_colon_in_the_host_is_an_address_or_refused() {
        assert_eq!(
            Url::parse("http://2001:db8::1/").unwrap_err(),
            "invalid host \"2001:db8::1\": too many colons"
        );
        let url = Url::parse("http://::1:8080/").unwrap();
        assert_eq!((url.host.as_str(), url.port), ("::1", 8080));
    }

    /// A port is digits only, as Go's `net/url` takes it.
    #[test]
    fn a_signed_port_is_refused() {
        assert_eq!(
            Url::parse("http://example.com:+80/").unwrap_err(),
            "invalid port \":+80\" after host"
        );
    }

    #[test]
    fn control_characters_are_refused() {
        // A `Location` is server-supplied: these would otherwise become lines of the request.
        assert!(Url::parse("https://example.com/a HTTP/1.1\r\nX: y").is_err());
        assert!(Url::parse("https://example.com/a\r\nX: y").is_err());
        assert!(Url::parse("https://exa\nmple.com/a").is_err());
        assert!(Url::parse("http://example.com/\u{7f}").is_err());
        assert!(Url::parse("https://example.com/a\tb").is_err());
        assert!(
            Url::parse("https://example.com/a b").is_err(),
            "a space would split the request line"
        );
        assert!(Url::parse("https://example.com/a%20b").is_ok());
        assert!(Url::parse("https://example.com/a#fragment").is_ok());
    }
}
