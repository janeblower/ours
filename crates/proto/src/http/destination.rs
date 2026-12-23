//! Where a request wants the connection to go, as `transport/http/header.go` and sing's
//! `protocol/http` read it.

use ours_api::Destination;
use ours_wire::addr::text;

use crate::http::head::Request;

/// The port a `CONNECT` takes when the authority names none, as both the reference inbound
/// (`connectDestination`) and its client default to 443.
const CONNECT_DEFAULT_PORT: u16 = 443;

/// The port a forward request takes when its URI names none.
const FORWARD_DEFAULT_PORT: u16 = 80;

/// An authority split into what a destination needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authority {
    pub host: String,
    pub port: u16,
}

impl Authority {
    /// Splits `host`, `host:port`, `[v6]` or `[v6]:port`. A trailing dot is kept: it is part of
    /// the domain the client asked for, and sing-box dials what the client names.
    pub fn parse(text: &str, default_port: u16) -> Result<Authority, String> {
        if text.is_empty() {
            return Err("empty authority".to_string());
        }
        let (host, port) = text::split(text).map_err(|error| match error {
            text::Error::Unclosed => format!("missing ']' in authority {text:?}"),
            text::Error::AfterBracket => format!("invalid authority {text:?}"),
            text::Error::TooManyColons => format!("too many colons in authority {text:?}"),
            text::Error::InvalidHost => format!("invalid host in authority {text:?}"),
        })?;
        if host.is_empty() {
            return Err(format!("invalid authority {text:?}: no host"));
        }
        let port = match port {
            Some(port) => {
                text::port(port).ok_or_else(|| format!("invalid port in authority {text:?}"))?
            }
            None => default_port,
        };
        Ok(Authority {
            host: host.to_string(),
            port,
        })
    }

    /// The destination, an address when the host is one.
    pub fn destination(&self) -> Destination {
        Destination::from_host(&self.host, self.port)
    }
}

/// Where a `CONNECT` goes: the authority in the target, else `Host`, as `connectDestination` in
/// sing-box reads it, with 443 when neither names a port.
pub fn connect_destination(request: &Request) -> Result<Destination, String> {
    let authority = target_authority(&request.target)
        .filter(|target| target.contains(':'))
        .unwrap_or(&request.host);
    Ok(Authority::parse(authority, CONNECT_DEFAULT_PORT)?.destination())
}

/// Where a forward request goes: `http` and `ws` URIs only, as `forwardDestination` reads them.
pub fn forward_destination(request: &Request) -> Result<Destination, String> {
    let (scheme, rest) = request
        .target
        .split_once("://")
        .ok_or_else(|| format!("invalid forward target: {:?}", request.target))?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "ws") {
        return Err(format!("invalid forward target: {:?}", request.target));
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() {
        return Err(format!("invalid forward target: {:?}", request.target));
    }
    Ok(Authority::parse(authority, FORWARD_DEFAULT_PORT)?.destination())
}

/// The authority part of a request target that has one: the `host[:port]` of an absolute URI,
/// else `CONNECT`'s authority form. `None` when the target is a path, which leaves `Host` to
/// name the destination.
fn target_authority(target: &str) -> Option<&str> {
    if let Some(rest) = target.split_once("://").map(|(_, rest)| rest) {
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        return Some(&rest[..end]);
    }
    // `CONNECT`'s authority form: everything up to the first slash. Without a port there, the
    // port belongs to `Host`, which `connect_destination` falls back to for the whole authority
    // when this one names none.
    let authority = target.split('/').next().unwrap_or_default();
    (!authority.is_empty() && !authority.starts_with('?') && authority.contains(':'))
        .then_some(authority)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(dead_code, reason = "only the text vectors are read here")]
    mod harness {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../libs/wire/tests/vectors/harness.rs"
        ));
    }

    fn shown(result: Result<Destination, String>) -> String {
        match result {
            Ok(Destination::Socket(socket)) => format!("socket {socket}"),
            Ok(Destination::Domain(name, port)) => format!("domain {name:?} {port}"),
            Err(error) => format!("error {error}"),
        }
    }

    #[test]
    fn text_addresses_are_pinned() {
        harness::check_text(
            "text-http.txt",
            &|input| match harness::words(input).as_slice() {
                ["parse", text] => shown(
                    Authority::parse(text, CONNECT_DEFAULT_PORT)
                        .map(|authority| authority.destination()),
                ),
                _ => panic!("unknown vector: {input}"),
            },
        );
    }

    #[test]
    fn authorities_split() {
        assert_eq!(
            Authority::parse("example.com:443", 1).unwrap(),
            Authority {
                host: "example.com".into(),
                port: 443
            }
        );
        assert_eq!(
            Authority::parse("example.com", 80).unwrap(),
            Authority {
                host: "example.com".into(),
                port: 80
            }
        );
        assert_eq!(
            Authority::parse("[2001:db8::1]:8080", 1).unwrap(),
            Authority {
                host: "2001:db8::1".into(),
                port: 8080
            }
        );
        assert_eq!(
            Authority::parse("[2001:db8::1]", 1).unwrap(),
            Authority {
                host: "2001:db8::1".into(),
                port: 1
            }
        );
    }

    #[test]
    fn malformed_authorities_are_refused() {
        for text in [
            "",
            ":443",
            "example.com:",
            "example.com:x",
            "example.com:99999",
            "[::1",
            "[::1]x",
        ] {
            assert!(Authority::parse(text, 1).is_err(), "{text:?}");
        }
    }

    /// Out of brackets, a host with a colon must be an IPv6 address, as `net.SplitHostPort`
    /// refuses the rest.
    #[test]
    fn a_colon_in_the_host_is_an_address_or_refused() {
        for text in ["2001:db8::1", "a:1:2"] {
            assert_eq!(
                Authority::parse(text, 1).unwrap_err(),
                format!("too many colons in authority {text:?}")
            );
        }
        assert_eq!(
            Authority::parse("::ffff:192.0.2.7:80", 1)
                .unwrap()
                .destination(),
            Destination::Socket("[::ffff:192.0.2.7]:80".parse().unwrap())
        );
    }

    #[test]
    fn a_host_that_is_an_address_becomes_one() {
        assert_eq!(
            Authority::parse("127.0.0.1:1", 1).unwrap().destination(),
            Destination::Socket("127.0.0.1:1".parse().unwrap())
        );
        assert_eq!(
            Authority::parse("example.com:1", 1).unwrap().destination(),
            Destination::Domain("example.com".into(), 1)
        );
    }

    fn request(target: &str, host: &str) -> Request {
        Request {
            method: "CONNECT".into(),
            target: target.into(),
            major: 1,
            minor: 1,
            headers: Vec::new(),
            host: host.into(),
        }
    }

    #[test]
    fn connect_takes_its_authority_from_the_target_else_the_host() {
        // The target names host and port: `Host` is not looked at.
        assert_eq!(
            connect_destination(&request("example.com:8443", "other.example:9")).unwrap(),
            Destination::Domain("example.com".into(), 8443)
        );
        // A target with no port falls back to `Host`, port and all.
        assert_eq!(
            connect_destination(&request("example.com", "example.com:9")).unwrap(),
            Destination::Domain("example.com".into(), 9)
        );
        // No port in `Host` either: the target's authority is taken, with 443.
        assert_eq!(
            connect_destination(&request("example.com", "example.com")).unwrap(),
            Destination::Domain("example.com".into(), 443)
        );
    }

    #[test]
    fn a_target_that_is_a_path_has_no_authority() {
        assert_eq!(
            connect_destination(&request("/tunnel", "example.com:1")).unwrap(),
            Destination::Domain("example.com".into(), 1)
        );
    }

    #[test]
    fn connect_refuses_an_empty_authority() {
        assert!(connect_destination(&request("", "")).is_err());
    }

    #[test]
    fn forwards_take_http_and_ws_only() {
        assert_eq!(
            forward_destination(&request("http://example.com/a?b", "")).unwrap(),
            Destination::Domain("example.com".into(), 80)
        );
        assert_eq!(
            forward_destination(&request("ws://example.com:9/a", "")).unwrap(),
            Destination::Domain("example.com".into(), 9)
        );
        assert!(forward_destination(&request("https://example.com/", "")).is_err());
        assert!(forward_destination(&request("example.com/a", "")).is_err());
        assert!(forward_destination(&request("/a", "")).is_err());
    }

    #[test]
    fn an_ipv6_forward_uri_splits() {
        assert_eq!(
            forward_destination(&request("http://[::1]:8080/x", "")).unwrap(),
            Destination::Socket("[::1]:8080".parse().unwrap())
        );
    }
}
