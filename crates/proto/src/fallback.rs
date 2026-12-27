//! Fallbacks: where a TLS inbound sends a connection that does not speak its protocol, so the
//! port answers a prober as the site it stands in front of. The rules and their matching are
//! Xray's `fallbacks` (`proxy/vless/inbound`): by the server name the client asked for, the ALPN
//! TLS negotiated and the path of an HTTP/1 request, each falling back to the rule that leaves it
//! unset; sing-box's trojan `fallback` and `fallback_for_alpn` are rules of the same kind.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use ours_codec::Options;
use ours_json::{Member, Node, Value};

use ours_api::session::Destination;
use ours_config::options::ServerOptions;

/// One rule: `server` takes the connections whose name, ALPN and path match the rule's, empty
/// matching any.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct FallbackOptions {
    #[config(flatten)]
    pub server: ServerOptions,
    /// A part of the server name the client asked for (SNI); the longest such part wins.
    pub name: String,
    pub alpn: String,
    /// The path of an HTTP/1 request, `/` and on.
    pub path: String,
    /// The PROXY protocol version written to `server` first: 0 none, 1 or 2.
    pub xver: u8,
}

/// Where a connection falls back to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub destination: Destination,
    pub xver: u8,
}

type ByPath = HashMap<String, Target>;
type ByAlpn = HashMap<String, ByPath>;

/// The rules by name, ALPN and path, with each level filled from the rules that leave it unset,
/// as Xray fills its maps when the inbound is built.
#[derive(Debug, Default)]
pub struct Fallbacks {
    rules: HashMap<String, ByAlpn>,
}

impl Fallbacks {
    /// The rules of `options`; none when it has none. A later rule with the same name, ALPN and
    /// path replaces an earlier one.
    pub fn new(options: &[FallbackOptions]) -> Result<Option<Fallbacks>, String> {
        if options.is_empty() {
            return Ok(None);
        }
        let mut rules: HashMap<String, ByAlpn> = HashMap::new();
        for (index, rule) in options.iter().enumerate() {
            let target = target(rule).map_err(|error| format!("fallbacks[{index}]: {error}"))?;
            rules
                .entry(rule.name.to_lowercase())
                .or_default()
                .entry(rule.alpn.to_lowercase())
                .or_default()
                .insert(rule.path.clone(), target);
        }
        if let Some(default) = rules.get("").cloned() {
            for (name, by_alpn) in rules.iter_mut() {
                if !name.is_empty() {
                    for alpn in default.keys() {
                        by_alpn.entry(alpn.clone()).or_default();
                    }
                }
            }
        }
        for by_alpn in rules.values_mut() {
            if let Some(any_alpn) = by_alpn.get("").cloned() {
                for (alpn, by_path) in by_alpn.iter_mut() {
                    if !alpn.is_empty() {
                        for (path, target) in &any_alpn {
                            by_path
                                .entry(path.clone())
                                .or_insert_with(|| target.clone());
                        }
                    }
                }
            }
        }
        if let Some(default) = rules.get("").cloned() {
            for (name, by_alpn) in rules.iter_mut() {
                if !name.is_empty() {
                    for (alpn, by_path) in &default {
                        let own = by_alpn.entry(alpn.clone()).or_default();
                        for (path, target) in by_path {
                            own.entry(path.clone()).or_insert_with(|| target.clone());
                        }
                    }
                }
            }
        }
        Ok(Some(Fallbacks { rules }))
    }

    /// The rule for a connection to `server_name` that negotiated `alpn` and sent `first`; none
    /// when no rule is left to take it, which closes the connection.
    pub fn select(&self, server_name: &str, alpn: &str, first: &[u8]) -> Option<&Target> {
        let mut name = server_name.to_lowercase();
        if (self.rules.len() > 1 || !self.rules.contains_key(""))
            && !name.is_empty()
            && !self.rules.contains_key(&name)
        {
            name = self
                .rules
                .keys()
                .filter(|rule| !rule.is_empty() && name.contains(rule.as_str()))
                .max_by_key(|rule| rule.len())
                .cloned()
                .unwrap_or_default();
        }
        let by_alpn = self.rules.get(&name).or_else(|| self.rules.get(""))?;
        let alpn = alpn.to_lowercase();
        let by_path = by_alpn.get(&alpn).or_else(|| by_alpn.get(""))?;
        let path = match by_path.len() > 1 || !by_path.contains_key("") {
            true => request_path(first)
                .filter(|path| by_path.contains_key(*path))
                .unwrap_or(""),
            false => "",
        };
        by_path.get(path)
    }
}

fn target(rule: &FallbackOptions) -> Result<Target, String> {
    if !rule.path.is_empty() && !rule.path.starts_with('/') {
        return Err("path: empty or starting with `/`".to_string());
    }
    if rule.xver > 2 {
        return Err("xver: 0, 1 or 2".to_string());
    }
    let ServerOptions {
        server,
        server_port,
    } = &rule.server;
    if server.is_empty() || *server_port == 0 {
        return Err("server: `host:port`".to_string());
    }
    let destination = match server.parse::<IpAddr>() {
        Ok(ip) => Destination::Socket(SocketAddr::new(ip, *server_port)),
        Err(_) => Destination::Domain(server.as_str().into(), *server_port),
    };
    Ok(Target {
        destination,
        xver: rule.xver,
    })
}

/// The path of the HTTP/1 request `first` starts with, as Xray finds it: a `/` after the method
/// and a space within the first nine bytes, up to `?` or a space within the first 64 bytes. An
/// HTTP/2 preface (`PRI *`) has none.
pub fn request_path(first: &[u8]) -> Option<&str> {
    if first.len() < 18 || first[4] == b'*' {
        return None;
    }
    let start = (4..=8).find(|&at| first[at] == b'/' && first[at - 1] == b' ')?;
    let end = (start + 1..first.len().min(64))
        .take_while(|&at| first[at] != b'\r' && first[at] != b'\n')
        .find(|&at| first[at] == b'?' || first[at] == b' ')?;
    std::str::from_utf8(&first[start..end]).ok()
}

/// The PROXY protocol header of `version` for a connection from `source` to `local`, as Xray
/// writes it; empty for version 0.
pub fn proxy_header(version: u8, source: SocketAddr, local: SocketAddr) -> Vec<u8> {
    let (source, local) = (unmapped(source), unmapped(local));
    let v6 = source.is_ipv6() || local.is_ipv6();
    let (source_ip, local_ip) = match v6 {
        true => (to_v6(source.ip()), to_v6(local.ip())),
        false => (source.ip(), local.ip()),
    };
    match version {
        1 => format!(
            "PROXY {} {source_ip} {local_ip} {} {}\r\n",
            if v6 { "TCP6" } else { "TCP4" },
            source.port(),
            local.port()
        )
        .into_bytes(),
        2 => {
            let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
            match (source_ip, local_ip) {
                (IpAddr::V4(from), IpAddr::V4(to)) => {
                    header.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
                    header.extend_from_slice(&from.octets());
                    header.extend_from_slice(&to.octets());
                }
                (from, to) => {
                    header.extend_from_slice(&[0x21, 0x21, 0x00, 0x24]);
                    header.extend_from_slice(&octets6(from));
                    header.extend_from_slice(&octets6(to));
                }
            }
            header.extend_from_slice(&source.port().to_be_bytes());
            header.extend_from_slice(&local.port().to_be_bytes());
            header
        }
        _ => Vec::new(),
    }
}

fn unmapped(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(address, |v4| SocketAddr::new(v4.into(), address.port())),
        IpAddr::V4(_) => address,
    }
}

fn octets6(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn to_v6(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
        v6 => v6,
    }
}

/// `fallbacks` as the native configuration writes it: each rule's `server` a `host:port`, or a
/// port alone for one on this host, as Xray's `dest` takes it.
pub fn native(members: &mut [Member]) -> ours_codec::Result<()> {
    let Some(fallbacks) = members.iter_mut().find(|member| member.key == "fallbacks") else {
        return Ok(());
    };
    let Value::Array(rules) = &mut fallbacks.value.value else {
        return Err(ours_config::error(
            fallbacks.value.span,
            "fallbacks: expected a list",
        ));
    };
    for (index, rule) in rules.iter_mut().enumerate() {
        let what = format!("fallbacks[{index}]");
        let mut fields = ours_config::members(rule, &what)?;
        if let Some(server) = fields.iter_mut().find(|field| field.key == "server")
            && let Value::Number(port) = &server.value.value
        {
            server.value = Node {
                value: Value::String(format!("127.0.0.1:{}", port.as_str())),
                span: server.value.span,
            };
        }
        ours_config::split_address(&mut fields, "server", "server_port", true)?;
        *rule = Node {
            value: Value::Object(fields),
            span: rule.span,
        };
    }
    Ok(())
}

/// The native schema of a `fallbacks` list.
pub fn schema() -> Value {
    use ours_config::schema::{any, list_of, object, string};
    list_of(object(&[
        ("server", any()),
        ("name", string()),
        ("alpn", string()),
        ("path", string()),
        ("xver", any()),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, alpn: &str, path: &str, server: &str) -> FallbackOptions {
        FallbackOptions {
            server: ServerOptions {
                server: server.to_string(),
                server_port: 80,
            },
            name: name.to_string(),
            alpn: alpn.to_string(),
            path: path.to_string(),
            xver: 0,
        }
    }

    fn chosen<'a>(
        fallbacks: &'a Fallbacks,
        name: &str,
        alpn: &str,
        first: &[u8],
    ) -> Option<&'a str> {
        fallbacks
            .select(name, alpn, first)
            .map(|target| match &target.destination {
                Destination::Domain(host, _) => host.as_ref(),
                Destination::Socket(_) => "ip",
            })
    }

    #[test]
    fn rules_fall_back_level_by_level_as_xray_fills_them() {
        let fallbacks = Fallbacks::new(&[
            rule("", "", "", "default"),
            rule("", "h2", "", "h2"),
            rule("", "", "/ws", "ws"),
            rule("b.example.com", "", "", "b"),
        ])
        .unwrap()
        .unwrap();
        let get = b"GET /ws?ed=2048 HTTP/1.1\r\nHost: a\r\n\r\n";
        let other = b"GET /index.html HTTP/1.1\r\nHost: a\r\n\r\n";
        let cases: &[(&str, &str, &[u8], &str)] = &[
            ("a.example.com", "", other, "default"),
            ("a.example.com", "http/1.1", get, "ws"),
            (
                "a.example.com",
                "h2",
                b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
                "h2",
            ),
            ("www.b.example.com", "", other, "b"),
            ("b.example.com", "", get, "ws"),
            // The name's own rule comes before the ALPN rule that names no server.
            ("b.example.com", "h2", other, "b"),
            ("", "", b"short", "default"),
        ];
        for (name, alpn, first, want) in cases {
            assert_eq!(
                chosen(&fallbacks, name, alpn, first),
                Some(*want),
                "name {name:?}, alpn {alpn:?}, first {:?}",
                String::from_utf8_lossy(first)
            );
        }
    }

    #[test]
    fn without_a_rule_for_every_connection_some_are_closed() {
        let fallbacks = Fallbacks::new(&[rule("", "h2", "", "h2")])
            .unwrap()
            .unwrap();
        assert_eq!(chosen(&fallbacks, "", "h2", b""), Some("h2"));
        assert_eq!(chosen(&fallbacks, "", "http/1.1", b""), None);
    }

    #[test]
    fn rules_are_checked() {
        let both = FallbackOptions {
            xver: 2,
            ..rule("", "", "/", "192.0.2.1")
        };
        let fallbacks = Fallbacks::new(&[both]).unwrap().unwrap();
        assert_eq!(
            fallbacks.select("", "", b"GET / HTTP/1.1\r\n\r\n"),
            Some(&Target {
                destination: Destination::Socket("192.0.2.1:80".parse().unwrap()),
                xver: 2
            })
        );
        assert_eq!(Fallbacks::new(&[]).unwrap().map(|_| ()), None);
        assert_eq!(
            Fallbacks::new(&[rule("", "", "ws", "a")]).unwrap_err(),
            "fallbacks[0]: path: empty or starting with `/`"
        );
        assert_eq!(
            Fallbacks::new(&[FallbackOptions {
                xver: 3,
                ..rule("", "", "", "a")
            }])
            .unwrap_err(),
            "fallbacks[0]: xver: 0, 1 or 2"
        );
        assert_eq!(
            Fallbacks::new(&[rule("", "", "", "")]).unwrap_err(),
            "fallbacks[0]: server: `host:port`"
        );
    }

    #[test]
    fn the_path_is_found_as_xray_finds_it() {
        assert_eq!(request_path(b"GET /a/b?c HTTP/1.1\r\n\r\n"), Some("/a/b"));
        assert_eq!(request_path(b"OPTIONS /x HTTP/1.1\r\n\r\n"), Some("/x"));
        assert_eq!(request_path(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), None);
        assert_eq!(request_path(b"GET /"), None);
        // The method takes eight bytes at most, and the path ends within the first 64.
        assert_eq!(request_path(b"PROPFIND / HTTP/1.1\r\n\r\n"), None);
        assert_eq!(request_path(b"GET / HTTP/1.1\r\n\r\n"), Some("/"));
        assert_eq!(request_path(b"GET / HTTP/1.1\r\n\r"), None, "17 bytes");
        for (length, found) in [(59, true), (60, false)] {
            let path = format!("/{}", "a".repeat(length - 1));
            let request = format!("GET {path} HTTP/1.1\r\n\r\n");
            let expected = found.then_some(&*path);
            assert_eq!(request_path(request.as_bytes()), expected, "{length}");
        }
        for request in ["GET /a\r\nHost: a b\r\n\r\n", "GET /a\nHost: a b\r\n\r\n"] {
            assert_eq!(request_path(request.as_bytes()), None, "{request:?}");
        }
    }

    #[test]
    fn proxy_headers_are_xrays() {
        let (source, local) = (
            "192.0.2.1:5000".parse().unwrap(),
            "198.51.100.2:443".parse().unwrap(),
        );
        assert_eq!(proxy_header(0, source, local), b"");
        assert_eq!(
            proxy_header(1, source, local),
            b"PROXY TCP4 192.0.2.1 198.51.100.2 5000 443\r\n"
        );
        let v2 = proxy_header(2, source, local);
        assert_eq!(&v2[..16], b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c");
        assert_eq!(
            &v2[16..],
            &[192, 0, 2, 1, 198, 51, 100, 2, 0x13, 0x88, 0x01, 0xbb]
        );
        let mapped = "[::ffff:192.0.2.1]:5000".parse().unwrap();
        assert_eq!(
            proxy_header(1, mapped, local),
            b"PROXY TCP4 192.0.2.1 198.51.100.2 5000 443\r\n"
        );
        let v6 = "[2001:db8::1]:5000".parse().unwrap();
        assert_eq!(
            proxy_header(1, v6, "[2001:db8::2]:443".parse().unwrap()),
            b"PROXY TCP6 2001:db8::1 2001:db8::2 5000 443\r\n"
        );
        let (prefix, zeroes) = ([0x20, 1, 0xd, 0xb8], [0; 11]);
        assert_eq!(
            proxy_header(2, v6, "[2001:db8::2]:443".parse().unwrap()),
            [
                &b"\r\n\r\n\0\r\nQUIT\n\x21\x21\x00\x24"[..],
                &prefix,
                &zeroes,
                &[1],
                &prefix,
                &zeroes,
                &[2, 0x13, 0x88, 0x01, 0xbb],
            ]
            .concat()
        );
        assert_eq!(
            proxy_header(1, source, "[2001:db8::2]:443".parse().unwrap()),
            b"PROXY TCP6 ::ffff:192.0.2.1 2001:db8::2 5000 443\r\n",
            "both of one family"
        );
    }
}
