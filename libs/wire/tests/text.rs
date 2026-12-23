//! The text addresses each implementation pinned before it moved here, read back by the variant
//! and split that keep its behaviour, and worded as its caller words a refusal.

#[allow(dead_code, reason = "only the text vectors are read here")]
use crate::harness;

use std::net::SocketAddr;

use ours_wire::addr::text;
use ours_wire::addr::{Address, Host};

fn shown(result: Result<Address<'_>, String>) -> String {
    match result {
        Ok(Address {
            host: Host::Ip(ip),
            port,
        }) => format!("socket {}", SocketAddr::new(ip, port)),
        Ok(Address {
            host: Host::Domain(name),
            port,
        }) => format!("domain {name:?} {port}"),
        Err(error) => format!("error {error}"),
    }
}

fn written<'a>(words: &[&'a str]) -> Address<'a> {
    match words {
        ["socket", socket] => {
            let socket: SocketAddr = socket.parse().unwrap();
            Address {
                host: Host::Ip(socket.ip()),
                port: socket.port(),
            }
        }
        ["domain", name, port] => Address {
            host: Host::Domain(name),
            port: port.parse().unwrap(),
        },
        _ => panic!("not an address: {words:?}"),
    }
}

fn host<'a>(host: &'a str, port: &str) -> Address<'a> {
    Address {
        host: text::host(host),
        port: port.parse().unwrap(),
    }
}

#[test]
fn hysteria() {
    harness::check_text(
        "text-hysteria.txt",
        &|input| match harness::words(input).as_slice() {
            ["host", name, port] => shown(match host(name, port) {
                Address {
                    host: Host::Domain(name),
                    ..
                } if name.len() > 255 => Err("fqdn too long".into()),
                address => Ok(address),
            }),
            ["write", rest @ ..] => {
                let address = written(rest);
                format!("{:?} {}", address.host.to_string(), address.port)
            }
            _ => panic!("unknown vector: {input}"),
        },
    );
}

#[test]
fn hysteria2() {
    harness::check_text(
        "text-hysteria2.txt",
        &|input| match harness::words(input).as_slice() {
            ["parse", text] => shown((|| {
                let (name, port) = text::split(text).map_err(|_| "bad address")?;
                let port = port.ok_or("address without a port")?;
                let port = text::port(port).ok_or("bad port")?;
                match text::host(name) {
                    Host::Domain(name) if name.is_empty() || name.len() > 255 => {
                        Err("bad domain".into())
                    }
                    host => Ok(Address { host, port }),
                }
            })()),
            ["write", rest @ ..] => format!("{:?}", written(rest).to_string()),
            _ => panic!("unknown vector: {input}"),
        },
    );
}

#[test]
fn http_connect() {
    harness::check_text(
        "text-http.txt",
        &|input| match harness::words(input).as_slice() {
            ["parse", text] => shown((|| {
                if text.is_empty() {
                    return Err("empty authority".to_string());
                }
                let (name, port) = text::split(text).map_err(|error| match error {
                    text::Error::Unclosed => format!("missing ']' in authority {text:?}"),
                    text::Error::AfterBracket => format!("invalid authority {text:?}"),
                    text::Error::TooManyColons => format!("too many colons in authority {text:?}"),
                    text::Error::InvalidHost => format!("invalid host in authority {text:?}"),
                })?;
                if name.is_empty() {
                    return Err(format!("invalid authority {text:?}: no host"));
                }
                let port = match port {
                    Some(port) => text::port(port)
                        .ok_or_else(|| format!("invalid port in authority {text:?}"))?,
                    None => 443,
                };
                Ok(Address {
                    host: text::host(name),
                    port,
                })
            })()),
            _ => panic!("unknown vector: {input}"),
        },
    );
}

#[test]
fn http_client() {
    harness::check_text(
        "text-http-client.txt",
        &|input| match harness::words(input).as_slice() {
            ["host", name, port] => shown(Ok(host(name, port))),
            _ => panic!("unknown vector: {input}"),
        },
    );
}

#[test]
fn socks4a() {
    harness::check_text(
        "text-socks4a.txt",
        &|input| match harness::words(input).as_slice() {
            ["host", name, port] => shown(Ok(host(name, port))),
            _ => panic!("unknown vector: {input}"),
        },
    );
}

/// A host that spells an address reads as the address whatever brackets it stands in, and a
/// domain keeps its brackets, as sing's `M.ParseSocksaddrHostPort` reads them.
#[test]
fn an_address_comes_out_of_its_brackets() {
    assert_eq!(
        text::host("[2001:db8::1]"),
        Host::Ip("2001:db8::1".parse().unwrap())
    );
    assert_eq!(text::host("[a]"), Host::Domain("[a]"));
}

/// `M.ParseSocksaddrHostPort` leaves a mapped address IPv6, in text as in a binary layout's domain.
#[test]
fn a_mapped_address_stays_ipv6() {
    for host in ["::ffff:192.0.2.7", "[::ffff:192.0.2.7]"] {
        assert_eq!(
            text::host(host),
            Host::Ip("::ffff:192.0.2.7".parse().unwrap()),
            "{host}"
        );
    }
}

/// Found by fuzzing Hysteria 2: `[[2+\0]:80` read as a name whose written form does not read.
#[test]
fn a_host_no_name_can_be_is_refused() {
    for byte in (0..=b' ').chain([0x7f, b'[', b']']) {
        let byte = char::from(byte);
        for text in [format!("a{byte}b:80"), format!("a{byte}b")] {
            assert!(text::split(&text).is_err(), "{text:?}");
        }
        let text = format!("[a{byte}b]:80");
        assert!(text::split(&text).is_err(), "{text:?}");
    }
    for name in ["_srv._tcp.example", "a*b", "пример.рф", "fe80::1%eth0"] {
        let text = format!("[{name}]:80");
        assert_eq!(text::split(&text), Ok((name, Some("80"))));
    }
}
