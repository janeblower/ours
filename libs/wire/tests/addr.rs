//! The address vectors each implementation pinned before it moved here, read back by the
//! variant that keeps its behaviour.

#[path = "vectors/harness.rs"]
mod harness;

use harness::{Decoded, Host, Target};
use ours_wire::addr::{self, Address, Error, Variant};

fn decoded(result: Result<Option<(Address<'_>, usize)>, Error>) -> Decoded {
    optional(result.map(|found| found.map(|(address, used)| (Some(address), used))))
}

fn optional(result: Result<Option<(Option<Address<'_>>, usize)>, Error>) -> Decoded {
    match result {
        Ok(Some((Some(address), used))) => Decoded::Done(target(&address), used),
        Ok(Some((None, used))) => Decoded::Done(
            Target {
                host: Host::None,
                port: 0,
            },
            used,
        ),
        Ok(None) => Decoded::Incomplete,
        Err(error) => Decoded::Invalid(class(error)),
    }
}

fn class(error: Error) -> &'static str {
    match error {
        Error::UnknownType(_) => "unknown",
        Error::EmptyDomain => "empty",
        Error::DomainNotUtf8 => "utf8",
        Error::DomainTooLong => "too-long",
    }
}

fn target(address: &Address<'_>) -> Target {
    let host = match address.host {
        addr::Host::Ip(ip) => Host::Ip(ip),
        addr::Host::Domain(name) => Host::Domain(name.as_bytes().to_vec()),
    };
    Target {
        host,
        port: address.port,
    }
}

fn check(file: &str, variant: Variant) {
    harness::check(
        file,
        Some(&|data| {
            let found = variant.read_optional(data);
            if let Ok(Some((_, used))) = found {
                assert_eq!(variant.size(data), Ok(Some(used)), "{file}: size");
            }
            optional(found)
        }),
        Some(&|target| {
            let host = match &target.host {
                Host::Ip(ip) => addr::Host::Ip(*ip),
                Host::Domain(name) => addr::Host::Domain(std::str::from_utf8(name).unwrap()),
                Host::None => {
                    let mut out = Vec::new();
                    variant.write_optional(None, &mut out).unwrap();
                    assert_eq!(out.len(), variant.written_len_optional(None), "{file}");
                    return Ok(out);
                }
            };
            let address = Address {
                host,
                port: target.port,
            };
            let mut out = Vec::new();
            match variant.write(&address, &mut out) {
                Ok(()) => {
                    assert_eq!(out.len(), variant.written_len(&address), "{file}");
                    Ok(out)
                }
                Err(error) => {
                    assert!(out.is_empty(), "{file}: a refused address wrote nothing");
                    Err(class(error))
                }
            }
        }),
    );
}

#[test]
fn uot_anytls_and_sing_mux_packets() {
    check("socksaddr.txt", Variant::SING);
}

#[test]
fn trojan() {
    check("trojan.txt", Variant::SING);
}

#[test]
fn socks5() {
    check("socks.txt", Variant::SOCKS5);
}

#[test]
fn shadowsocks() {
    check("shadowsocks.txt", Variant::SHADOWSOCKS);
}

#[test]
fn sing_mux_streams() {
    check("mux.txt", Variant::SING_MUX);
}

#[test]
fn vless() {
    check("vless.txt", Variant::VMESS);
}

#[test]
fn mux_cool() {
    check("cool.txt", Variant::VMESS);
}

#[test]
fn tuic() {
    check("tuic.txt", Variant::TUIC);
}

/// A stream reader takes two bytes, learns the size, then takes the rest.
#[test]
fn a_stream_reads_the_size_from_two_bytes() {
    harness::check(
        "socksaddr-stream.txt",
        Some(&|data| {
            let [kind, second, ..] = *data else {
                return Decoded::Incomplete;
            };
            let size = match Variant::SING.size(&[kind, second]) {
                Ok(size) => size.expect("two bytes tell the size"),
                Err(error) => return Decoded::Invalid(class(error)),
            };
            match data.get(..size) {
                Some(address) => decoded(Variant::SING.read(address)),
                None => Decoded::Incomplete,
            }
        }),
        None,
    );
}

/// sing reads such a domain as the address (`M.ParseSocksaddrHostPort`), and rules on addresses
/// have to see it.
#[test]
fn a_domain_spelling_an_address_reads_as_the_address() {
    let cases = [
        ("192.0.2.1", "192.0.2.1"),
        ("2001:db8::1", "2001:db8::1"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("::ffff:192.0.2.7", "::ffff:192.0.2.7"),
    ];
    for variant in [
        Variant::SING,
        Variant::SOCKS5,
        Variant::SHADOWSOCKS,
        Variant::SING_MUX,
    ] {
        for (name, ip) in cases {
            let mut data = vec![addr::DOMAIN, name.len() as u8];
            data.extend_from_slice(name.as_bytes());
            data.extend_from_slice(&80u16.to_be_bytes());
            let (address, _) = variant.read(&data).unwrap().unwrap();
            assert_eq!(
                address.host,
                addr::Host::Ip(ip.parse().unwrap()),
                "{variant:?} reading {name}"
            );
        }
        let mut data = vec![addr::DOMAIN, 3];
        data.extend_from_slice(b"[a]\x00\x50");
        let (address, _) = variant.read(&data).unwrap().unwrap();
        assert_eq!(address.host, addr::Host::Domain("[a]"), "{variant:?}");
    }
}

/// sing-quic reads such a domain as the IPv6 address it spells, as every other protocol does.
#[test]
fn tuic_reads_a_domain_spelling_a_mapped_address_as_ipv6() {
    let name = "::ffff:192.0.2.7";
    let mut data = vec![0x00, name.len() as u8];
    data.extend_from_slice(name.as_bytes());
    data.extend_from_slice(&80u16.to_be_bytes());
    let (address, _) = Variant::TUIC.read(&data).unwrap().unwrap();
    assert_eq!(address.host, addr::Host::Ip(name.parse().unwrap()));
}
