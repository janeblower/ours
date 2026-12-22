//! The ClientHello of a preset, built the way uTLS (metacubex/utls v1.8.7, as sing-box 1.14.4
//! uses it) builds it: GREASE values from BoringSSL's scheme, Chrome's extension shuffle,
//! BoringSSL's padding, a GREASE ECH extension with a random payload, and after a
//! HelloRetryRequest the same hello with one key share and the server's cookie.

use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use x25519_dalek::{PublicKey, StaticSecret};

use super::codec::{Writer, handshake};
use super::kx::{KeyShare, X25519, X25519MLKEM768};

/// Stands for the GREASE value of its place in a preset.
pub const GREASE: u16 = 0x0a0a;

pub const CLIENT_HELLO: u8 = 1;

#[derive(Debug)]
pub enum Ext {
    /// The first is empty, the second holds one zero byte, as BoringSSL sends them.
    Grease,
    ServerName,
    ExtendedMasterSecret,
    RenegotiationInfo,
    SupportedGroups(&'static [u16]),
    PointFormats,
    SessionTicket,
    Alpn,
    StatusRequest,
    SignatureAlgorithms(&'static [u16]),
    /// What a certificate may be signed with, where it differs from the handshake's schemes.
    SignatureAlgorithmsCert(&'static [u16]),
    SignedCertificateTimestamp,
    KeyShare(&'static [u16]),
    PskModes,
    SupportedVersions(&'static [u16]),
    CompressCertificate(&'static [u16]),
    /// ALPS for HTTP/2, at the old or the new code point.
    ApplicationSettings(u16),
    /// The (KDF, AEAD) pairs to pick from and the payload lengths before the AEAD tag.
    GreaseEch(&'static [(u16, u16)], &'static [u16]),
    DelegatedCredentials(&'static [u16]),
    RecordSizeLimit(u16),
    Padding,
    /// QUIC's transport parameters, which the hello is built with.
    QuicTransportParameters,
    /// ALPS at the code point, for the protocols ALPN offers, as uTLS sends it over QUIC.
    ApplicationSettingsOfAlpn(u16),
    /// draft-ietf-tls-trust-anchor-ids: the IDs, each in binary relative OID form, in this order.
    TrustAnchors(&'static [&'static [u8]]),
}

pub struct Preset {
    pub ciphers: &'static [u16],
    pub extensions: &'static [Ext],
    /// Chrome's order: every extension but GREASE and padding in a random place.
    pub shuffle: bool,
    pub alpn: &'static [&'static [u8]],
    /// uTLS's name of the client, which the REALITY fallback sends as its user agent.
    pub client: &'static str,
    /// Whether the X25519 share is the X25519 half of the X25519MLKEM768 one.
    pub reuse_x25519: bool,
    /// The browser's `User-Agent`, for what speaks HTTP over the connection.
    pub user_agent: &'static str,
}

#[derive(Clone, Copy)]
enum Slot {
    Preset(usize),
    Cookie,
}

struct GreaseEch {
    kdf: u16,
    aead: u16,
    config_id: u8,
    enc: [u8; 32],
    payload: Vec<u8>,
}

pub struct Hello {
    preset: &'static Preset,
    order: Vec<Slot>,
    /// For ciphers, groups, the two GREASE extensions and versions, in BoringSSL's order.
    grease: [u16; 5],
    pub random: [u8; 32],
    pub session_id: [u8; 32],
    server_name: Option<String>,
    alpn: Vec<Vec<u8>>,
    /// One for each group of the key share extension but GREASE, in its order.
    pub shares: Vec<KeyShare>,
    /// After a HelloRetryRequest: the one group it asked for.
    retried: Option<u16>,
    cookie: Option<Vec<u8>>,
    ech: Option<GreaseEch>,
    /// QUIC's transport parameters: a hello QUIC carries, whose session ID is empty.
    quic: Option<Vec<u8>>,
    /// The ticket to resume with: its identity, obfuscated age and binder, last of all.
    pub psk: Option<(Vec<u8>, u32, Vec<u8>)>,
}

impl Hello {
    /// `server_name` goes into SNI unless it is an address; `alpn` replaces the preset's
    /// protocols unless empty, as sing-box does.
    pub fn new(preset: &'static Preset, server_name: Option<&str>, alpn: &[Vec<u8>]) -> Hello {
        let mut order: Vec<Slot> = (0..preset.extensions.len()).map(Slot::Preset).collect();
        if preset.shuffle {
            shuffle(&mut order, preset);
        }
        let mut seeds = [0u8; 10];
        UnwrapErr(SysRng).fill_bytes(&mut seeds);
        let mut grease = [0u16; 5];
        for (index, value) in grease.iter_mut().enumerate() {
            let byte = (seeds[2 * index] & 0xf0) | 0x0a;
            *value = u16::from_be_bytes([byte, byte]);
        }
        if grease[2] == grease[3] {
            grease[3] ^= 0x1010;
        }
        let mut random = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut random);
        let mut session_id = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut session_id);
        let shares = preset
            .extensions
            .iter()
            .find_map(|ext| match ext {
                Ext::KeyShare(groups) => {
                    Some(groups.iter().filter(|&&group| group != GREASE).fold(
                        Vec::new(),
                        |mut shares: Vec<KeyShare>, &group| {
                            let reused = (preset.reuse_x25519 && group == X25519)
                                .then(|| {
                                    shares
                                        .iter()
                                        .find(|share| share.group == X25519MLKEM768)
                                        .and_then(KeyShare::x25519_half)
                                })
                                .flatten();
                            shares.extend(reused.or_else(|| KeyShare::generate(group)));
                            shares
                        },
                    ))
                }
                _ => None,
            })
            .unwrap_or_default();
        let ech = preset.extensions.iter().find_map(|ext| match ext {
            Ext::GreaseEch(suites, lengths) => Some(grease_ech(suites, lengths)),
            _ => None,
        });
        let server_name = server_name
            .filter(|name| !name.is_empty() && name.parse::<std::net::IpAddr>().is_err())
            .map(str::to_string);
        let alpn = if alpn.is_empty() {
            preset
                .alpn
                .iter()
                .map(|protocol| protocol.to_vec())
                .collect()
        } else {
            alpn.to_vec()
        };
        Hello {
            preset,
            order,
            grease,
            random,
            session_id,
            server_name,
            alpn,
            shares,
            retried: None,
            cookie: None,
            ech,
            quic: None,
            psk: None,
        }
    }

    /// A hello for QUIC (RFC 9001, section 8): no session ID, and `transport_parameters` in its
    /// extension.
    pub fn for_quic(
        preset: &'static Preset,
        server_name: Option<&str>,
        alpn: &[Vec<u8>],
        transport_parameters: Vec<u8>,
    ) -> Hello {
        let mut hello = Hello::new(preset, server_name, alpn);
        hello.quic = Some(transport_parameters);
        hello
    }

    pub fn is_quic(&self) -> bool {
        self.quic.is_some()
    }

    /// The session ID the server is to echo.
    pub fn sent_session_id(&self) -> &[u8] {
        if self.is_quic() {
            &[]
        } else {
            &self.session_id
        }
    }

    /// The cipher suites offered, GREASE left out.
    pub fn ciphers(&self) -> impl Iterator<Item = u16> + '_ {
        self.cipher_list()
            .iter()
            .copied()
            .filter(|&suite| suite != GREASE)
    }

    fn cipher_list(&self) -> &[u16] {
        self.preset.ciphers
    }

    /// The groups offered in supported_groups, GREASE left out.
    pub fn groups(&self) -> Vec<u16> {
        self.preset
            .extensions
            .iter()
            .find_map(|ext| match ext {
                Ext::SupportedGroups(groups) => Some(
                    groups
                        .iter()
                        .copied()
                        .filter(|&group| group != GREASE)
                        .collect(),
                ),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// The certificate compression algorithms offered.
    pub fn compression(&self) -> &'static [u16] {
        self.order
            .iter()
            .find_map(|slot| match slot {
                Slot::Preset(index) => match &self.preset.extensions[*index] {
                    Ext::CompressCertificate(algorithms) => Some(*algorithms),
                    _ => None,
                },
                _ => None,
            })
            .unwrap_or_default()
    }

    pub fn alpn(&self) -> &[Vec<u8>] {
        &self.alpn
    }

    /// Rebuilds the hello for a HelloRetryRequest: one share of `group`, if it asked for one, and
    /// its cookie at a random place, as uTLS puts it.
    pub fn retry(&mut self, group: Option<u16>, cookie: Option<Vec<u8>>) -> Result<(), String> {
        if let Some(group) = group {
            if !self.groups().contains(&group) {
                return Err("server selected unsupported group".to_string());
            }
            if self.shares.iter().any(|share| share.group == group) {
                return Err("server sent an unnecessary HelloRetryRequest key_share".to_string());
            }
            let share = KeyShare::generate(group).ok_or("server selected unsupported group")?;
            self.shares = vec![share];
            self.retried = Some(group);
        }
        if let Some(cookie) = cookie {
            let at = (UnwrapErr(SysRng).next_u32() as usize) % (self.order.len() - 2);
            self.order.insert(at, Slot::Cookie);
            self.cookie = Some(cookie);
        }
        Ok(())
    }

    /// The handshake message.
    pub fn encode(&self) -> Vec<u8> {
        let mut extensions = Vec::new();
        let mut padding = false;
        let mut greased = 0;
        for slot in &self.order {
            match slot {
                Slot::Cookie => extension(&mut extensions, 0x002c, |w| {
                    w.u16_prefixed(self.cookie.as_deref().unwrap_or_default())
                }),
                Slot::Preset(index) => match &self.preset.extensions[*index] {
                    Ext::Padding => padding = true,
                    Ext::Grease => {
                        let value = self.grease[2 + greased.min(1)];
                        extension(&mut extensions, value, |w| {
                            if greased > 0 {
                                w.u8(0)
                            }
                        });
                        greased += 1;
                    }
                    ext => self.write(&mut extensions, ext),
                },
            }
        }
        let mut body = Writer::default();
        body.u16(0x0303);
        body.slice(&self.random);
        body.u8_prefixed(self.sent_session_id());
        body.prefixed(2, |w| {
            for &suite in self.cipher_list() {
                w.u16(if suite == GREASE {
                    self.grease[0]
                } else {
                    suite
                });
            }
        });
        body.u8_prefixed(&[0]);
        let mut psk = Vec::new();
        if let Some((identity, age, binder)) = &self.psk {
            extension(&mut psk, 0x0029, |w| {
                w.prefixed(2, |w| {
                    w.u16_prefixed(identity);
                    w.slice(&age.to_be_bytes());
                });
                w.prefixed(2, |w| w.u8_prefixed(binder));
            });
        }
        if padding {
            // BoringSSL pads hellos of 256 to 511 bytes up to 512, pre_shared_key counted.
            let unpadded = 4 + body.bytes.len() + 2 + extensions.len() + psk.len();
            if unpadded > 0xff && unpadded < 0x200 {
                let length = match 0x200 - unpadded {
                    length if length >= 5 => length - 4,
                    _ => 1,
                };
                extension(&mut extensions, 0x0015, |w| w.slice(&vec![0; length]));
            }
        }
        extensions.extend_from_slice(&psk);
        handshake(CLIENT_HELLO, |w| {
            w.slice(&body.bytes);
            w.u16_prefixed(&extensions);
        })
    }

    /// Whether the preset offers psk_key_exchange_modes, without which a server resumes nothing
    /// (RFC 8446, section 4.2.9).
    pub fn resumes(&self) -> bool {
        self.preset
            .extensions
            .iter()
            .any(|ext| matches!(ext, Ext::PskModes))
    }

    /// The length of the binders list that ends the hello, which binders do not cover.
    pub fn binders_len(&self) -> usize {
        self.psk
            .as_ref()
            .map_or(0, |(_, _, binder)| 2 + 1 + binder.len())
    }

    fn write(&self, out: &mut Vec<u8>, ext: &Ext) {
        let grease = |value: u16, index: usize| {
            if value == GREASE {
                self.grease[index]
            } else {
                value
            }
        };
        match ext {
            Ext::ServerName => {
                let Some(name) = &self.server_name else {
                    return;
                };
                extension(out, 0x0000, |w| {
                    w.prefixed(2, |w| {
                        w.u8(0);
                        w.u16_prefixed(name.as_bytes());
                    })
                });
            }
            Ext::ExtendedMasterSecret => extension(out, 0x0017, |_| {}),
            Ext::RenegotiationInfo => extension(out, 0xff01, |w| w.u8(0)),
            Ext::SupportedGroups(groups) => extension(out, 0x000a, |w| {
                w.prefixed(2, |w| {
                    groups.iter().for_each(|&group| w.u16(grease(group, 1)))
                })
            }),
            Ext::PointFormats => extension(out, 0x000b, |w| w.u8_prefixed(&[0])),
            Ext::SessionTicket => extension(out, 0x0023, |_| {}),
            Ext::Alpn => {
                if self.alpn.is_empty() {
                    return;
                }
                extension(out, 0x0010, |w| {
                    w.prefixed(2, |w| {
                        self.alpn
                            .iter()
                            .for_each(|protocol| w.u8_prefixed(protocol))
                    })
                })
            }
            Ext::StatusRequest => extension(out, 0x0005, |w| w.slice(&[1, 0, 0, 0, 0])),
            Ext::SignatureAlgorithms(schemes) => extension(out, 0x000d, |w| {
                w.prefixed(2, |w| schemes.iter().for_each(|&scheme| w.u16(scheme)))
            }),
            Ext::SignatureAlgorithmsCert(schemes) => extension(out, 0x0032, |w| {
                w.prefixed(2, |w| schemes.iter().for_each(|&scheme| w.u16(scheme)))
            }),
            Ext::SignedCertificateTimestamp => extension(out, 0x0012, |_| {}),
            Ext::KeyShare(groups) => extension(out, 0x0033, |w| {
                w.prefixed(2, |w| {
                    if self.retried.is_none() && groups.first() == Some(&GREASE) {
                        w.u16(self.grease[1]);
                        w.u16_prefixed(&[0]);
                    }
                    for share in &self.shares {
                        w.u16(share.group);
                        w.u16_prefixed(&share.public);
                    }
                })
            }),
            Ext::PskModes => extension(out, 0x002d, |w| w.u8_prefixed(&[1])),
            Ext::SupportedVersions(versions) => extension(out, 0x002b, |w| {
                w.prefixed(1, |w| {
                    versions
                        .iter()
                        .for_each(|&version| w.u16(grease(version, 4)))
                })
            }),
            Ext::CompressCertificate(algorithms) => extension(out, 0x001b, |w| {
                w.prefixed(1, |w| {
                    algorithms.iter().for_each(|&algorithm| w.u16(algorithm))
                })
            }),
            Ext::ApplicationSettings(code) => {
                extension(out, *code, |w| w.prefixed(2, |w| w.u8_prefixed(b"h2")))
            }
            Ext::GreaseEch(..) => {
                let Some(ech) = &self.ech else { return };
                extension(out, 0xfe0d, |w| {
                    w.u8(0);
                    w.u16(ech.kdf);
                    w.u16(ech.aead);
                    w.u8(ech.config_id);
                    w.u16_prefixed(&ech.enc);
                    w.u16_prefixed(&ech.payload);
                })
            }
            Ext::DelegatedCredentials(schemes) => extension(out, 0x0022, |w| {
                w.prefixed(2, |w| schemes.iter().for_each(|&scheme| w.u16(scheme)))
            }),
            Ext::RecordSizeLimit(limit) => extension(out, 0x001c, |w| w.u16(*limit)),
            Ext::QuicTransportParameters => {
                let Some(parameters) = &self.quic else { return };
                extension(out, 0x0039, |w| w.slice(parameters))
            }
            Ext::ApplicationSettingsOfAlpn(code) => extension(out, *code, |w| {
                w.prefixed(2, |w| {
                    self.alpn
                        .iter()
                        .for_each(|protocol| w.u8_prefixed(protocol))
                })
            }),
            Ext::TrustAnchors(ids) => extension(out, 0xca34, |w| {
                w.prefixed(2, |w| ids.iter().for_each(|id| w.u8_prefixed(id)))
            }),
            Ext::Grease | Ext::Padding => unreachable!("written by encode"),
        }
    }
}

fn extension(out: &mut Vec<u8>, kind: u16, body: impl FnOnce(&mut Writer)) {
    let mut w = Writer {
        bytes: std::mem::take(out),
    };
    w.u16(kind);
    w.prefixed(2, body);
    *out = w.bytes;
}

/// A uniform shuffle of the extensions that move, GREASE and padding staying where they are.
fn shuffle(order: &mut [Slot], preset: &Preset) {
    let movable: Vec<usize> = (0..order.len())
        .filter(|&index| !matches!(preset.extensions[index], Ext::Grease | Ext::Padding))
        .collect();
    for i in (1..movable.len()).rev() {
        let j = (UnwrapErr(SysRng).next_u64() % (i as u64 + 1)) as usize;
        order.swap(movable[i], movable[j]);
    }
}

fn grease_ech(suites: &[(u16, u16)], lengths: &[u16]) -> GreaseEch {
    let (kdf, aead) = suites[(UnwrapErr(SysRng).next_u32() as usize) % suites.len()];
    let length = lengths[(UnwrapErr(SysRng).next_u32() as usize) % lengths.len()];
    let mut config_id = [0u8; 1];
    UnwrapErr(SysRng).fill_bytes(&mut config_id);
    let enc = *PublicKey::from(&StaticSecret::random_from_rng(&mut UnwrapErr(SysRng))).as_bytes();
    // Both AEADs it picks from add a 16-byte tag.
    let mut payload = vec![0u8; usize::from(length) + 16];
    UnwrapErr(SysRng).fill_bytes(&mut payload);
    GreaseEch {
        kdf,
        aead,
        config_id: config_id[0],
        enc,
        payload,
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{assert_matches_utls, is_grease, normalize, preset, utls_hellos};
    use super::super::kx::SECP256R1;
    use super::super::presets;
    use super::*;

    #[test]
    fn randomized_is_one_chrome_per_process() {
        let first = presets::by_name("randomized").unwrap();
        assert!(std::ptr::eq(first, &presets::CHROME) || std::ptr::eq(first, &presets::CHROME_131));
        for _ in 0..8 {
            assert!(std::ptr::eq(presets::by_name("randomized").unwrap(), first));
        }
        let shape = |hello: &Hello| {
            let (ciphers, mut extensions) = normalize(&hello.encode());
            extensions.sort();
            (
                ciphers,
                extensions
                    .into_iter()
                    .map(|(kind, _)| kind)
                    .collect::<Vec<_>>(),
            )
        };
        let expected = shape(&Hello::new(first, Some("example.com"), &[]));
        for _ in 0..8 {
            assert_eq!(
                shape(&Hello::new(first, Some("example.com"), &[])),
                expected
            );
        }
        // What speaks HTTP over the connection names the Chrome whose hello this is.
        let version = if std::ptr::eq(first, &presets::CHROME_131) {
            "131"
        } else {
            "133"
        };
        assert!(
            first
                .user_agent
                .contains(&format!(" Chrome/{version}.0.0.0 ")),
            "Chrome {version}'s hello, agent {}",
            first.user_agent
        );
    }

    #[test]
    fn hellos_match_utls() {
        for (name, expected) in utls_hellos() {
            let ours = Hello::new(preset(name), Some("example.com"), &[]).encode();
            assert_matches_utls(name, name, &ours, &expected);
        }
    }

    #[test]
    fn firefox_reuses_the_x25519_half_of_its_hybrid_share() {
        let hello = Hello::new(&presets::FIREFOX, None, &[]);
        let groups: Vec<u16> = hello.shares.iter().map(|share| share.group).collect();
        assert_eq!(
            groups,
            [X25519MLKEM768, X25519, super::super::kx::SECP256R1]
        );
        assert_eq!(hello.shares[0].public[1184..], hello.shares[1].public);
        let chrome = Hello::new(&presets::CHROME, None, &[]);
        assert_ne!(
            chrome.shares[0].public[1184..],
            chrome.shares[1].public,
            "Chrome draws its keys apart"
        );
    }

    #[test]
    fn grease_values_differ_where_boringssl_needs() {
        for _ in 0..64 {
            let hello = Hello::new(&presets::CHROME, None, &[]);
            assert!(hello.grease.iter().all(|&value| is_grease(value)));
            assert_ne!(hello.grease[2], hello.grease[3]);
        }
    }

    #[test]
    fn addresses_and_empty_names_send_no_sni() {
        for name in [None, Some(""), Some("192.0.2.1"), Some("2001:db8::1")] {
            let (_, extensions) = normalize(&Hello::new(&presets::FIREFOX, name, &[]).encode());
            assert!(extensions.iter().all(|(kind, _)| *kind != 0), "{name:?}");
        }
    }

    #[test]
    fn alpn_replaces_the_presets() {
        let (_, extensions) =
            normalize(&Hello::new(&presets::EDGE, Some("example.com"), &[b"x".to_vec()]).encode());
        assert!(extensions.contains(&(0x0010, vec![0, 2, 1, b'x'])));
    }

    #[test]
    fn retry_keeps_the_hello_but_the_share() {
        let mut hello = Hello::new(&presets::CHROME, Some("example.com"), &[]);
        let before = normalize(&hello.encode()).1;
        let random = hello.random;
        hello
            .retry(Some(SECP256R1), Some(b"cookie".to_vec()))
            .unwrap();
        let after = normalize(&hello.encode()).1;
        assert_eq!(hello.random, random);
        assert_eq!(after.len(), before.len() + 1);
        assert!(after.contains(&(0x002c, b"\0\x06cookie".to_vec())));
        assert!(after.contains(&(0x0033, vec![0x00, 0x17, 0, 65])));
        assert!(hello.retry(Some(0x0019), None).is_err(), "not offered");
    }
}
