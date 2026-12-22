//! What the REALITY client and server share (Xray's REALITY as sing-box 1.14.4 runs it:
//! `reality_client.go`, and `reality.go` of metacubex/utls v1.8.7).
//!
//! The client hides who it is in the session ID: its version, the time and a short ID, sealed
//! with AES-256-GCM under a key from X25519 between its key share and the server's REALITY key,
//! the whole ClientHello as associated data. The server answers with a certificate of its own
//! whose signature is an HMAC of its public key under that key, which proves it holds the
//! private one. Xray's `mldsa65Seed` adds an ML-DSA-65 signature of both hellos to that
//! certificate, which a client with `mldsa65Verify` requires.

use std::sync::OnceLock;

use ml_dsa::{ExpandedSigningKey, MlDsa65, VerifyingKey};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::schedule::Hash;

/// The client version sing-box sends: Xray 1.8.1.
pub const VERSION: [u8; 3] = [1, 8, 1];

/// The key that seals the session ID and signs the certificate.
pub fn auth_key(shared: &[u8], random: &[u8; 32]) -> [u8; 32] {
    let hash = Hash::Sha256;
    let prk = zeroize::Zeroizing::new(hash.extract(&random[..20], shared));
    hash.expand(&prk, b"REALITY", 32)
        .try_into()
        .expect("32 bytes")
}

fn aead(auth: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, auth).expect("AES-256 key"))
}

fn nonce(random: &[u8; 32]) -> Nonce {
    Nonce::assume_unique_for_key(random[20..].try_into().expect("12 bytes"))
}

/// The session ID: `plain` sealed, with the hello whose session ID is zeros as associated data.
pub fn seal_session_id(
    auth: &[u8; 32],
    random: &[u8; 32],
    plain: [u8; 16],
    hello: &[u8],
) -> [u8; 32] {
    let mut sealed = plain.to_vec();
    aead(auth)
        .seal_in_place_append_tag(nonce(random), Aad::from(hello), &mut sealed)
        .expect("16 bytes");
    sealed.try_into().expect("32 bytes")
}

pub fn open_session_id(
    auth: &[u8; 32],
    random: &[u8; 32],
    sealed: &[u8; 32],
    hello: &[u8],
) -> Option<[u8; 16]> {
    let mut buf = sealed.to_vec();
    let plain = aead(auth)
        .open_in_place(nonce(random), Aad::from(hello), &mut buf)
        .ok()?;
    plain.try_into().ok()
}

/// What the client puts in the session ID: its version, the time and its short ID.
pub fn session_plaintext(unix_time: u64, short_id: [u8; 8]) -> [u8; 16] {
    let mut plain = [0u8; 16];
    plain[..3].copy_from_slice(&VERSION);
    plain[4..8].copy_from_slice(&(unix_time as u32).to_be_bytes());
    plain[8..].copy_from_slice(&short_id);
    plain
}

const ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

/// The OID 0.0 of the extension that carries the ML-DSA-65 signature.
const MLDSA65_EXTENSION: &[u8] = &[0x06, 0x01, 0x00];

/// The server's ML-DSA-65 key of `mldsa65Seed`, which signs its handshake as well.
pub type Mldsa65Key = ExpandedSigningKey<MlDsa65>;
/// The client's `mldsa65Verify`.
pub type Mldsa65Verify = VerifyingKey<MlDsa65>;

/// The key of a seed as Go's `mldsa.NewPrivateKey` makes it: FIPS 204 `KeyGen_internal`.
pub fn mldsa65_key(seed: &[u8; 32]) -> Mldsa65Key {
    ExpandedSigningKey::from_seed(&(*seed).into())
}

pub fn mldsa65_verify(encoded: &[u8]) -> Option<Mldsa65Verify> {
    let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(encoded).ok()?;
    Some(VerifyingKey::decode(&encoded))
}

/// What the ML-DSA-65 signature covers: the HMAC of the certificate's key and both hellos, as
/// sent, under the auth key.
fn handshake_digest(
    auth: &[u8; 32],
    public_key: &[u8],
    client_hello: &[u8],
    server_hello: &[u8],
) -> hmac::Tag {
    let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA512, auth));
    for part in [public_key, client_hello, server_hello] {
        context.update(part);
    }
    context.sign()
}

/// The hellos of a handshake and the ML-DSA-65 key to sign them with.
pub struct Signed<'a> {
    pub key: &'a Mldsa65Key,
    pub client_hello: &'a [u8],
    pub server_hello: &'a [u8],
}

/// The certificate Go's `x509.CreateCertificate` makes from a template with nothing but a zero
/// serial: v3, Ed25519, empty names, valid from and until year 1, and no extension but the
/// ML-DSA-65 signature of the handshake, if signed. Its own signature is the HMAC.
pub fn certificate(auth: &[u8; 32], public_key: &[u8; 32], signed: Option<Signed<'_>>) -> Vec<u8> {
    let algorithm = der(0x30, ED25519);
    let year_one = der(0x18, b"00010101000000Z");
    let spki = der(
        0x30,
        &[
            algorithm.clone(),
            der(0x03, &[&[0u8][..], public_key].concat()),
        ]
        .concat(),
    );
    let mut fields = vec![
        der(0xa0, &der(0x02, &[2])),
        der(0x02, &[0]),
        algorithm.clone(),
        der(0x30, &[]),
        der(0x30, &[year_one.clone(), year_one].concat()),
        der(0x30, &[]),
        spki,
    ];
    if let Some(signed) = signed {
        let digest = handshake_digest(auth, public_key, signed.client_hello, signed.server_hello);
        // Deterministic signing fails only past 255 bytes of context, and there is none.
        let signature = signed
            .key
            .sign_deterministic(digest.as_ref(), &[])
            .expect("ML-DSA-65 signature")
            .encode();
        let extension = der(0x30, &[MLDSA65_EXTENSION, &der(0x04, &signature)].concat());
        fields.push(der(0xa3, &der(0x30, &extension)));
    }
    let tbs = der(0x30, &fields.concat());
    let hmac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, auth), public_key);
    der(
        0x30,
        &[
            tbs,
            algorithm,
            der(0x03, &[&[0u8][..], hmac.as_ref()].concat()),
        ]
        .concat(),
    )
}

/// Whether the leaf is a REALITY certificate made under `auth`: an Ed25519 key, and the HMAC of
/// it where the signature goes. With `verify`, its extension must also hold the ML-DSA-65
/// signature of the hellos by that key.
pub fn verify_certificate(
    auth: &[u8; 32],
    certificate: &[u8],
    verify: Option<(&Mldsa65Verify, &[u8], &[u8])>,
) -> bool {
    let Some(parsed) = parse_certificate(certificate) else {
        return false;
    };
    if hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA512, auth),
        parsed.public_key,
        parsed.signature,
    )
    .is_err()
    {
        return false;
    }
    let Some((key, client_hello, server_hello)) = verify else {
        return true;
    };
    let Some(signature) = parsed
        .extension
        .and_then(|value| ml_dsa::Signature::<MlDsa65>::try_from(value).ok())
    else {
        return false;
    };
    let digest = handshake_digest(auth, parsed.public_key, client_hello, server_hello);
    key.verify_with_context(digest.as_ref(), &[], &signature)
}

struct Parsed<'a> {
    public_key: &'a [u8],
    signature: &'a [u8],
    /// The value of the first extension, as Go's `Extensions[0].Value`.
    extension: Option<&'a [u8]>,
}

fn parse_certificate(certificate: &[u8]) -> Option<Parsed<'_>> {
    let (body, _) = tlv(certificate, 0x30)?;
    let (tbs, rest) = tlv(body, 0x30)?;
    let (_, rest) = tlv(rest, 0x30)?;
    let (signed, _) = tlv(rest, 0x03)?;
    let mut fields = tbs;
    if fields.first() == Some(&0xa0) {
        fields = tlv(fields, 0xa0)?.1;
    }
    for tag in [0x02, 0x30, 0x30, 0x30, 0x30] {
        fields = tlv(fields, tag)?.1;
    }
    let (spki, rest) = tlv(fields, 0x30)?;
    let (algorithm, key_rest) = tlv(spki, 0x30)?;
    let (key, _) = tlv(key_rest, 0x03)?;
    if algorithm != ED25519 || key.len() != 33 || key[0] != 0 || signed.first() != Some(&0) {
        return None;
    }
    let extension = (|| {
        let (extensions, _) = tlv(rest, 0xa3)?;
        let (list, _) = tlv(extensions, 0x30)?;
        let (first, _) = tlv(list, 0x30)?;
        let (_, rest) = tlv(first, 0x06)?;
        let rest = if rest.first() == Some(&0x01) {
            tlv(rest, 0x01)?.1
        } else {
            rest
        };
        Some(tlv(rest, 0x04)?.0)
    })();
    Some(Parsed {
        public_key: &key[1..],
        signature: &signed[1..],
        extension,
    })
}

/// A DER value of `tag`: its contents and what follows it.
fn tlv(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = input.split_first()?;
    if first != tag {
        return None;
    }
    let (&length, rest) = rest.split_first()?;
    let (length, rest) = match length {
        0..=0x7f => (usize::from(length), rest),
        0x81 => (usize::from(*rest.first()?), rest.get(1..)?),
        0x82 => (
            usize::from(u16::from_be_bytes([*rest.first()?, *rest.get(1)?])),
            rest.get(2..)?,
        ),
        _ => return None,
    };
    (rest.len() >= length).then(|| rest.split_at(length))
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        length @ 0..=0x7f => out.push(length as u8),
        length @ 0x80..=0xff => out.extend_from_slice(&[0x81, length as u8]),
        length => out.extend_from_slice(&[0x82, (length >> 8) as u8, length as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// The server's Ed25519 key, one per process as in Go.
pub fn server_key() -> &'static Ed25519KeyPair {
    static KEY: OnceLock<Ed25519KeyPair> = OnceLock::new();
    KEY.get_or_init(|| {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("random");
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("generated key")
    })
}

pub fn server_public_key() -> [u8; 32] {
    server_key()
        .public_key()
        .as_ref()
        .try_into()
        .expect("32 bytes")
}

/// What sing-box does on a connection whose server is not the REALITY one: an HTTP/2 GET for
/// the site, as a browser would send, read through, so the connection looks used and not
/// dropped. Errors end it quietly.
pub async fn browse<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    host: String,
    user_agent: &str,
) {
    let mut padding = [0u8; 1];
    rand_core::Rng::fill_bytes(&mut rand_core::UnwrapErr(getrandom::SysRng), &mut padding);
    let cookie = format!("padding={}", "0".repeat(30 + usize::from(padding[0]) % 32));
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    // Go's transport: no push, a 4 MiB stream window, a 10 MiB header list, a 1 GiB connection
    // window.
    frame(
        &mut out,
        4,
        0,
        0,
        &[0, 2, 0, 0, 0, 0, 0, 4, 0, 0x40, 0, 0, 0, 6, 0, 0xa0, 0, 0],
    );
    frame(&mut out, 8, 0, 0, &(1u32 << 30).to_be_bytes());
    let mut headers = Vec::new();
    for (name, value) in [
        (":authority", host.as_str()),
        (":method", "GET"),
        (":path", "/"),
        (":scheme", "https"),
        ("cookie", &cookie),
        ("user-agent", user_agent),
        ("accept-encoding", "gzip"),
    ] {
        headers.push(0);
        hpack_string(&mut headers, name.as_bytes());
        hpack_string(&mut headers, value.as_bytes());
    }
    // END_STREAM and END_HEADERS.
    frame(&mut out, 1, 0x5, 1, &headers);
    let reading = async {
        stream.write_all(&out).await?;
        stream.flush().await?;
        let mut read = 0usize;
        loop {
            let mut header = [0u8; 9];
            stream.read_exact(&mut header).await?;
            let length = (usize::from(header[0]) << 16)
                | (usize::from(header[1]) << 8)
                | usize::from(header[2]);
            let (kind, flags) = (header[3], header[4]);
            let stream_id =
                u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
            // Only the frame's kind matters: its payload, up to 16 MiB a site claims, is
            // skipped without being held.
            let skipped = tokio::io::copy(
                &mut (&mut stream).take(length as u64),
                &mut tokio::io::sink(),
            )
            .await?;
            if skipped < length as u64 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            read += length;
            match kind {
                4 if flags & 1 == 0 => {
                    let mut ack = Vec::new();
                    frame(&mut ack, 4, 1, 0, &[]);
                    stream.write_all(&ack).await?;
                    stream.flush().await?;
                }
                // The response is over, or the server gave up on it.
                0 | 1 if stream_id == 1 && flags & 1 != 0 => break,
                3 | 7 => break,
                _ => {}
            }
            if read >= 4 << 20 {
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(30), reading).await;
    let _ = stream.shutdown().await;
}

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

/// An HPACK string literal, without Huffman coding.
fn hpack_string(out: &mut Vec<u8>, value: &[u8]) {
    let mut length = value.len();
    if length < 127 {
        out.push(length as u8);
    } else {
        out.push(127);
        length -= 127;
        while length >= 128 {
            out.push((length % 128 + 128) as u8);
            length /= 128;
        }
        out.push(length as u8);
    }
    out.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A certificate Go made, its signature a real Ed25519 one.
    const GO: &str = "3081af3063a003020102020100300506032b657030003022180f30303031303130313030303030305a180f30303031303130313030303030305a3000302a300506032b6570032100b311bb561ce88d214fc2a3f2070095233344cd7c4278f4275c2b02c03d60050b300506032b6570034100834af39557da27649f1ef1b8f6572245bf1c2a34bb8c1d5e886b3407c3340a054916c2bb33afe10d091405c1942762d1fe9b76a4a780b55cfa5976ba3f491009";

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn certificate_is_laid_out_as_go_makes_it() {
        let go = hex(GO);
        let public_key: [u8; 32] = go[go.len() - 74 - 32..go.len() - 74].try_into().unwrap();
        assert_eq!(parse_certificate(&go).unwrap().public_key, public_key);
        let ours = certificate(&[7; 32], &public_key, None);
        assert_eq!(ours.len(), go.len());
        assert_eq!(ours[..go.len() - 64], go[..go.len() - 64]);
        assert!(verify_certificate(&[7; 32], &ours, None));
        assert!(!verify_certificate(&[8; 32], &ours, None));
        assert!(
            !verify_certificate(&[7; 32], &go, None),
            "a real signature is not the HMAC"
        );
        let ours = rustls::pki_types::CertificateDer::from(ours);
        assert!(
            webpki::EndEntityCert::try_from(&ours).is_ok(),
            "webpki reads it for the CertificateVerify"
        );
    }

    /// What Go 1.27 and Xray's REALITY make of this seed: `xray mldsa65 -i` prints the first line,
    /// the second is the certificate for auth key 7…7, an Ed25519 key of seed 5…5 and the hellos
    /// "client hello" and "server hello".
    const SEED: &str = "6KxWj5tXoGT_1E7Jlo-yB0RFq3Mx0JHcB1HMJ5EsQHo";
    const GO_MLDSA65: &str = include_str!("testdata/reality-mldsa65.txt");

    fn base64url(text: &str) -> Vec<u8> {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let (mut bits, mut count, mut out) = (0u32, 0, Vec::new());
        for byte in text.bytes() {
            bits = (bits << 6) | alphabet.iter().position(|&known| known == byte).unwrap() as u32;
            count += 6;
            if count >= 8 {
                count -= 8;
                out.push((bits >> count) as u8);
            }
        }
        out
    }

    #[test]
    fn the_mldsa65_certificate_is_the_one_xray_makes() {
        let (verify, go) = GO_MLDSA65.trim().split_once('\n').unwrap();
        let (verify, go) = (base64url(verify), hex(go));
        let key = mldsa65_key(&base64url(SEED).try_into().unwrap());
        assert_eq!(
            key.verifying_key().encode().as_slice(),
            verify,
            "the seed gives Go's key"
        );
        let verify = mldsa65_verify(&verify).unwrap();
        let ed25519 = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[5; 32]).unwrap();
        let public_key: [u8; 32] = ed25519.public_key().as_ref().try_into().unwrap();
        let signed = Signed {
            key: &key,
            client_hello: b"client hello",
            server_hello: b"server hello",
        };
        let ours = certificate(&[7; 32], &public_key, Some(signed));
        assert_eq!(ours.len(), go.len());
        assert!(ours == go, "the certificate is Go's byte for byte");
        let parsed = parse_certificate(&go).unwrap();
        let at = parsed.extension.unwrap().as_ptr() as usize - go.as_ptr() as usize;
        assert_eq!(
            (at, parsed.extension.unwrap().len()),
            (126, 3309),
            "where Xray copies the signature"
        );

        assert!(
            verify_certificate(&[7; 32], &go, None),
            "a client without the key checks the HMAC alone"
        );
        assert!(verify_certificate(
            &[7; 32],
            &go,
            Some((&verify, b"client hello", b"server hello"))
        ));
        assert!(!verify_certificate(
            &[7; 32],
            &go,
            Some((&verify, b"client hello", b"other hello"))
        ));
        let other = mldsa65_verify(&mldsa65_key(&[1; 32]).verifying_key().encode()).unwrap();
        assert!(!verify_certificate(
            &[7; 32],
            &go,
            Some((&other, b"client hello", b"server hello"))
        ));
        let unsigned = certificate(&[7; 32], &public_key, None);
        assert!(!verify_certificate(
            &[7; 32],
            &unsigned,
            Some((&verify, b"client hello", b"server hello"))
        ));
        let der = rustls::pki_types::CertificateDer::from(ours);
        assert!(
            webpki::EndEntityCert::try_from(&der).is_ok(),
            "webpki reads it for the CertificateVerify"
        );
    }

    #[test]
    fn hpack_lengths_continue_past_127() {
        let mut out = Vec::new();
        hpack_string(&mut out, &[b'a'; 300]);
        assert_eq!(&out[..3], &[127, 173, 1]);
        assert_eq!(out.len(), 303);
    }

    #[test]
    fn session_id_opens_only_with_the_same_hello() {
        let auth = auth_key(&[1; 32], &[2; 32]);
        let plain = session_plaintext(0x1_2345_6789, [9; 8]);
        assert_eq!(&plain[..8], &[1, 8, 1, 0, 0x23, 0x45, 0x67, 0x89]);
        let sealed = seal_session_id(&auth, &[2; 32], plain, b"hello");
        assert_eq!(
            open_session_id(&auth, &[2; 32], &sealed, b"hello"),
            Some(plain)
        );
        assert_eq!(open_session_id(&auth, &[2; 32], &sealed, b"other"), None);
    }
}
