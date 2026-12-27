//! Reading the two Shadowsocks request forms off an accepted connection.

use std::io;

use ours_api::Destination;
use ours_wire::addr::Variant;
use tokio::io::AsyncReadExt;

use crate::crypto::{self, Nonce, REQUEST_FIXED, TAG};
use crate::method::Method;
use crate::replay::ReplayFilter;
use crate::stream::{
    ERR_BAD_HEADER_TYPE, ERR_BAD_PADDING, ERR_NO_PADDING, ERR_SALT_REUSED, HEADER_CLIENT,
    ServerRead, address_error, check_header, invalid,
};

/// What the client asked for.
pub struct Request {
    pub destination: ours_api::Destination,
    /// The early payload the request carried, which goes to the destination first.
    pub payload: Vec<u8>,
    pub read: ServerRead,
}

/// A user a 2022 multi-user server may recognise: the PSK its hash is matched by.
pub struct Identified {
    pub psk: Vec<u8>,
    hash: [u8; crypto::BLOCK],
}

impl Identified {
    pub fn new(psk: Vec<u8>) -> Identified {
        let hash = crypto::psk_hash(&psk);
        Identified { psk, hash }
    }

    /// Whether an identity header names this user.
    pub fn is(&self, hash: &[u8; crypto::BLOCK]) -> bool {
        self.hash == *hash
    }
}

impl AsRef<Identified> for Identified {
    fn as_ref(&self) -> &Identified {
        self
    }
}

/// Reads the request a client sent, checking it as sing-shadowsocks does.
pub async fn read_request<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    method: &Method,
    replay: &ReplayFilter,
) -> io::Result<Request> {
    match method {
        Method::Legacy { .. } => read_legacy(reader, method, replay).await,
        Method::S2022 { .. } => {
            let salt_len = method.salt_len();
            let head = take(reader, salt_len + REQUEST_FIXED + TAG).await?;
            let salt = head[..salt_len].to_vec();
            finish_2022(
                reader,
                method,
                replay,
                salt,
                method.client_psk().to_vec(),
                &head[salt_len..],
            )
            .await
        }
    }
}

/// Reads a request against a set of users: the identity header names which PSK opens the session.
/// Returns the user's index too.
pub async fn read_request_multi<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    method: &Method,
    replay: &ReplayFilter,
    users: &[impl AsRef<Identified>],
) -> io::Result<(Request, usize)> {
    let salt_len = method.salt_len();
    let head = take(reader, salt_len + crypto::BLOCK + REQUEST_FIXED + TAG).await?;
    let salt = head[..salt_len].to_vec();
    let header = &head[salt_len..salt_len + crypto::BLOCK];
    let method_2022 = method
        .method_2022()
        .ok_or_else(|| invalid(ERR_BAD_HEADER_TYPE))?;
    // The header is sealed under a subkey of the server's own PSK and the request's salt, and
    // names the user by that user's hash.
    let subkey = crypto::identity_subkey(method.client_psk(), &salt, salt_len);
    let Some(block) = crypto::Block::new(method_2022, &subkey) else {
        return Err(invalid("identity headers need an AES method"));
    };
    let mut hash = [0u8; crypto::BLOCK];
    hash.copy_from_slice(header);
    block.decrypt(&mut hash);
    let Some((index, user)) = users
        .iter()
        .map(AsRef::as_ref)
        .enumerate()
        .find(|(_, user)| user.is(&hash))
    else {
        return Err(invalid("invalid request: unknown user"));
    };
    let psk = user.psk.clone();
    let request = finish_2022(
        reader,
        method,
        replay,
        salt,
        psk,
        &head[salt_len + crypto::BLOCK..],
    )
    .await?;
    Ok((request, index))
}

/// Reads the fixed and variable chunks of a 2022 request, the salt and identity headers done.
/// `fixed_chunk` is the still-sealed fixed header read with the salt.
async fn finish_2022<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    method: &Method,
    replay: &ReplayFilter,
    salt: Vec<u8>,
    psk: Vec<u8>,
    fixed_chunk: &[u8],
) -> io::Result<Request> {
    let cipher = method.stream_cipher(&psk, &salt);
    let mut nonce = Nonce::new(cipher.nonce_len());

    let fixed = crypto::open_payload(&cipher, &mut nonce, fixed_chunk)?;
    check_salt(replay, &salt)?;
    check_header(&fixed, HEADER_CLIENT, method.timestamp())?;
    let variable_len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));

    let chunk = take(reader, variable_len + TAG).await?;
    let variable = crypto::open_payload(&cipher, &mut nonce, &chunk)?;
    let (destination, used) = Destination::read(Variant::SHADOWSOCKS, &variable)
        .map_err(address_error)?
        .ok_or_else(|| invalid("truncated request"))?;
    let mut at = used;
    let Some(padding_bytes) = variable.get(at..at + 2) else {
        return Err(invalid(ERR_BAD_PADDING));
    };
    let padding_len = usize::from(u16::from_be_bytes([padding_bytes[0], padding_bytes[1]]));
    at += 2;
    if variable.len() < at + padding_len {
        return Err(invalid(ERR_BAD_PADDING));
    }
    at += padding_len;
    let payload = variable[at..].to_vec();
    // SIP022 3.1.4: a request with neither payload nor padding is refused.
    if padding_len == 0 && payload.is_empty() {
        return Err(invalid(ERR_NO_PADDING));
    }

    Ok(Request {
        destination,
        payload,
        read: ServerRead {
            salt,
            cipher,
            nonce,
            rest: Vec::new(),
        },
    })
}

async fn read_legacy<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    method: &Method,
    replay: &ReplayFilter,
) -> io::Result<Request> {
    let salt = take(reader, method.salt_len()).await?;
    let cipher = method.stream_cipher(&[], &salt);
    let mut nonce = Nonce::new(cipher.nonce_len());
    let chunk = take(reader, 2 + TAG).await?;
    let length = crypto::open_length(&cipher, &mut nonce, &chunk)?;
    check_salt(replay, &salt)?;
    let chunk = take(reader, length + TAG).await?;
    let plain = crypto::open_payload(&cipher, &mut nonce, &chunk)?;
    let (destination, used) = Destination::read(Variant::SHADOWSOCKS, &plain)
        .map_err(address_error)?
        .ok_or_else(|| invalid("truncated request"))?;
    let payload = plain[used..].to_vec();
    Ok(Request {
        destination,
        payload,
        read: ServerRead {
            salt,
            cipher,
            nonce,
            rest: Vec::new(),
        },
    })
}

/// Checked once the first chunk opened: before that, anyone could fill the filter.
fn check_salt(replay: &ReplayFilter, salt: &[u8]) -> io::Result<()> {
    if replay.check(salt) {
        Ok(())
    } else {
        Err(invalid(ERR_SALT_REUSED))
    }
}

async fn take<R: AsyncReadExt + Unpin>(reader: &mut R, count: usize) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0u8; count];
    reader.read_exact(&mut buffer).await?;
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::{ERR_BAD_TIMESTAMP, HEADER_SERVER};
    use base64::Engine as _;

    fn seal(cipher: &crypto::Cipher, nonce: &mut Nonce, out: &mut Vec<u8>, data: &[u8]) {
        cipher.seal_into(nonce.as_slice(), out, data);
        nonce.increase();
    }

    /// Hands out one byte per read, as a peer's request may arrive.
    struct Trickle<'a>(&'a [u8]);

    impl tokio::io::AsyncRead for Trickle<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if let Some((first, rest)) = self.0.split_first() {
                buf.put_slice(&[*first]);
                self.0 = rest;
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A client holding the key can seal any header: each prefix of a valid one, and each with a
    /// byte garbled, is refused or read, for every kind of method. A valid one is read however
    /// finely it is segmented.
    #[test]
    fn hostile_request_headers_are_errors() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let read = |method: &Method, request: &[u8]| {
            runtime.block_on(read_request(
                &mut Trickle(request),
                method,
                &ReplayFilter::new(),
            ))
        };
        let mut address = Vec::new();
        ours_api::Destination::Domain("example.com".into(), 443)
            .write(Variant::SHADOWSOCKS, &mut address)
            .unwrap();

        let encode = |key: &[u8]| base64::engine::general_purpose::STANDARD.encode(key);
        for (name, password) in [
            ("2022-blake3-aes-128-gcm", encode(&[7; 16])),
            ("2022-blake3-chacha20-poly1305", encode(&[9; 32])),
        ] {
            let method = Method::parse(name, &password).unwrap();
            let salt = vec![5u8; method.salt_len()];
            let request = |fixed: &[u8], variable: &[u8]| {
                let cipher = method.stream_cipher(method.client_psk(), &salt);
                let mut nonce = Nonce::new(cipher.nonce_len());
                let mut out = salt.clone();
                seal(&cipher, &mut nonce, &mut out, fixed);
                seal(&cipher, &mut nonce, &mut out, variable);
                out
            };
            let fixed = |length: usize| {
                [
                    &[HEADER_CLIENT][..],
                    &ours_clock::Clock::default().unix_seconds().to_be_bytes(),
                    &(length as u16).to_be_bytes(),
                ]
                .concat()
            };
            let variable = [&address[..], &[0, 2, 0, 0], b"payload"].concat();
            assert_eq!(
                read(&method, &request(&fixed(variable.len()), &variable))
                    .unwrap()
                    .payload,
                b"payload",
                "{name}"
            );
            ours_testkit::hostile_inputs(&fixed(variable.len()), |fixed| {
                let _ = read(&method, &request(fixed, &variable));
            });
            ours_testkit::hostile_inputs(&variable, |variable| {
                let _ = read(&method, &request(&fixed(variable.len()), variable));
            });
        }

        let method = Method::parse("aes-256-gcm", "password").unwrap();
        let salt = vec![5u8; method.salt_len()];
        let request = |plain: &[u8]| {
            let cipher = method.stream_cipher(&[], &salt);
            let mut nonce = Nonce::new(cipher.nonce_len());
            let mut out = salt.clone();
            crypto::seal_chunk_into(&cipher, &mut nonce, &mut out, plain);
            out
        };
        let plain = [&address[..], b"payload"].concat();
        assert_eq!(read(&method, &request(&plain)).unwrap().payload, b"payload");
        ours_testkit::hostile_inputs(&plain, |plain| {
            let _ = read(&method, &request(plain));
        });
    }

    /// What the key alone does not vouch for: the kind and time of a request, the padding of one
    /// without payload (SIP022 3.1.4), and its salt being new.
    #[tokio::test]
    async fn a_sealed_request_is_still_checked() {
        let password = base64::engine::general_purpose::STANDARD.encode([7; 16]);
        let method = Method::parse("2022-blake3-aes-128-gcm", &password).unwrap();
        let salt = [5u8; 16];
        let replay = ReplayFilter::new();
        let request = |kind: u8, epoch: u64, tail: &[u8]| {
            let mut variable = Vec::new();
            ours_api::Destination::Domain("example.com".into(), 443)
                .write(Variant::SHADOWSOCKS, &mut variable)
                .unwrap();
            variable.extend_from_slice(tail);
            let length = (variable.len() as u16).to_be_bytes();
            let fixed = [&[kind][..], &epoch.to_be_bytes(), &length].concat();
            let cipher = method.stream_cipher(method.client_psk(), &salt);
            let mut nonce = Nonce::new(cipher.nonce_len());
            let mut out = salt.to_vec();
            seal(&cipher, &mut nonce, &mut out, &fixed);
            seal(&cipher, &mut nonce, &mut out, &variable);
            out
        };
        let now = method.timestamp();
        for (bytes, expected) in [
            (
                request(HEADER_SERVER, now, b"\0\x01\0"),
                ERR_BAD_HEADER_TYPE,
            ),
            (
                request(HEADER_CLIENT, now - 60, b"\0\x01\0"),
                ERR_BAD_TIMESTAMP,
            ),
            (request(HEADER_CLIENT, now, b"\0\0"), ERR_NO_PADDING),
            (request(HEADER_CLIENT, now, b"\0\x02\0"), ERR_BAD_PADDING),
        ] {
            let read = read_request(&mut &bytes[..], &method, &ReplayFilter::new()).await;
            assert_eq!(read.err().unwrap().to_string(), expected);
        }
        let good = request(HEADER_CLIENT, now, b"\0\0early");
        let read = read_request(&mut &good[..], &method, &replay).await;
        assert_eq!(read.unwrap().payload, b"early");
        let again = read_request(&mut &good[..], &method, &replay).await;
        assert_eq!(again.err().unwrap().to_string(), ERR_SALT_REUSED);
    }

    /// Only a request sealed under the key leaves its salt with the filter: one that does not
    /// open costs a peer nothing and would grow it for the window.
    #[test]
    fn salts_of_requests_that_do_not_open_are_not_kept() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let garbage: Vec<u8> = (0..512u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let encode = |key: &[u8]| base64::engine::general_purpose::STANDARD.encode(key);
        for (name, password) in [
            ("aes-256-gcm", "password".to_string()),
            ("2022-blake3-aes-128-gcm", encode(&[7; 16])),
        ] {
            let method = Method::parse(name, &password).unwrap();
            let replay = ReplayFilter::new();
            let refused = runtime
                .block_on(read_request(&mut &garbage[..], &method, &replay))
                .is_err();
            assert!(refused, "{name}: garbage was read as a request");
            assert_eq!(replay.len(), 0, "{name}: salts kept");
            if method.method_2022().is_some() {
                let users = [Identified::new(vec![1; 16])];
                let refused = runtime
                    .block_on(read_request_multi(
                        &mut &garbage[..],
                        &method,
                        &replay,
                        &users,
                    ))
                    .is_err();
                assert!(refused, "{name}: garbage was read as a multi-user request");
                assert_eq!(
                    replay.len(),
                    0,
                    "{name}: salts kept by the multi-user server"
                );
            }
        }
    }
}
