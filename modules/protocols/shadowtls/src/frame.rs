//! TLS records as the protocol sees them: whole, by their five-byte header.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use subtle::ConstantTimeEq;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, ReadBuf};

pub(crate) type HmacSha1 = Hmac<Sha1>;

pub(crate) const HEADER: usize = 5;
pub(crate) const HMAC: usize = 4;
pub(crate) const RANDOM: usize = 32;
pub(crate) const SESSION_ID: usize = 32;

pub(crate) const CHANGE_CIPHER_SPEC: u8 = 20;
pub(crate) const ALERT: u8 = 21;
pub(crate) const HANDSHAKE: u8 = 22;
pub(crate) const APPLICATION_DATA: u8 = 23;

const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
/// Past the record header, the handshake type, its length and the version.
const RANDOM_AT: usize = HEADER + 1 + 3 + 2;
const SESSION_ID_LENGTH_AT: usize = RANDOM_AT + RANDOM;

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

pub(crate) fn hmac(password: &str) -> HmacSha1 {
    HmacSha1::new_from_slice(password.as_bytes()).expect("HMAC takes a key of any length")
}

/// The first `N` bytes of the HMAC so far, which goes on.
pub(crate) fn sum<const N: usize>(hmac: &HmacSha1) -> [u8; N] {
    let mut sum = [0u8; N];
    sum.copy_from_slice(&hmac.clone().finalize().into_bytes()[..N]);
    sum
}

pub(crate) fn kdf(password: &str, server_random: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    hasher.update(server_random);
    hasher.finalize().to_vec()
}

pub(crate) fn xor(data: &mut [u8], key: &[u8]) {
    for (index, byte) in data.iter_mut().enumerate() {
        *byte ^= key[index % key.len()];
    }
}

/// Records out of a stream, keeping what was read past the last one. `next` may be dropped
/// while it waits: what arrived stays for the next call.
#[derive(Default)]
pub struct Frames {
    buffer: Vec<u8>,
}

impl Frames {
    pub fn with(buffer: Vec<u8>) -> Frames {
        Frames { buffer }
    }

    /// The next record, header included.
    pub async fn next<R: AsyncRead + Unpin>(&mut self, io: &mut R) -> io::Result<Vec<u8>> {
        std::future::poll_fn(|cx| self.poll_next(io, cx))
            .await?
            .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }

    /// Reads from `io` until a whole record is here; `None` at the end of the stream.
    pub fn poll_next<R: AsyncRead + Unpin>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<Vec<u8>>>> {
        loop {
            if let Some(frame) = self.take() {
                return Poll::Ready(Ok(Some(frame)));
            }
            let mut chunk = [0u8; 16 * 1024];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut *io).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(Ok(None));
            }
            self.buffer.extend_from_slice(read.filled());
        }
    }

    /// A whole record already read, if there is one.
    pub fn take(&mut self) -> Option<Vec<u8>> {
        let header = self.buffer.get(..HEADER)?;
        let length = HEADER + usize::from(u16::from_be_bytes([header[3], header[4]]));
        if self.buffer.len() < length {
            return None;
        }
        let rest = self.buffer.split_off(length);
        Some(std::mem::replace(&mut self.buffer, rest))
    }

    pub fn extend(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    /// What was read past the last record.
    pub fn into_rest(self) -> Vec<u8> {
        self.buffer
    }
}

/// The server name of the ClientHello in `frame`; empty when it names none.
pub fn server_name(frame: &[u8]) -> io::Result<String> {
    let short = || invalid("malformed client hello");
    if frame.len() < SESSION_ID_LENGTH_AT + 1
        || frame[0] != HANDSHAKE
        || frame[HEADER] != CLIENT_HELLO
    {
        return Err(short());
    }
    let mut at = SESSION_ID_LENGTH_AT;
    at += 1 + usize::from(frame[at]);
    let ciphers = frame.get(at..at + 2).ok_or_else(short)?;
    at += 2 + usize::from(u16::from_be_bytes([ciphers[0], ciphers[1]]));
    at += 1 + usize::from(*frame.get(at).ok_or_else(short)?);
    let Some(length) = frame.get(at..at + 2) else {
        return Ok(String::new());
    };
    let end = at + 2 + usize::from(u16::from_be_bytes([length[0], length[1]]));
    at += 2;
    let extensions = frame.get(..end).ok_or_else(short)?;
    while let Some(head) = extensions.get(at..at + 4) {
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let body = extensions.get(at + 4..at + 4 + length).ok_or_else(short)?;
        if kind == 0 {
            // A list length, then entries of a type byte and a length-prefixed name.
            let name = body
                .get(5..)
                .filter(|_| body.get(2) == Some(&0))
                .ok_or_else(short)?;
            let length = usize::from(u16::from_be_bytes([body[3], body[4]]));
            let name = name.get(..length).ok_or_else(short)?;
            return String::from_utf8(name.to_vec()).map_err(|_| short());
        }
        at += 4 + length;
    }
    Ok(String::new())
}

/// The index of the user whose password signed the ClientHello in `frame`.
pub fn verify_client_hello(frame: &[u8], passwords: &[String]) -> io::Result<usize> {
    const HMAC_AT: usize = SESSION_ID_LENGTH_AT + 1 + SESSION_ID - HMAC;
    if frame.len() < SESSION_ID_LENGTH_AT + 1 + SESSION_ID {
        return Err(io::ErrorKind::UnexpectedEof.into());
    } else if frame[0] != HANDSHAKE {
        return Err(invalid("unexpected record type"));
    } else if frame[HEADER] != CLIENT_HELLO {
        return Err(invalid("unexpected handshake type"));
    } else if usize::from(frame[SESSION_ID_LENGTH_AT]) != SESSION_ID {
        return Err(invalid("unexpected session id length"));
    }
    for (index, password) in passwords.iter().enumerate() {
        let mut hmac = hmac(password);
        hmac.update(&frame[HEADER..HMAC_AT]);
        hmac.update(&[0; HMAC]);
        hmac.update(&frame[HMAC_AT + HMAC..]);
        if bool::from(sum::<HMAC>(&hmac).ct_eq(&frame[HMAC_AT..HMAC_AT + HMAC])) {
            return Ok(index);
        }
    }
    Err(invalid("hmac mismatch"))
}

/// Signs a ClientHello, a handshake message whose session ID is zeros, into `session_id`.
pub fn sign_client_hello(password: &str, hello: &[u8], session_id: &mut [u8; SESSION_ID]) {
    const SESSION_ID_AT: usize = 1 + 3 + 2 + RANDOM + 1;
    use rand_core::Rng;
    rand_core::UnwrapErr(getrandom::SysRng).fill_bytes(&mut session_id[..SESSION_ID - HMAC]);
    session_id[SESSION_ID - HMAC..].fill(0);
    let Some(after) = hello.get(SESSION_ID_AT + SESSION_ID..) else {
        return;
    };
    let mut hmac = hmac(password);
    hmac.update(&hello[..SESSION_ID_AT]);
    hmac.update(session_id);
    hmac.update(after);
    session_id[SESSION_ID - HMAC..].copy_from_slice(&sum::<HMAC>(&hmac));
}

/// The random of the ServerHello in `frame`, if it is one.
pub fn server_random(frame: &[u8]) -> Option<[u8; RANDOM]> {
    if frame.len() < RANDOM_AT + RANDOM || frame[0] != HANDSHAKE || frame[HEADER] != SERVER_HELLO {
        return None;
    }
    frame[RANDOM_AT..RANDOM_AT + RANDOM].try_into().ok()
}

/// Whether the ServerHello in `frame` selects TLS 1.3 in supported_versions.
pub fn selects_tls13(frame: &[u8]) -> bool {
    let Some(&session_id) = frame.get(SESSION_ID_LENGTH_AT) else {
        return false;
    };
    // The session ID, then the cipher suite and the compression method.
    let mut at = SESSION_ID_LENGTH_AT + 1 + usize::from(session_id) + 3;
    if frame.get(at..at + 2).is_none() {
        return false;
    }
    at += 2;
    while let Some(head) = frame.get(at..at + 4) {
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
        if kind == 43 {
            return length == 2 && frame.get(at + 4..at + 6) == Some(&[0x03, 0x04]);
        }
        at += 4 + length;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello(name: &str, session_id: [u8; 32]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.push(32);
        body.extend_from_slice(&session_id);
        body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
        let mut extensions = vec![0, 43, 0, 3, 2, 3, 4];
        if !name.is_empty() {
            let length = name.len() as u16;
            extensions.extend_from_slice(&[0, 0]);
            extensions.extend_from_slice(&(length + 5).to_be_bytes());
            extensions.extend_from_slice(&(length + 3).to_be_bytes());
            extensions.push(0);
            extensions.extend_from_slice(&length.to_be_bytes());
            extensions.extend_from_slice(name.as_bytes());
        }
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut message = vec![CLIENT_HELLO, 0];
        message.extend_from_slice(&(body.len() as u16).to_be_bytes());
        message.extend_from_slice(&body);
        message
    }

    fn record(message: &[u8]) -> Vec<u8> {
        let mut frame = vec![HANDSHAKE, 3, 1];
        frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
        frame.extend_from_slice(message);
        frame
    }

    /// A ClientHello or ServerHello record, truncated or garbled, is refused or read within itself.
    #[test]
    fn hostile_hellos_are_errors() {
        let passwords = ["secret".to_string()];
        let unsigned = client_hello("example.com", [0; 32]);
        let mut session_id = [0u8; 32];
        sign_client_hello("secret", &unsigned, &mut session_id);
        ours_testkit::hostile_inputs(&record(&client_hello("example.com", session_id)), |frame| {
            let _ = verify_client_hello(frame, &passwords);
            let _ = server_name(frame);
        });
        let mut server_hello = client_hello("", [9; 32]);
        server_hello[0] = SERVER_HELLO;
        ours_testkit::hostile_inputs(&record(&server_hello), |frame| {
            let _ = server_random(frame);
            let _ = selects_tls13(frame);
        });
        let mut frames = Frames::default();
        ours_testkit::hostile_inputs(&record(&server_hello), |bytes| {
            frames.extend(bytes);
            while frames.take().is_some() {}
        });
    }

    #[test]
    fn a_signed_hello_names_its_user_and_its_server() {
        let unsigned = client_hello("example.com", [0; 32]);
        let mut session_id = [0u8; 32];
        sign_client_hello("secret", &unsigned, &mut session_id);
        let frame = record(&client_hello("example.com", session_id));
        let passwords = ["other".to_string(), "secret".to_string()];
        assert_eq!(verify_client_hello(&frame, &passwords).unwrap(), 1);
        assert!(verify_client_hello(&frame, &passwords[..1]).is_err());
        assert_eq!(server_name(&frame).unwrap(), "example.com");
        assert_eq!(
            server_name(&record(&client_hello("", [0; 32]))).unwrap(),
            ""
        );
        assert!(server_name(&frame[..40]).is_err());
    }

    #[tokio::test]
    async fn frames_come_out_whole_and_the_rest_is_kept() {
        let mut bytes = record(&[1, 2, 3]);
        bytes.extend_from_slice(&record(&[4; 300]));
        bytes.extend_from_slice(&[9, 9]);
        let mut frames = Frames::default();
        let mut io = &bytes[..];
        assert_eq!(frames.next(&mut io).await.unwrap().len(), HEADER + 3);
        assert_eq!(frames.next(&mut io).await.unwrap().len(), HEADER + 300);
        assert!(frames.next(&mut io).await.is_err());
        assert_eq!(frames.into_rest(), [9, 9]);
    }
}
