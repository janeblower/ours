//! The TLS that MTProto's `ee` secrets put on: a ClientHello whose random is an HMAC of the hello
//! under the secret with the time folded into its last bytes, a ServerHello signed the same way
//! over the client's random, and then records that only frame what obfuscated2 already encrypts.

use ours_api::lock;
use std::collections::HashSet;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use ours_api::Stream;
use ours_bufpool::Buf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const HEADER: usize = 5;
/// The largest record a hello may come in, and the largest payload written in one.
pub const MAX_PLAINTEXT: usize = 1 << 14;
/// What a peer's record may carry: TLS 1.3's ciphertext bound.
const MAX_RECORD: usize = MAX_PLAINTEXT + 256;
/// Where the random of a hello record is: after the record and handshake headers and the version.
const RANDOM: std::ops::Range<usize> = 11..43;
/// How far a client's clock may be from ours, as Telegram's MTProxy allows.
const SKEW: u64 = 120;

const HANDSHAKE: u8 = 0x16;
const CHANGE_CIPHER_SPEC: u8 = 0x14;
const APPLICATION_DATA: u8 = 0x17;

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

/// The header of an application record carrying `length` bytes.
pub fn record_header(length: usize) -> [u8; HEADER] {
    let [high, low] = (length as u16).to_be_bytes();
    [APPLICATION_DATA, 3, 3, high, low]
}

fn random(bytes: &mut [u8]) -> io::Result<()> {
    getrandom::fill(bytes).map_err(|error| io::Error::other(format!("random: {error}")))
}

pub fn hmac(secret: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The length of a record whose header `header` is, if it may be a ClientHello.
pub fn hello_length(header: &[u8; HEADER]) -> Option<usize> {
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    (header[..3] == [HANDSHAKE, 3, 1] && length <= MAX_PLAINTEXT).then_some(length)
}

pub struct Hello {
    /// The record with its random zeroed, as the HMAC covers it.
    zeroed: Vec<u8>,
    pub random: [u8; 32],
    session_id: Vec<u8>,
}

impl Hello {
    /// A ClientHello record, header included, as far as its session ID.
    pub fn parse(record: &[u8]) -> Option<Hello> {
        if record.get(HEADER) != Some(&1) {
            return None;
        }
        let random: [u8; 32] = record.get(RANDOM)?.try_into().ok()?;
        let length = usize::from(*record.get(RANDOM.end)?);
        let session_id = record.get(RANDOM.end + 1..RANDOM.end + 1 + length)?;
        if length > 32 {
            return None;
        }
        let mut zeroed = record.to_vec();
        zeroed[RANDOM].fill(0);
        Some(Hello {
            session_id: session_id.to_vec(),
            zeroed,
            random,
        })
    }

    /// Whether `secret` signed the hello, `now` seconds after the epoch.
    pub fn signed_by(&self, secret: &[u8; 16], now: u64) -> bool {
        let mac = hmac(secret, &[&self.zeroed]);
        if !bool::from(self.random[..28].ct_eq(&mac[..28])) {
            return false;
        }
        let mut time = [0u8; 4];
        for (i, byte) in time.iter_mut().enumerate() {
            *byte = self.random[28 + i] ^ mac[28 + i];
        }
        now.abs_diff(u64::from(u32::from_le_bytes(time))) <= SKEW
    }

    /// A TLS 1.3 server's first flight for the hello: ServerHello, ChangeCipherSpec and what
    /// stands for the encrypted rest, with the random signed over the client's.
    pub fn answer(&self, secret: &[u8; 16]) -> io::Result<Vec<u8>> {
        let mut key_share = [0u8; 32];
        let mut size = [0u8; 2];
        random(&mut key_share)?;
        random(&mut size)?;
        key_share[31] &= 0x7f;
        let mut body = Vec::with_capacity(128);
        body.extend_from_slice(&[3, 3]);
        body.extend_from_slice(&[0; 32]);
        body.push(self.session_id.len() as u8);
        body.extend_from_slice(&self.session_id);
        // TLS_AES_128_GCM_SHA256, no compression, then key_share for X25519 and
        // supported_versions with TLS 1.3.
        body.extend_from_slice(&[0x13, 0x01, 0, 0, 46]);
        body.extend_from_slice(&[0x00, 0x33, 0, 36, 0x00, 0x1d, 0, 32]);
        body.extend_from_slice(&key_share);
        body.extend_from_slice(&[0x00, 0x2b, 0, 2, 3, 4]);
        let mut answer = Vec::with_capacity(4096 + 256);
        answer.extend_from_slice(&[HANDSHAKE, 3, 3]);
        answer.extend_from_slice(&(body.len() as u16 + 4).to_be_bytes());
        answer.push(2);
        answer.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        answer.extend_from_slice(&body);
        answer.extend_from_slice(&[CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]);
        // As large as a certificate chain is.
        let length = 2048 + usize::from(u16::from_le_bytes(size) % 2048);
        answer.extend_from_slice(&[APPLICATION_DATA, 3, 3]);
        answer.extend_from_slice(&(length as u16).to_be_bytes());
        let start = answer.len();
        answer.resize(start + length, 0);
        random(&mut answer[start..])?;
        let mac = hmac(secret, &[&self.random, &answer]);
        answer[RANDOM].copy_from_slice(&mac);
        Ok(answer)
    }
}

/// The randoms of the hellos accepted lately. A hello is good for `SKEW` either side of its time,
/// so a random kept for twice that cannot come back; the sets turn over at that age.
pub struct Seen {
    sets: Mutex<Sets>,
}

struct Sets {
    current: HashSet<[u8; 32]>,
    previous: HashSet<[u8; 32]>,
    since: Instant,
}

impl Seen {
    pub(crate) fn new() -> Seen {
        Seen {
            sets: Mutex::new(Sets {
                current: HashSet::new(),
                previous: HashSet::new(),
                since: Instant::now(),
            }),
        }
    }

    /// Keeps `random`; false if it was kept already.
    pub fn insert(&self, random: [u8; 32]) -> bool {
        let mut sets = lock(&self.sets);
        if sets.since.elapsed() >= Duration::from_secs(2 * SKEW) {
            sets.previous = std::mem::take(&mut sets.current);
            sets.since = Instant::now();
        }
        !sets.previous.contains(&random) && sets.current.insert(random)
    }
}

/// A connection after the handshake: application records each way. Reads give their payloads,
/// opened in the buffer they are read into; writes are queued framed and go out in
/// [`Records::poll_send`].
pub struct Records {
    pub inner: Stream,
    /// Of the record being read, what is still to come; 0 between records.
    left: usize,
    /// The record being read is a ChangeCipherSpec, to pass over.
    skip: bool,
    /// A header split across reads.
    head: [u8; HEADER],
    have: usize,
    /// Records written through `AsyncWrite`, framed in a copy.
    queue: Vec<u8>,
    queued: usize,
    /// Records framed where they were read, in a buffer taken whole.
    lent: Option<Buf>,
    lent_sent: usize,
}

impl Records {
    pub fn new(inner: Stream) -> Records {
        Records {
            inner,
            left: 0,
            skip: false,
            head: [0; HEADER],
            have: 0,
            queue: Vec::new(),
            queued: 0,
            lent: None,
            lent_sent: 0,
        }
    }

    /// Takes `raw`, the next bytes of the connection, and pushes the ranges of it that hold
    /// payload to `data`. A record may end in a later read: its payload is given as it comes.
    pub fn open(&mut self, raw: &[u8], data: &mut Vec<Range<usize>>) -> io::Result<()> {
        let mut at = 0;
        while at < raw.len() {
            if self.left > 0 {
                let n = self.left.min(raw.len() - at);
                if !self.skip {
                    data.push(at..at + n);
                }
                at += n;
                self.left -= n;
                continue;
            }
            let n = (HEADER - self.have).min(raw.len() - at);
            self.head[self.have..self.have + n].copy_from_slice(&raw[at..at + n]);
            self.have += n;
            at += n;
            if self.have < HEADER {
                break;
            }
            self.have = 0;
            let length = usize::from(u16::from_be_bytes([self.head[3], self.head[4]]));
            self.skip = match self.head[0] {
                APPLICATION_DATA => false,
                CHANGE_CIPHER_SPEC => true,
                _ => return Err(invalid("unexpected TLS record")),
            };
            if self.head[1..3] != [3, 3] || length > MAX_RECORD {
                return Err(invalid("bad TLS record"));
            }
            self.left = length;
        }
        Ok(())
    }

    /// What the end of the connection means here: clean between records only.
    pub fn end(&self) -> io::Result<()> {
        if self.left == 0 && self.have == 0 {
            Ok(())
        } else {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }

    /// Frames `data`, at most [`MAX_PLAINTEXT`], after what is queued, and gives the payload
    /// in place to encrypt.
    pub fn push(&mut self, data: &[u8]) -> &mut [u8] {
        let start = self.queue.len() + HEADER;
        self.queue.extend_from_slice(&record_header(data.len()));
        self.queue.extend_from_slice(data);
        &mut self.queue[start..]
    }

    /// Queues `buf`, records already framed and encrypted, to be sent as it is.
    pub fn lend(&mut self, buf: Buf) {
        self.lent = Some(buf);
        self.lent_sent = 0;
    }

    /// Whether written records wait to be sent.
    pub fn unsent(&self) -> bool {
        self.queued < self.queue.len() || self.lent.is_some()
    }

    pub fn take_unsent(&mut self) -> Vec<u8> {
        let mut unsent = self.queue.split_off(self.queued);
        if let Some(buf) = self.lent.take() {
            unsent.extend_from_slice(&buf[self.lent_sent..]);
        }
        self.queue.clear();
        self.queued = 0;
        unsent
    }

    pub fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(ours_api::stream::poll_drain(
            &mut self.inner,
            cx,
            &mut self.queue,
            &mut self.queued
        ))?;
        if let Some(buf) = &self.lent {
            while self.lent_sent < buf.len() {
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &buf[self.lent_sent..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.lent_sent += n;
            }
            self.lent = None;
        }
        Poll::Ready(Ok(()))
    }

    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    pub fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Reads the connection into the caller's buffer and moves the payloads to its front: nothing
/// past what the caller has room for is taken from the connection.
impl AsyncRead for Records {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut data = Vec::new();
        loop {
            let unfilled = buf.initialize_unfilled();
            if unfilled.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let mut raw = ReadBuf::new(unfilled);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut raw))?;
            let n = raw.filled().len();
            if n == 0 {
                return Poll::Ready(this.end());
            }
            data.clear();
            this.open(&unfilled[..n], &mut data)?;
            let mut payload = 0;
            for range in &data {
                unfilled.copy_within(range.clone(), payload);
                payload += range.len();
            }
            if payload > 0 {
                buf.advance(payload);
                return Poll::Ready(Ok(()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records split at every point come out as the payloads they carry, ChangeCipherSpec left out.
    #[test]
    fn opens_records_split_anywhere() {
        let mut wire = vec![CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1];
        let mut payload = Vec::new();
        for (i, length) in [3usize, 0, 700, 1].into_iter().enumerate() {
            wire.extend_from_slice(&[APPLICATION_DATA, 3, 3]);
            wire.extend_from_slice(&(length as u16).to_be_bytes());
            let body: Vec<u8> = (0..length).map(|j| (i * 31 + j) as u8).collect();
            wire.extend_from_slice(&body);
            payload.extend_from_slice(&body);
        }
        for split in [1, 2, 4, 5, 7, 64, wire.len()] {
            let mut records = Records::new(Stream::Boxed(Box::new(tokio::io::duplex(1).0)));
            let mut opened = Vec::new();
            for chunk in wire.chunks(split) {
                let mut data = Vec::new();
                records.open(chunk, &mut data).unwrap();
                for range in data {
                    opened.extend_from_slice(&chunk[range]);
                }
            }
            assert_eq!(opened, payload, "split every {split} bytes");
            records.end().unwrap();
        }
    }

    fn hello(secret: &[u8; 16], time: u32) -> Vec<u8> {
        let mut record = vec![HANDSHAKE, 3, 1, 0, 71, 1, 0, 0, 67, 3, 3];
        record.extend_from_slice(&[0; 32]);
        record.push(32);
        record.resize(HEADER + 71, 9);
        let mut random = hmac(secret, &[&record]);
        for (byte, time) in random[28..].iter_mut().zip(time.to_le_bytes()) {
            *byte ^= time;
        }
        record[RANDOM].copy_from_slice(&random);
        record
    }

    #[test]
    fn a_hello_is_good_for_two_minutes_either_side() {
        let (secret, time) = ([1; 16], 1_700_000_000u64);
        let hello = Hello::parse(&hello(&secret, time as u32)).unwrap();
        for (now, good) in [
            (time - 121, false),
            (time - 120, true),
            (time + 120, true),
            (time + 121, false),
        ] {
            assert_eq!(hello.signed_by(&secret, now), good, "{now}");
        }
        assert!(!hello.signed_by(&[2; 16], time));
        for at in 0..28 {
            let mut record = self::hello(&secret, time as u32);
            record[RANDOM.start + at] ^= 1;
            assert!(
                !Hello::parse(&record).unwrap().signed_by(&secret, time),
                "byte {at} of the signature is not checked"
            );
        }
    }

    /// A random stays known through one turn of the sets, which is as long as its hello can be
    /// good, and is let go at the next.
    #[test]
    fn a_random_is_kept_while_its_hello_is_good() {
        let seen = Seen::new();
        let age = || lock(&seen.sets).since -= Duration::from_secs(2 * SKEW);
        assert!(seen.insert([1; 32]));
        assert!(!seen.insert([1; 32]));
        age();
        assert!(!seen.insert([1; 32]), "forgotten at the first turn");
        age();
        assert!(seen.insert([1; 32]), "kept for ever");
    }

    #[test]
    fn records_tls_would_not_send_are_refused() {
        let open = |bytes: &[u8]| {
            let mut records = Records::new(Stream::Boxed(Box::new(tokio::io::duplex(1).0)));
            records.open(bytes, &mut Vec::new()).map(|()| records)
        };
        for header in [
            [HANDSHAKE, 3, 3, 0, 1],
            [APPLICATION_DATA, 3, 1, 0, 1],
            [APPLICATION_DATA, 3, 3, 0x41, 1],
        ] {
            assert!(open(&header).is_err(), "{header:?}");
        }
        for (cut, clean) in [(0, true), (3, false), (5, false), (6, false), (7, true)] {
            let records = open(&[APPLICATION_DATA, 3, 3, 0, 2, 8, 9][..cut]).unwrap();
            assert_eq!(records.end().is_ok(), clean, "an end after {cut} bytes");
        }
        assert!(open(&[APPLICATION_DATA, 3, 3, 0x41, 0]).is_ok());
    }
}
