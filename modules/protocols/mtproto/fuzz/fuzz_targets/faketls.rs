//! A fake-TLS ClientHello signed the way an MTProto client signs it, then damaged: the HMAC covers
//! the whole record, so only the time in the last four bytes of the random may move without
//! breaking it, and what it does to the clock check is predictable. A signed hello gets a
//! signed answer. Records that follow go through the record layer cut at arbitrary points, and
//! what comes out must not depend on the cuts.

#![no_main]

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::Stream;
use ours_mod_mtproto::faketls::{HEADER, Hello, MAX_PLAINTEXT, Records, hello_length, hmac};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

const NOW: u64 = 1_700_000_000;
const RANDOM: std::ops::Range<usize> = 11..43;
const SECRET: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

#[derive(Arbitrary, Debug)]
struct Frame {
    kind: u8,
    version: u8,
    long: bool,
    payload: Vec<u8>,
}

#[derive(Arbitrary, Debug)]
struct Input {
    skew: i16,
    session_id: Vec<u8>,
    tail: Vec<u8>,
    damage: Vec<(u16, u8)>,
    cut: Option<u16>,
    frames: Vec<Frame>,
    end: Vec<u8>,
    chunks: Vec<u8>,
    raw: Vec<u8>,
}

fn hello(input: &Input) -> Vec<u8> {
    let session_id = &input.session_id[..input.session_id.len().min(32)];
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0; 32]);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&input.tail[..input.tail.len().min(300)]);
    let mut record = vec![0x16, 3, 1];
    record.extend_from_slice(&(body.len() as u16 + 4).to_be_bytes());
    record.push(1);
    record.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    record.extend_from_slice(&body);
    let mac = hmac(&SECRET, &[&record]);
    let time = (NOW as i64 + i64::from(input.skew)) as u32;
    record[RANDOM].copy_from_slice(&mac);
    for (i, byte) in time.to_le_bytes().into_iter().enumerate() {
        record[RANDOM.start + 28 + i] ^= byte;
    }
    record
}

fn hello_checks(input: &Input) {
    let record = hello(input);
    let hello = Hello::parse(&record).expect("a well-formed hello");
    let fresh = i64::from(input.skew).abs() <= 120;
    assert_eq!(hello.signed_by(&SECRET, NOW), fresh);
    assert!(!hello.signed_by(&[1; 16], NOW));

    let answer = hello.answer(&SECRET).unwrap();
    let mut zeroed = answer.clone();
    zeroed[RANDOM].fill(0);
    assert_eq!(answer[RANDOM], hmac(&SECRET, &[&hello.random, &zeroed]));
    let id = &input.session_id[..input.session_id.len().min(32)];
    assert_eq!(usize::from(answer[43]), id.len());
    assert_eq!(&answer[44..44 + id.len()], id);

    let mut damaged = record.clone();
    for &(at, xor) in input.damage.iter().take(8) {
        let at = usize::from(at) % damaged.len();
        damaged[at] ^= xor;
    }
    if let Some(cut) = input.cut {
        damaged.truncate(usize::from(cut) % damaged.len());
    }
    let Some(hit) = Hello::parse(&damaged) else {
        return;
    };
    let time_only = damaged.len() == record.len()
        && damaged[..RANDOM.start + 28] == record[..RANDOM.start + 28]
        && damaged[RANDOM.start + 32..] == record[RANDOM.start + 32..];
    let accepted = hit.signed_by(&SECRET, NOW);
    if !time_only {
        assert!(!accepted, "a changed hello was accepted");
        return;
    }
    let mac = hmac(&SECRET, &[&record_zeroed(&record)]);
    let mut time = [0u8; 4];
    for (i, byte) in time.iter_mut().enumerate() {
        *byte = damaged[RANDOM.start + 28 + i] ^ mac[28 + i];
    }
    let seen = u64::from(u32::from_le_bytes(time));
    assert_eq!(accepted, NOW.abs_diff(seen) <= 120);
}

fn record_zeroed(record: &[u8]) -> Vec<u8> {
    let mut zeroed = record.to_vec();
    zeroed[RANDOM].fill(0);
    zeroed
}

/// Reads `data` in the given chunk sizes, then ends.
struct Scripted {
    data: Vec<u8>,
    at: usize,
    chunks: Vec<u8>,
    turn: usize,
}

impl AsyncRead for Scripted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let size = this
            .chunks
            .get(this.turn % this.chunks.len().max(1))
            .map_or(usize::MAX, |&size| usize::from(size).max(1));
        this.turn += 1;
        let n = buf.remaining().min(size).min(this.data.len() - this.at);
        buf.put_slice(&this.data[this.at..this.at + n]);
        this.at += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Scripted {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// What the layer should give for `wire`, taken record by record: the payloads up to the first
/// refused record or the cut, and whether the stream ended cleanly.
fn model(wire: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut at = 0;
    while at < wire.len() {
        let Some(head) = wire.get(at..at + HEADER) else {
            return (out, false);
        };
        let length = usize::from(u16::from_be_bytes([head[3], head[4]]));
        if !matches!(head[0], 0x17 | 0x14) || head[1..3] != [3, 3] || length > MAX_PLAINTEXT + 256 {
            return (out, false);
        }
        at += HEADER;
        let body = &wire[at..wire.len().min(at + length)];
        if head[0] == 0x17 {
            out.extend_from_slice(body);
        }
        if body.len() < length {
            return (out, false);
        }
        at += length;
    }
    (out, true)
}

async fn read_through(wire: &[u8], chunks: &[u8]) -> (Vec<u8>, bool) {
    let io = Scripted {
        data: wire.to_vec(),
        at: 0,
        chunks: chunks.to_vec(),
        turn: 0,
    };
    let mut records = Records::new(Stream::Boxed(Box::new(io)));
    let mut out = Vec::new();
    let mut buf = [0u8; 61];
    loop {
        match records.read(&mut buf).await {
            Ok(0) => return (out, true),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => return (out, false),
        }
    }
}

fn record_checks(input: &Input) {
    let mut wire = Vec::new();
    let mut payload = Vec::new();
    for frame in input.frames.iter().take(16) {
        let length = if frame.long {
            frame.payload.len()
        } else {
            frame.payload.len().min(MAX_PLAINTEXT)
        };
        let kind = [0x17, 0x17, 0x14, 0x16][usize::from(frame.kind) % 4];
        let version = [3, 3, 3, 1][usize::from(frame.version) % 4];
        wire.extend_from_slice(&[kind, 3, version]);
        wire.extend_from_slice(&(length as u16).to_be_bytes());
        wire.extend_from_slice(&frame.payload[..length]);
        if kind == 0x17 && version == 3 {
            payload.extend_from_slice(&frame.payload[..length]);
        }
    }
    wire.extend_from_slice(&input.end[..input.end.len().min(8)]);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let (reference, clean) = model(&wire);
    let (whole, whole_clean) = runtime.block_on(read_through(&wire, &[]));
    let (cut, cut_clean) = runtime.block_on(read_through(&wire, &input.chunks));
    assert_eq!(whole_clean, clean);
    assert_eq!(cut_clean, clean, "the end depends on the cuts");
    if clean {
        assert_eq!(whole, reference);
        assert_eq!(cut, reference, "the payload depends on the cuts");
    } else {
        assert!(reference.starts_with(&whole) && reference.starts_with(&cut));
    }
    if clean && input.end.is_empty() {
        assert_eq!(reference, payload);
    }
}

fuzz_target!(|input: Input| {
    hello_checks(&input);
    record_checks(&input);

    let data = &input.raw[..];
    if let Some(length) = data.first_chunk::<HEADER>().and_then(hello_length) {
        assert!(length <= MAX_PLAINTEXT);
    }
    if let Some(hello) = Hello::parse(data) {
        hello.signed_by(&SECRET, NOW);
        hello.answer(&SECRET).expect("an answer needs only random");
    }
});
