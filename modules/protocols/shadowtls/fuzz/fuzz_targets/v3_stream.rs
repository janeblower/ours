//! A v3 client writing to a v3 server under one password. What the server reads of the records
//! the client's own stream wrote is the payload, whole, however the bytes arrive; after damage,
//! a cut, a repeated or a dropped record, it is exactly the payload of the records that came
//! through unchanged before the first difference, and then an error or the end.

#![no_main]

use std::cell::RefCell;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_mod_shadowtls::v3::{VerifiedStream, chains};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

#[derive(Arbitrary, Debug)]
struct Input {
    random: [u8; 32],
    writes: Vec<Vec<u8>>,
    damage: Vec<(u32, u8)>,
    cut: Option<u32>,
    repeat: Option<u8>,
    drop: Option<u8>,
    chunks: Vec<u8>,
    rest: u16,
}

/// Reads `data` in the given chunk sizes; what is written to it is kept.
struct Scripted {
    data: Vec<u8>,
    at: usize,
    chunks: Vec<u8>,
    turn: usize,
    written: Rc<RefCell<Vec<u8>>>,
}

impl Scripted {
    fn new(data: Vec<u8>, chunks: Vec<u8>, written: Rc<RefCell<Vec<u8>>>) -> Scripted {
        Scripted {
            data,
            at: 0,
            chunks,
            turn: 0,
            written,
        }
    }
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
        self.written.borrow_mut().extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn read_all(stream: &mut VerifiedStream<Scripted>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 97];
    while let Ok(n) = stream.read(&mut buf).await {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

async fn run(input: Input) {
    let password = "secret";
    let (client_add, client_verify) = chains(password, &input.random, true);
    let sent = Rc::new(RefCell::new(Vec::new()));
    let mut client = VerifiedStream::new(
        Scripted::new(Vec::new(), Vec::new(), Rc::clone(&sent)),
        Vec::new(),
        Vec::new(),
        client_add,
        client_verify,
        None,
    );
    let mut records = Vec::new();
    for write in input
        .writes
        .iter()
        .take(8)
        .filter(|write| !write.is_empty())
    {
        client.write_all(write).await.unwrap();
    }
    let wire = sent.borrow().clone();
    let mut at = 0;
    while at < wire.len() {
        let length = usize::from(u16::from_be_bytes([wire[at + 3], wire[at + 4]]));
        records.push((at, at + 5 + length));
        at += 5 + length;
    }
    let expected: Vec<u8> = input.writes.iter().take(8).flatten().copied().collect();

    let serve = |bytes: Vec<u8>| {
        let (add, verify) = chains(password, &input.random, false);
        let rest = usize::from(input.rest).min(bytes.len());
        let (head, tail) = bytes.split_at(rest);
        VerifiedStream::new(
            Scripted::new(tail.to_vec(), input.chunks.clone(), Rc::default()),
            head.to_vec(),
            Vec::new(),
            add,
            verify,
            None,
        )
    };
    assert_eq!(read_all(&mut serve(wire.clone())).await, expected);

    let mut changed = wire.clone();
    for &(at, xor) in input.damage.iter().take(4) {
        if !changed.is_empty() {
            let at = at as usize % changed.len();
            changed[at] ^= xor;
        }
    }
    if let Some(index) = input.drop.filter(|_| !records.is_empty()) {
        let (from, to) = records[usize::from(index) % records.len()];
        changed.drain(from..to);
    }
    if let Some(index) = input.repeat.filter(|_| !records.is_empty()) {
        let (from, to) = records[usize::from(index) % records.len()];
        let copy = wire[from..to].to_vec();
        changed.splice(to.min(changed.len())..to.min(changed.len()), copy);
    }
    if let Some(cut) = input.cut {
        changed.truncate(cut as usize % (changed.len() + 1));
    }
    let first_diff = changed
        .iter()
        .zip(&wire)
        .position(|(a, b)| a != b)
        .unwrap_or(changed.len().min(wire.len()));
    let mut delivered = 0;
    for &(from, to) in &records {
        if to <= first_diff {
            delivered += to - from - 5 - 4;
        }
    }
    let out = read_all(&mut serve(changed)).await;
    assert_eq!(out, expected[..delivered]);
}

fuzz_target!(|input: Input| {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(run(input));
});
