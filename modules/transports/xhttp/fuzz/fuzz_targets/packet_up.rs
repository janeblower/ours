//! Uploads packets as separate POST requests over HTTP/1.1 connections or the streams of one
//! HTTP/2 connection, with sequence numbers the input picks: in order, ahead of a gap, repeated,
//! or huge. A download opens the session. The connection it made reads the packets from sequence
//! 0 up to the first one that never came, each upload that was taken is answered 200 once and its
//! repeats are refused, and the server reads no more of the packets behind a gap than it keeps.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::Stream;
use ours_h2::{frame, hpack};
use ours_mod_transport_xhttp::{Config, Server};
use ours_transport_api::{ServerTransport, Setup};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

#[derive(Arbitrary, Debug)]
enum Seq {
    InOrder,
    Ahead(u8),
    Repeat(u8),
    Huge(u64),
}

#[derive(Arbitrary, Debug)]
struct Op {
    seq: Seq,
    data: Vec<u8>,
    padding: u8,
}

#[derive(Arbitrary, Debug)]
struct Input {
    h2: bool,
    chunked: bool,
    buffered: u8,
    download_at: u8,
    ops: Vec<Op>,
}

const MAX_POST: usize = 64;
const PIPE: usize = 4096;

fn path(seq: u64) -> String {
    format!("/x/abc/{seq}")
}

fn padding(n: u8) -> String {
    format!("http://h/x/?x_padding={}", "X".repeat(100 + usize::from(n)))
}

fn h1_request(line: &str, body: Option<&[u8]>, chunked: bool, pad: u8) -> Vec<u8> {
    let mut out = format!(
        "{line} HTTP/1.1\r\nHost: h\r\nReferer: {}\r\n",
        padding(pad)
    )
    .into_bytes();
    match body {
        Some(body) if chunked => {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
            if !body.is_empty() {
                out.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
                out.extend_from_slice(body);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
        }
        Some(body) => {
            out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
            out.extend_from_slice(body);
        }
        None => out.extend_from_slice(b"\r\n"),
    }
    out
}

fn frame_out(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    frame::Head {
        len: payload.len() as u32,
        kind,
        flags,
        stream,
    }
    .put(out);
    out.extend_from_slice(payload);
}

fn h2_request(
    out: &mut Vec<u8>,
    stream: u32,
    method: &str,
    target: &str,
    body: Option<&[u8]>,
    pad: u8,
) {
    let mut block = Vec::new();
    for (name, value) in [
        (":method", method.to_string()),
        (":scheme", "http".into()),
        (":path", target.to_string()),
        (":authority", "h".into()),
        ("referer", padding(pad)),
    ] {
        hpack::encode(name.as_bytes(), value.as_bytes(), &mut block);
    }
    let end = if body.is_none() { frame::END_STREAM } else { 0 };
    frame_out(
        out,
        frame::HEADERS,
        frame::END_HEADERS | end,
        stream,
        &block,
    );
    if let Some(body) = body {
        frame_out(out, frame::DATA, frame::END_STREAM, stream, body);
    }
}

/// The streams the HTTP/2 server answered with 200, from the frames it wrote.
fn h2_answers(mut wire: &[u8]) -> Vec<(u32, bool)> {
    let mut out = Vec::new();
    while wire.len() >= frame::HEADER_LEN {
        let head = frame::Head::parse(wire[..frame::HEADER_LEN].try_into().unwrap());
        let end = frame::HEADER_LEN + head.len as usize;
        if wire.len() < end {
            break;
        }
        if head.kind == frame::HEADERS {
            // :status 200 is the first field, and the one static-table entry of it.
            out.push((head.stream, wire[frame::HEADER_LEN] == 0x88));
        }
        wire = &wire[end..];
    }
    out
}

fuzz_target!(|input: Input| {
    let mut seqs = Vec::new();
    let mut counter = 0u64;
    let mut packets: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut ops = Vec::new();
    let mut accepted = std::collections::BTreeSet::new();
    let buffered = [30, 1, 2, 4][usize::from(input.buffered & 3)];
    let held = MAX_POST * buffered.min(4);
    let (mut held_packets, mut held_bytes) = (0, 0);
    let download_at = usize::from(input.download_at) % (input.ops.len().min(24) + 1);
    for (at, op) in input.ops.iter().take(24).enumerate() {
        let seq = match op.seq {
            Seq::InOrder => {
                counter += 1;
                counter - 1
            }
            Seq::Ahead(k) => counter + 1 + u64::from(k % 8),
            Seq::Repeat(i) if !seqs.is_empty() => seqs[usize::from(i) % seqs.len()],
            Seq::Repeat(_) => 0,
            Seq::Huge(v) => v,
        };
        // Until the download claims the session a packet has a place only as the next one or
        // inside the window, and a request that finds none is refused instead of waiting.
        let fresh = !accepted.contains(&seq);
        let room =
            seq == 0 || (seq < buffered as u64 && held_packets < buffered && held_bytes < held);
        if fresh && (at >= download_at || room) {
            accepted.insert(seq);
            if at < download_at {
                held_packets += 1;
                held_bytes += op.data.len().min(MAX_POST);
            }
        }
        let data = packets
            .entry(seq)
            .or_insert_with(|| op.data[..op.data.len().min(MAX_POST)].to_vec())
            .clone();
        seqs.push(seq);
        ops.push((seq, data, op.padding));
    }
    let mut delivered = 0u64;
    while accepted.contains(&delivered) {
        delivered += 1;
    }
    let want: Vec<u8> = (0..delivered).flat_map(|s| packets[&s].clone()).collect();

    let server = Server::new(
        &Config {
            path: "/x".into(),
            mode: "packet-up".into(),
            posts: ours_mod_transport_xhttp::Posts {
                max_bytes: MAX_POST as u32,
                max_buffered: [0, 1, 2, 4][usize::from(input.buffered & 3)],
                ..Default::default()
            },
            ..Config::default()
        },
        &Setup::default(),
    )
    .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let peer = "127.0.0.1:1".parse().unwrap();
        let mut conns = Vec::new();
        let mut h2 = None;
        let mut connection = None;
        let mut taken_by_pipe = 0usize;
        let mut next_stream = 1u32;
        let mut streams = Vec::new();
        if input.h2 {
            let (near, mut far) = duplex(1 << 22);
            let mut incoming = server
                .accept_session(Stream::Boxed(Box::new(near)), peer)
                .await
                .unwrap();
            let mut wire = frame::PREFACE.to_vec();
            frame_out(&mut wire, frame::SETTINGS, 0, 0, &[]);
            for step in 0..=ops.len() {
                if step == download_at {
                    h2_request(&mut wire, next_stream, "GET", "/x/abc", None, 0);
                    next_stream += 2;
                    far.write_all(&std::mem::take(&mut wire)).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    connection = Some(incoming.receiver.recv().await.expect("a download").unwrap());
                }
                if step < ops.len() {
                    let (seq, data, pad) = &ops[step];
                    streams.push((next_stream, *seq));
                    h2_request(
                        &mut wire,
                        next_stream,
                        "POST",
                        &path(*seq),
                        Some(data),
                        *pad,
                    );
                    next_stream += 2;
                    if step < download_at {
                        far.write_all(&std::mem::take(&mut wire)).await.unwrap();
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
            far.write_all(&wire).await.unwrap();
            h2 = Some((far, incoming));
        } else {
            for step in 0..=ops.len() {
                if step == download_at {
                    let (near, mut far) = duplex(1 << 20);
                    let mut incoming = server
                        .accept_session(Stream::Boxed(Box::new(near)), peer)
                        .await
                        .unwrap();
                    far.write_all(&h1_request("GET /x/abc", None, false, 0))
                        .await
                        .unwrap();
                    connection = Some(incoming.receiver.recv().await.expect("a download").unwrap());
                    conns.push((None, far, incoming));
                }
                if step < ops.len() {
                    let (seq, data, pad) = &ops[step];
                    let wire = h1_request(
                        &format!("POST {}", path(*seq)),
                        Some(data),
                        input.chunked,
                        *pad,
                    );
                    let (near, mut far) = duplex(PIPE);
                    let incoming = server
                        .accept_session(Stream::Boxed(Box::new(near)), peer)
                        .await
                        .unwrap();
                    // A request the server leaves unread fills the pipe and stops the write.
                    let mut off = 0;
                    while off < wire.len() {
                        let end = wire.len().min(off + 512);
                        match tokio::time::timeout(
                            Duration::from_millis(50),
                            far.write_all(&wire[off..end]),
                        )
                        .await
                        {
                            Ok(Ok(())) => off = end,
                            _ => break,
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    taken_by_pipe += off.saturating_sub(wire.len() - data.len());
                    conns.push((Some(*seq), far, incoming));
                }
            }
        }
        if input.h2 {
            let (far, _incoming) = h2.as_mut().unwrap();
            let mut connection = connection.expect("a download");
            let mut got = vec![0; want.len()];
            tokio::time::timeout(
                Duration::from_secs(60),
                connection.stream.read_exact(&mut got),
            )
            .await
            .expect("packets were not delivered")
            .unwrap();
            assert_eq!(got, want);
            let more =
                tokio::time::timeout(Duration::from_secs(1), connection.stream.read(&mut [0; 1]))
                    .await;
            assert!(more.is_err(), "data past the last packet: {more:?}");
            let mut wire = Vec::new();
            let mut chunk = [0; 4096];
            while let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_secs(1), far.read(&mut chunk)).await
            {
                wire.extend_from_slice(&chunk[..n]);
                if n == 0 {
                    break;
                }
            }
            let answers = h2_answers(&wire);
            let mut ok: BTreeMap<u64, usize> = BTreeMap::new();
            for (stream, seq) in &streams {
                if answers.contains(&(*stream, true)) {
                    assert!(*seq < delivered, "seq {seq} answered 200 but never read");
                    *ok.entry(*seq).or_default() += 1;
                }
            }
            for seq in 0..delivered {
                assert_eq!(
                    ok.get(&seq),
                    Some(&1),
                    "seq {seq} must be accepted exactly once"
                );
            }
            return;
        }
        let mut connection = connection.expect("the download opens a connection");
        let mut got = vec![0; want.len()];
        tokio::time::timeout(
            Duration::from_secs(60),
            connection.stream.read_exact(&mut got),
        )
        .await
        .expect("packets were not delivered")
        .unwrap();
        assert_eq!(got, want);
        let more =
            tokio::time::timeout(Duration::from_secs(1), connection.stream.read(&mut [0; 1])).await;
        assert!(more.is_err(), "data past the last packet: {more:?}");
        let mut ok: BTreeMap<u64, usize> = BTreeMap::new();
        for (seq, mut far, _incoming) in conns {
            let Some(seq) = seq else { continue };
            let mut head = [0; 12];
            if tokio::time::timeout(Duration::from_secs(1), far.read_exact(&mut head))
                .await
                .is_ok()
                && &head == b"HTTP/1.1 200"
            {
                assert!(seq < delivered, "seq {seq} answered 200 but never read");
                *ok.entry(seq).or_default() += 1;
            }
        }
        for seq in 0..delivered {
            assert_eq!(
                ok.get(&seq),
                Some(&1),
                "seq {seq} must be accepted exactly once"
            );
        }
        // Behind a gap the server keeps `buffered` packets at most, however many arrive.
        let held = (buffered + 1) * MAX_POST;
        assert!(
            taken_by_pipe <= held + ops.len() * PIPE,
            "server read {taken_by_pipe} body bytes of {} packets, limit {held}",
            ops.len()
        );
    });
});
