//! Runs a client or a server connection against a peer that sends what the input says, while
//! the application opens, reads, writes, finishes, resets and drops streams. What this side
//! writes must stay well-framed with decodable header blocks, and the connection must end once
//! its input does.

#![no_main]

use bytes::Bytes;
use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use ours_h2::frame::{self, HEADER_LEN, Head};
use ours_h2::{Config, Fields, ResponseFuture, Stream, client, hpack, server};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

#[derive(Arbitrary, Debug)]
struct Input {
    client: bool,
    /// Reads through `poll_read_ranges`, as TLS that opens records in place does.
    ranges: bool,
    vectored: bool,
    stream_window: u16,
    connection_window: u16,
    max_concurrent_streams: u8,
    max_header_list_size: u16,
    ops: Vec<Op>,
}

#[derive(Arbitrary, Debug)]
enum Op {
    /// A frame from the peer, as given.
    Frame {
        kind: u8,
        flags: u8,
        stream: u8,
        payload: Vec<u8>,
    },
    /// A header block from the peer, made of fields picked from those a message has.
    Headers {
        stream: u8,
        flags: u8,
        fields: Vec<(u8, Vec<u8>)>,
        split: u8,
    },
    /// A well-formed request (for a server) or response (for a client).
    Message {
        stream: u8,
        end: bool,
        status: u16,
    },
    Data {
        stream: u8,
        len: u16,
        end: bool,
    },
    Settings(Vec<(u8, u32)>),
    SettingsAck,
    WindowUpdate {
        stream: u8,
        increment: u32,
    },
    Raw(Vec<u8>),
    /// How much the next writes of this side may take; 0 blocks them.
    WriteBudget(u16),
    Read {
        handle: u8,
        max: u16,
    },
    Write {
        handle: u8,
        len: u16,
    },
    Finish(u8),
    Respond {
        handle: u8,
        end: bool,
    },
    Reset {
        handle: u8,
        reason: u8,
    },
    Drop(u8),
    Open {
        end: bool,
    },
    Ping,
    Shutdown,
}

#[derive(Default)]
struct Peer {
    input: VecDeque<u8>,
    eof: bool,
    budget: usize,
    output: Vec<u8>,
    ranges: bool,
    vectored: bool,
    pieces: usize,
}

struct Pipe(Rc<RefCell<Peer>>);

impl tokio::io::AsyncRead for Pipe {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut peer = self.0.borrow_mut();
        if peer.input.is_empty() {
            return if peer.eof {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            };
        }
        let n = buf.remaining().min(peer.input.len());
        let taken: Vec<u8> = peer.input.drain(..n).collect();
        buf.put_slice(&taken);
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for Pipe {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut peer = self.0.borrow_mut();
        let n = data.len().min(peer.budget);
        if n == 0 {
            return Poll::Pending;
        }
        peer.budget -= n;
        peer.output.extend_from_slice(&data[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut total = 0;
        for buf in bufs {
            match Pin::new(&mut Pipe(Rc::clone(&self.0))).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    total += n;
                    if n < buf.len() {
                        break;
                    }
                }
                _ => break,
            }
        }
        if total == 0 && bufs.iter().any(|buf| !buf.is_empty()) {
            Poll::Pending
        } else {
            Poll::Ready(Ok(total))
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.0.borrow().vectored
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl ours_h2::Io for Pipe {
    /// Lays the input out as records do: pieces of content with headers between them.
    fn poll_read_ranges(
        &mut self,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<Range<usize>>,
    ) -> Option<Poll<io::Result<usize>>> {
        let mut peer = self.0.borrow_mut();
        if !peer.ranges {
            return None;
        }
        if peer.input.is_empty() {
            return Some(if peer.eof {
                Poll::Ready(Ok(0))
            } else {
                Poll::Pending
            });
        }
        const GAP: usize = 5;
        let mut used = 0;
        while !peer.input.is_empty() && used + GAP < buf.len() {
            peer.pieces += 1;
            let piece = (1 + peer.pieces * 37 % 300)
                .min(peer.input.len())
                .min(buf.len() - used - GAP);
            buf[used..used + GAP].fill(0xee);
            used += GAP;
            for (at, byte) in peer.input.drain(..piece).enumerate() {
                buf[used + at] = byte;
            }
            data.push(used..used + piece);
            used += piece;
        }
        if used == 0 {
            return Some(Poll::Pending);
        }
        Some(Poll::Ready(Ok(used)))
    }
}

enum Side {
    Client {
        send: client::SendRequest,
        conn: Pin<Box<client::Connection<Pipe>>>,
        responses: Vec<ResponseFuture>,
    },
    Server(Box<server::Connection<Pipe>>),
}

struct Run {
    peer: Rc<RefCell<Peer>>,
    side: Side,
    streams: Vec<Stream>,
    over: bool,
}

const NAMES: [&str; 12] = [
    ":method",
    ":scheme",
    ":path",
    ":authority",
    ":protocol",
    ":status",
    "content-type",
    "te",
    "content-length",
    "x-a",
    "Upper",
    "connection",
];

impl Run {
    fn drive(&mut self) {
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..64 {
            let mut progress = false;
            match &mut self.side {
                Side::Client {
                    conn, responses, ..
                } => {
                    if !self.over && conn.as_mut().poll(&mut cx).is_ready() {
                        self.over = true;
                    }
                    responses.retain_mut(|response| Pin::new(response).poll(&mut cx).is_pending());
                }
                Side::Server(conn) => {
                    if !self.over {
                        match conn.poll_accept(&mut cx) {
                            Poll::Ready(Some(Ok((_, stream)))) => {
                                self.streams.push(stream);
                                progress = true;
                            }
                            Poll::Ready(Some(Err(_))) => progress = true,
                            Poll::Ready(None) => self.over = true,
                            Poll::Pending => {}
                        }
                    }
                }
            }
            if !progress {
                return;
            }
        }
    }

    fn stream(&mut self, handle: u8) -> Option<&mut Stream> {
        let len = self.streams.len();
        (len > 0).then(|| &mut self.streams[usize::from(handle) % len])
    }

    fn apply(&mut self, op: &Op, client: bool, sent: &mut Vec<u8>) {
        let mut cx = Context::from_waker(Waker::noop());
        match op {
            Op::Frame {
                kind,
                flags,
                stream,
                payload,
            } => frame_out(sent, *kind, *flags, u32::from(*stream), payload),
            Op::Headers {
                stream,
                flags,
                fields,
                split,
            } => {
                let mut block = Vec::new();
                for (name, value) in fields {
                    hpack::encode(
                        NAMES[usize::from(*name) % NAMES.len()].as_bytes(),
                        value,
                        &mut block,
                    );
                }
                let at = if *split == 0 {
                    block.len()
                } else {
                    usize::from(*split).min(block.len())
                };
                let end_headers = if at == block.len() {
                    frame::END_HEADERS
                } else {
                    0
                };
                frame_out(
                    sent,
                    frame::HEADERS,
                    (flags & !frame::END_HEADERS) | end_headers,
                    u32::from(*stream),
                    &block[..at],
                );
                if at < block.len() {
                    frame_out(
                        sent,
                        frame::CONTINUATION,
                        frame::END_HEADERS,
                        u32::from(*stream),
                        &block[at..],
                    );
                }
            }
            Op::Message {
                stream,
                end,
                status,
            } => {
                let fields = if client {
                    let status = 100 + status % 500;
                    Fields::new().with(":status", &status.to_string())
                } else {
                    Fields::new()
                        .with(":method", "POST")
                        .with(":scheme", "https")
                        .with(":authority", "a")
                        .with(":path", "/")
                };
                let mut block = Vec::new();
                for (name, value) in fields.iter() {
                    hpack::encode(name, value, &mut block);
                }
                let flags = frame::END_HEADERS | if *end { frame::END_STREAM } else { 0 };
                frame_out(sent, frame::HEADERS, flags, u32::from(*stream), &block);
            }
            Op::Data { stream, len, end } => {
                let payload = vec![0x5a; usize::from(*len) % 20_000];
                frame_out(
                    sent,
                    frame::DATA,
                    if *end { frame::END_STREAM } else { 0 },
                    u32::from(*stream),
                    &payload,
                );
            }
            Op::Settings(entries) => {
                let mut payload = Vec::new();
                for (id, value) in entries {
                    payload.extend_from_slice(&u16::from(*id % 10).to_be_bytes());
                    payload.extend_from_slice(&value.to_be_bytes());
                }
                frame_out(sent, frame::SETTINGS, 0, 0, &payload);
            }
            Op::SettingsAck => frame_out(sent, frame::SETTINGS, frame::ACK, 0, &[]),
            Op::WindowUpdate { stream, increment } => frame_out(
                sent,
                frame::WINDOW_UPDATE,
                0,
                u32::from(*stream),
                &increment.to_be_bytes(),
            ),
            Op::Raw(bytes) => sent.extend_from_slice(bytes),
            Op::WriteBudget(budget) => self.peer.borrow_mut().budget = usize::from(*budget),
            Op::Read { handle, max } => {
                if let Some(stream) = self.stream(*handle) {
                    let _ = stream.poll_chunk(&mut cx, usize::from(*max).max(1));
                }
            }
            Op::Write { handle, len } => {
                if let Some(stream) = self.stream(*handle)
                    && let Poll::Ready(Ok(())) = stream.poll_ready_send(&mut cx)
                {
                    stream.start_send(Bytes::from(vec![0xa5; usize::from(*len)]));
                    let _ = stream.poll_flush_send(&mut cx);
                }
            }
            Op::Finish(handle) => {
                if let Some(stream) = self.stream(*handle) {
                    let _ = stream.poll_finish(&mut cx);
                }
            }
            Op::Respond { handle, end } => {
                if !client && let Some(stream) = self.stream(*handle) {
                    let _ = stream.send_response(&Fields::new().with(":status", "200"), *end);
                }
            }
            Op::Reset { handle, reason } => {
                if let Some(stream) = self.stream(*handle) {
                    stream.reset(ours_h2::Reason(u32::from(*reason % 14)));
                }
            }
            Op::Drop(handle) => {
                if !self.streams.is_empty() {
                    let at = usize::from(*handle) % self.streams.len();
                    self.streams.swap_remove(at);
                }
            }
            Op::Open { end } => {
                if let Side::Client {
                    send, responses, ..
                } = &mut self.side
                    && send.poll_ready(&mut cx).is_ready()
                {
                    let fields = Fields::new()
                        .with(":method", "POST")
                        .with(":scheme", "https")
                        .with(":authority", "a")
                        .with(":path", "/");
                    if let Ok((response, stream)) = send.send_request(&fields, *end) {
                        responses.push(response);
                        self.streams.push(stream);
                    }
                }
            }
            Op::Ping => {
                if let Side::Client { send, .. } = &self.side {
                    let _ = send.poll_ping(&mut cx);
                }
            }
            Op::Shutdown => {
                if let Side::Server(conn) = &mut self.side {
                    conn.graceful_shutdown();
                }
            }
        }
    }
}

fn frame_out(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    Head {
        len: payload.len() as u32,
        kind,
        flags,
        stream,
    }
    .put(out);
    out.extend_from_slice(payload);
}

/// Checks what this side wrote: whole frames, no larger than `max_frame` when that is known,
/// and header blocks that are contiguous and decode.
fn check_output(mut output: &[u8], client: bool, max_frame: Option<u32>) {
    if client {
        assert!(
            output.starts_with(&frame::PREFACE[..output.len().min(frame::PREFACE.len())]),
            "the client preface first"
        );
        output = output.get(frame::PREFACE.len()..).unwrap_or_default();
    }
    let mut decoder = hpack::Decoder::new(hpack::DEFAULT_TABLE_SIZE);
    let mut block: Option<(u32, Vec<u8>)> = None;
    while output.len() >= HEADER_LEN {
        let head = Head::parse(output[..HEADER_LEN].try_into().unwrap());
        let Some(payload) = output.get(HEADER_LEN..HEADER_LEN + head.len as usize) else {
            break;
        };
        output = &output[HEADER_LEN + head.len as usize..];
        if let Some(max) = max_frame {
            assert!(head.len <= max, "{head:?} is larger than {max}");
        }
        if let Some((stream, data)) = &mut block {
            assert!(
                head.kind == frame::CONTINUATION && head.stream == *stream,
                "{head:?} inside the header block of stream {stream}"
            );
            data.extend_from_slice(payload);
        } else {
            assert_ne!(
                head.kind,
                frame::CONTINUATION,
                "CONTINUATION outside a header block"
            );
            if head.kind == frame::HEADERS {
                block = Some((head.stream, payload.to_vec()));
            }
        }
        if matches!(head.kind, frame::HEADERS | frame::CONTINUATION)
            && head.flags & frame::END_HEADERS != 0
        {
            let (stream, data) = block.take().unwrap();
            decoder
                .decode(&data, usize::MAX, |_, _| Ok::<_, hpack::Error>(()))
                .unwrap_or_else(|error| panic!("our header block on stream {stream}: {error}"));
        }
    }
}

// A connection that is done lingers on a timer.
static RUNTIME: std::sync::LazyLock<tokio::runtime::Runtime> = std::sync::LazyLock::new(|| {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
});

fuzz_target!(|input: Input| {
    let _runtime = RUNTIME.enter();
    let peer = Rc::new(RefCell::new(Peer {
        budget: usize::MAX,
        ranges: input.ranges,
        vectored: input.vectored,
        ..Peer::default()
    }));
    let config = Config {
        stream_window: u32::from(input.stream_window).max(1),
        connection_window: u32::from(input.connection_window).max(frame::DEFAULT_WINDOW),
        max_frame_size: frame::DEFAULT_MAX_FRAME_SIZE,
        max_concurrent_streams: u32::from(input.max_concurrent_streams),
        max_header_list_size: u32::from(input.max_header_list_size).max(1024),
        ..Config::default()
    };
    let io = Pipe(Rc::clone(&peer));
    let side = if input.client {
        let (send, conn) = client::handshake(io, config);
        Side::Client {
            send,
            conn: Box::pin(conn),
            responses: Vec::new(),
        }
    } else {
        Side::Server(Box::new(server::handshake(io, config)))
    };
    let mut run = Run {
        peer: Rc::clone(&peer),
        side,
        streams: Vec::new(),
        over: false,
    };

    let mut sent = Vec::new();
    if !input.client {
        sent.extend_from_slice(frame::PREFACE);
    }
    frame_out(&mut sent, frame::SETTINGS, 0, 0, &[]);
    // Whether this side's frames are known to stay within the default size.
    let mut max_frame = Some(frame::DEFAULT_MAX_FRAME_SIZE);
    for op in &input.ops {
        match op {
            Op::Frame {
                kind: frame::SETTINGS,
                ..
            }
            | Op::Raw(_) => max_frame = None,
            Op::Settings(entries) if entries.iter().any(|(id, _)| id % 10 == 5) => max_frame = None,
            _ => {}
        }
        run.apply(op, input.client, &mut sent);
        peer.borrow_mut().input.extend(sent.drain(..));
        run.drive();
    }

    peer.borrow_mut().eof = true;
    peer.borrow_mut().budget = usize::MAX;
    for _ in 0..1000 {
        run.drive();
        if run.over {
            break;
        }
    }
    assert!(
        run.over,
        "the connection is still running after its input ended"
    );
    drop(run);
    let output = std::mem::take(&mut peer.borrow_mut().output);
    check_output(&output, input.client, max_frame);
});
