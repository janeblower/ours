//! DATA read straight into frames laid out as records of an I/O that seals them in place, as
//! TLS of our own does, against the `h2` crate as the peer that checks flow control and frame
//! sizes.
use bytes::Bytes;
use ours_bufpool::{Buf, RecordRoom};
use ours_h2::{Config, Fields, Stream, client};
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

const ROOM: RecordRoom = RecordRoom {
    head: 5,
    max: 16 * 1024,
    tail: 17,
    count: 16,
};

/// An I/O that takes records the way TLS of our own does and sends their plaintext as it is.
struct Sealer {
    io: TcpStream,
    room: Option<RecordRoom>,
    /// Every this many calls a record write waits once, as a full socket makes it.
    pend_every: usize,
    unsupported: bool,
    calls: usize,
    out: Vec<u8>,
    sent: usize,
    records: Arc<AtomicUsize>,
    /// Records short of the most a record takes, but the last of a write.
    short: Arc<AtomicUsize>,
}

impl Sealer {
    fn new(io: TcpStream, room: Option<RecordRoom>) -> Sealer {
        Sealer {
            io,
            room,
            pend_every: 0,
            unsupported: false,
            calls: 0,
            out: Vec::new(),
            sent: 0,
            records: Arc::default(),
            short: Arc::default(),
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.out.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.out[self.sent..]))?;
            self.sent += n;
        }
        self.out.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Sealer {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Sealer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

impl ours_h2::Io for Sealer {
    fn record_room(&mut self) -> Option<RecordRoom> {
        self.room
    }

    fn poll_write_records(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
        records: &[Range<usize>],
    ) -> Poll<io::Result<()>> {
        if self.unsupported {
            return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
        }
        ready!(self.poll_drain(cx))?;
        self.calls += 1;
        if self.pend_every > 0 && self.calls.is_multiple_of(self.pend_every) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let room = self.room.unwrap();
        let buf = buf.take().unwrap();
        assert!(
            !records.is_empty() && records.len() <= room.count,
            "{} records",
            records.len()
        );
        for record in records {
            assert!(
                record.start >= room.head && !record.is_empty() && record.len() <= room.max,
                "record {record:?}"
            );
            assert!(
                record.end + room.tail <= buf.len(),
                "record {record:?} without its tail in {}",
                buf.len()
            );
            self.out.extend_from_slice(&buf[record.clone()]);
        }
        self.records.fetch_add(records.len(), Ordering::Relaxed);
        let short = records[..records.len() - 1]
            .iter()
            .filter(|record| record.len() < room.max)
            .count();
        self.short.fetch_add(short, Ordering::Relaxed);
        let _ = self.poll_drain(cx)?;
        Poll::Ready(Ok(()))
    }
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, b) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (a.unwrap(), b.unwrap().0)
}

fn request() -> Fields {
    Fields::new()
        .with(":method", "POST")
        .with(":scheme", "https")
        .with(":authority", "example.com")
        .with(":path", "/tun")
}

fn pattern(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|n| ((n * 13 + seed) % 251) as u8).collect()
}

/// The `h2` crate as the server, with the windows given: the body of each request.
fn sink(
    io: TcpStream,
    stream_window: u32,
    connection_window: u32,
    max_frame: u32,
) -> tokio::task::JoinHandle<Vec<Vec<u8>>> {
    tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .initial_window_size(stream_window)
            .initial_connection_window_size(connection_window)
            .max_frame_size(max_frame)
            .handshake::<_, Bytes>(io)
            .await
            .unwrap();
        let mut bodies = Vec::new();
        while let Some(accepted) = connection.accept().await {
            let (request, mut respond) = accepted.unwrap();
            bodies.push(tokio::spawn(async move {
                let mut body = request.into_body();
                let mut send = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                let mut got = Vec::new();
                while let Some(data) = body.data().await {
                    let data = data.unwrap();
                    body.flow_control().release_capacity(data.len()).unwrap();
                    got.extend_from_slice(&data);
                }
                send.send_data(Bytes::new(), true).unwrap();
                got
            }));
        }
        let mut result = Vec::new();
        for body in bodies {
            result.push(body.await.unwrap());
        }
        result
    })
}

/// Sends `data` through frames, `reads` bytes at most per read, in messages of at most
/// `message` bytes, each behind a prefix of its length in `front` bytes; returns what the peer
/// must receive, or `None` if the stream gave no frames.
async fn send_from(
    stream: &mut Stream,
    data: &[u8],
    reads: &[usize],
    front: usize,
    message: usize,
) -> Option<Vec<u8>> {
    send_messages(stream, data, reads, front, message, &mut Vec::new()).await
}

/// As [`send_from`], noting the length of each message sent in `messages`.
async fn send_messages(
    stream: &mut Stream,
    data: &[u8],
    reads: &[usize],
    front: usize,
    message: usize,
    messages: &mut Vec<usize>,
) -> Option<Vec<u8>> {
    let mut expected = Vec::new();
    let mut at = 0;
    let mut turn = 0;
    while at < data.len() {
        poll_fn(|cx| stream.poll_ready_send(cx)).await.unwrap();
        let mut frames = poll_fn(|cx| stream.poll_frames(cx, front, message))
            .await
            .unwrap()?;
        let most = reads[turn % reads.len()];
        turn += 1;
        let n = frames
            .read(|bufs| {
                let mut n = 0;
                for buf in bufs.iter_mut() {
                    let take = buf.len().min(most - n).min(data.len() - at - n);
                    buf[..take].copy_from_slice(&data[at + n..at + n + take]);
                    n += take;
                }
                Ok(n)
            })
            .unwrap();
        let mut lens = Vec::new();
        stream
            .send_frames(frames, &mut |len, room| {
                assert_eq!(room.len(), front, "room in front");
                lens.push(len);
                room.copy_from_slice(&(len as u32).to_be_bytes()[4 - front..]);
                front
            })
            .unwrap();
        assert_eq!(lens.iter().sum::<usize>(), n, "message lengths");
        messages.extend_from_slice(&lens);
        for len in lens {
            assert!(
                front + len <= message,
                "message of {len} behind {front} over {message}"
            );
            expected.extend_from_slice(&(len as u32).to_be_bytes()[4 - front..]);
            expected.extend_from_slice(&data[at..at + len]);
            at += len;
        }
    }
    poll_fn(|cx| stream.poll_finish(cx)).await.unwrap();
    Some(expected)
}

struct Upload {
    expected: Option<Vec<u8>>,
    received: Vec<u8>,
    records: usize,
    short: usize,
}

async fn upload(
    room: Option<RecordRoom>,
    configure: impl FnOnce(&mut Sealer),
    windows: (u32, u32, u32),
    data: &[u8],
    reads: &[usize],
    front: usize,
    message: usize,
) -> Upload {
    let (c, s) = tcp_pair().await;
    let peer = sink(s, windows.0, windows.1, windows.2);
    let mut sealer = Sealer::new(c, room);
    configure(&mut sealer);
    let records = Arc::clone(&sealer.records);
    let short = Arc::clone(&sealer.short);
    let (sender, connection) = client::handshake(sealer, Config::default());
    let driver = tokio::spawn(connection);
    let (response, mut stream) = sender.send_request(&request(), false).unwrap();
    let expected = tokio::time::timeout(
        Duration::from_secs(20),
        send_from(&mut stream, data, reads, front, message),
    )
    .await
    .expect("upload stalled");
    if expected.is_none() {
        poll_fn(|cx| stream.poll_finish(cx)).await.unwrap();
    }
    response.await.unwrap();
    while poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
        .await
        .unwrap()
        .is_some()
    {}
    drop(stream);
    drop(sender);
    driver.await.unwrap().unwrap();
    let mut bodies = peer.await.unwrap();
    Upload {
        expected,
        received: bodies.pop().unwrap(),
        records: records.load(Ordering::Relaxed),
        short: short.load(Ordering::Relaxed),
    }
}

fn check(upload: &Upload, case: &str) {
    let expected = upload
        .expected
        .as_ref()
        .unwrap_or_else(|| panic!("{case}: no frames"));
    assert_eq!(
        upload.received.len(),
        expected.len(),
        "{case}: received length"
    );
    if let Some(at) = upload
        .received
        .iter()
        .zip(expected)
        .position(|(a, b)| a != b)
    {
        panic!("{case}: received differs at {at} of {}", expected.len());
    }
}

#[tokio::test]
async fn frames_move_data_through_small_and_large_windows() {
    let data = pattern(3 * 1024 * 1024 + 17, 1);
    let reads = [1, 100, 16 * 1024, 70_000, 300_000, 5];
    let cases = [
        ((65_535, 65_535, 16_384), 4, 65_536),
        ((20_000, 1 << 20, 16_384), 4, 65_536),
        ((1 << 20, 30_000, 16_384), 0, 65_536),
        ((2 << 20, 16 << 20, 16_384), 3, 65_536),
        ((2 << 20, 16 << 20, 65_536), 4, 65_536),
        ((70_000, 16 << 20, 1 << 20), 4, 65_536),
        ((2 << 20, 16 << 20, 1 << 20), 0, 65_536),
        ((2 << 20, 16 << 20, 1 << 20), 4, 1 << 20),
        ((2 << 20, 16 << 20, 1 << 20), 4, 20_000),
        ((2 << 20, 16 << 20, 16_384), 2, 40_000),
    ];
    for (windows, front, message) in cases {
        let upload = upload(Some(ROOM), |_| {}, windows, &data, &reads, front, message).await;
        let case = format!("windows {windows:?} front {front} message {message}");
        check(&upload, &case);
        assert!(upload.records > 0, "{case}: nothing went as records");
    }
}

#[tokio::test]
async fn frames_run_on_across_full_records() {
    let data = pattern(4 * 1024 * 1024, 6);
    for max_frame in [16_384, 65_536, 1 << 20] {
        let upload = upload(
            Some(ROOM),
            |_| {},
            (16 << 20, 16 << 20, max_frame),
            &data,
            &[1 << 20],
            4,
            65_536,
        )
        .await;
        let case = format!("max frame {max_frame}");
        check(&upload, &case);
        assert_eq!(
            upload.short, 0,
            "{case}: records short of full within a write"
        );
    }
}

#[tokio::test]
async fn frames_wait_for_window_for_whole_messages() {
    // Over four messages each: frames wait for a whole message only up to a quarter of the
    // window, and the `h2` crate returns a nearly spent window in small updates.
    for (stream_window, connection_window) in [(300_000, 16 << 20), (16 << 20, 300_000)] {
        let (c, s) = tcp_pair().await;
        let peer = sink(s, stream_window, connection_window, 16_384);
        let (sender, connection) = client::handshake(Sealer::new(c, Some(ROOM)), Config::default());
        let driver = tokio::spawn(connection);
        let (response, mut stream) = sender.send_request(&request(), false).unwrap();
        let data = pattern(8 * 1024 * 1024, 7);
        let mut messages = Vec::new();
        let expected = tokio::time::timeout(
            Duration::from_secs(20),
            send_messages(&mut stream, &data, &[1 << 20], 4, 65_536, &mut messages),
        )
        .await
        .expect("upload stalled");
        response.await.unwrap();
        while poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
            .await
            .unwrap()
            .is_some()
        {}
        drop(stream);
        drop(sender);
        driver.await.unwrap().unwrap();
        let received = peer.await.unwrap().pop().unwrap();
        let case = format!("stream window {stream_window} connection window {connection_window}");
        check(
            &Upload {
                expected,
                received,
                records: 1,
                short: 0,
            },
            &case,
        );
        let full = messages.iter().copied().max().unwrap();
        let short = messages[..messages.len() - 1]
            .iter()
            .filter(|&&len| len < full)
            .count();
        assert_eq!(
            short,
            0,
            "{case}: messages short of {full} bytes but the last, of {}: {messages:?}",
            messages.len()
        );
    }
}

#[tokio::test]
async fn streams_sharing_a_small_connection_window_all_finish() {
    let (c, s) = tcp_pair().await;
    let peer = sink(s, 65_535, 65_535, 16_384);
    let (sender, connection) = client::handshake(Sealer::new(c, Some(ROOM)), Config::default());
    let driver = tokio::spawn(connection);
    let mut uploads = Vec::new();
    for seed in 0..4 {
        let (response, mut stream) = sender.send_request(&request(), false).unwrap();
        uploads.push(tokio::spawn(async move {
            let data = pattern(1024 * 1024, seed);
            let expected = send_from(&mut stream, &data, &[1 << 20], 4, 65_536)
                .await
                .unwrap();
            response.await.unwrap();
            while poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
                .await
                .unwrap()
                .is_some()
            {}
            expected
        }));
    }
    let mut expected = Vec::new();
    for upload in uploads {
        expected.push(
            tokio::time::timeout(Duration::from_secs(20), upload)
                .await
                .expect("uploads stalled")
                .unwrap(),
        );
    }
    drop(sender);
    driver.await.unwrap().unwrap();
    let mut received = peer.await.unwrap();
    received.sort();
    expected.sort();
    assert!(
        received == expected,
        "bodies differ from what the streams sent"
    );
}

#[tokio::test]
async fn frames_fit_small_records_and_waiting_writes() {
    let data = pattern(60_000, 2);
    let room = RecordRoom {
        head: 7,
        max: 1000,
        tail: 20,
        count: 5,
    };
    let upload = upload(
        Some(room),
        |sealer| sealer.pend_every = 3,
        (65_535, 65_535, 16_384),
        &data,
        &[1_000_000, 500],
        4,
        2_500,
    )
    .await;
    check(&upload, "small records");
    assert!(
        upload.records >= data.len() / 1000,
        "{} records",
        upload.records
    );
}

#[tokio::test]
async fn frames_fall_back_to_copies_when_records_are_refused() {
    let data = pattern(500_000, 3);
    let upload = upload(
        Some(ROOM),
        |sealer| sealer.unsupported = true,
        (65_535, 1 << 20, 65_536),
        &data,
        &[200_000, 3],
        4,
        65_536,
    )
    .await;
    check(&upload, "refused");
    assert_eq!(upload.records, 0);
}

#[tokio::test]
async fn no_frames_without_record_room() {
    let upload = upload(
        None,
        |_| {},
        (65_535, 65_535, 16_384),
        &pattern(10, 4),
        &[10],
        4,
        65_536,
    )
    .await;
    assert!(upload.expected.is_none());
}

#[tokio::test]
async fn dropped_frames_give_their_window_back() {
    let (c, s) = tcp_pair().await;
    let peer = sink(s, 20_000, 65_535, 65_536);
    let (sender, connection) = client::handshake(Sealer::new(c, Some(ROOM)), Config::default());
    let driver = tokio::spawn(connection);
    let (response, mut stream) = sender.send_request(&request(), false).unwrap();
    for _ in 0..10 {
        let frames = tokio::time::timeout(
            Duration::from_secs(5),
            poll_fn(|cx| stream.poll_frames(cx, 4, 65_536)),
        )
        .await
        .expect("window not given back")
        .unwrap()
        .unwrap();
        drop(frames);
    }
    let data = pattern(100_000, 5);
    let expected = send_from(&mut stream, &data, &[100_000], 4, 65_536).await;
    response.await.unwrap();
    while poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
        .await
        .unwrap()
        .is_some()
    {}
    drop(stream);
    drop(sender);
    driver.await.unwrap().unwrap();
    let received = peer.await.unwrap().pop().unwrap();
    check(
        &Upload {
            expected,
            received,
            records: 1,
            short: 0,
        },
        "after drops",
    );
}
