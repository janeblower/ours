use bytes::Bytes;
use ours_h2::frame::{self, HEADER_LEN, Head};
use ours_h2::{Config, Error, Fields, Reason, Stream, client, server};
use std::future::{Future, poll_fn};
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpStream};

trait Io: ours_h2::Io + Send {}
impl<T: ours_h2::Io + Send> Io for T {}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, b) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    (a.unwrap(), b.unwrap().0)
}

fn request(path: &str) -> Fields {
    Fields::new()
        .with(":method", "POST")
        .with(":scheme", "https")
        .with(":authority", "example.com")
        .with(":path", path)
        .with("content-type", "application/grpc")
}

fn pattern(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|n| ((n * 7 + seed) % 251) as u8).collect()
}

async fn join_all<F: Future<Output = ()>>(futures: Vec<F>) {
    let mut futures: Vec<_> = futures
        .into_iter()
        .map(|future| Some(Box::pin(future)))
        .collect();
    poll_fn(|cx| {
        let mut pending = false;
        for slot in &mut futures {
            if let Some(future) = slot {
                if future.as_mut().poll(cx).is_ready() {
                    *slot = None;
                } else {
                    pending = true;
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await
}

/// Echoes a stream back by handing each received chunk to the send side as it is.
async fn echo(mut stream: Stream) {
    stream
        .send_response(&Fields::new().with(":status", "200"), false)
        .unwrap();
    while let Some(chunk) = poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
        .await
        .unwrap()
    {
        poll_fn(|cx| stream.poll_ready_send(cx)).await.unwrap();
        stream.start_send(chunk);
        poll_fn(|cx| stream.poll_flush_send(cx)).await.unwrap();
    }
    poll_fn(|cx| stream.poll_finish(cx)).await.unwrap();
}

async fn serve<T: ours_h2::Io>(mut connection: server::Connection<T>) -> Option<Error> {
    let mut tasks = Vec::new();
    let mut failure = None;
    while let Some(accepted) = connection.accept().await {
        match accepted {
            Ok((fields, stream)) => {
                assert_eq!(fields.get(":path"), Some(&b"/echo"[..]));
                tasks.push(tokio::spawn(echo(stream)));
            }
            Err(error) => failure = Some(error),
        }
    }
    for task in tasks {
        task.await.unwrap();
    }
    failure
}

async fn exchange(sender: &client::SendRequest, len: usize, seed: usize) {
    poll_fn(|cx| sender.poll_ready(cx)).await.unwrap();
    let (response, stream) = sender.send_request(&request("/echo"), false).unwrap();
    let data = pattern(len, seed);
    let (mut reader, mut writer) = tokio::io::split(stream);
    let send = async {
        writer.write_all(&data).await.unwrap();
        writer.shutdown().await.unwrap();
    };
    let receive = async {
        let fields = response.await.unwrap();
        assert_eq!(fields.status(), Some(200));
        let mut got = Vec::new();
        reader.read_to_end(&mut got).await.unwrap();
        got
    };
    let ((), got) = tokio::join!(send, receive);
    assert_eq!(got.len(), data.len(), "seed {seed}");
    assert!(got == data, "echo of seed {seed} differs");
}

#[tokio::test]
async fn concurrent_streams_echo_over_tcp_and_duplex() {
    for tcp in [true, false] {
        tokio::time::timeout(Duration::from_secs(20), async {
            let (c, s): (Box<dyn Io>, Box<dyn Io>) = if tcp {
                let (c, s) = tcp_pair().await;
                (Box::new(c), Box::new(s))
            } else {
                let (c, s) = tokio::io::duplex(64 * 1024);
                (Box::new(c), Box::new(s))
            };
            let server = tokio::spawn(serve(server::handshake(s, Config::default())));
            let (sender, connection) = client::handshake(c, Config::default());
            let driver = tokio::spawn(connection);
            join_all(
                (0..4)
                    .map(|seed| exchange(&sender, 2 * 1024 * 1024 + seed * 999, seed))
                    .collect(),
            )
            .await;
            drop(sender);
            driver.await.unwrap().unwrap();
            assert_eq!(server.await.unwrap(), None);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn small_windows_still_move_everything() {
    let tight = Config {
        stream_window: 16 * 1024,
        connection_window: 65_535,
        max_frame_size: 16_384,
        ..Config::default()
    };
    let (c, s) = tcp_pair().await;
    let server = tokio::spawn(serve(server::handshake(s, tight)));
    let (sender, connection) = client::handshake(c, tight);
    let driver = tokio::spawn(connection);
    tokio::time::timeout(
        Duration::from_secs(20),
        join_all(vec![
            exchange(&sender, 3 * 1024 * 1024 + 17, 1),
            exchange(&sender, 1024 * 1024, 2),
        ]),
    )
    .await
    .unwrap();
    drop(sender);
    driver.await.unwrap().unwrap();
    assert_eq!(server.await.unwrap(), None);
}

#[tokio::test]
async fn our_client_against_the_h2_crate_server() {
    let (c, s) = tcp_pair().await;
    let server = tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .initial_window_size(128 * 1024)
            .handshake::<_, Bytes>(s)
            .await
            .unwrap();
        let mut tasks = Vec::new();
        while let Some(accepted) = connection.accept().await {
            let (request, mut respond) = accepted.unwrap();
            tasks.push(tokio::spawn(async move {
                let mut body = request.into_body();
                let mut send = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                while let Some(data) = body.data().await {
                    let mut data = data.unwrap();
                    body.flow_control().release_capacity(data.len()).unwrap();
                    while !data.is_empty() {
                        send.reserve_capacity(data.len());
                        let capacity = poll_fn(|cx| send.poll_capacity(cx)).await.unwrap().unwrap();
                        send.send_data(data.split_to(capacity.min(data.len())), false)
                            .unwrap();
                    }
                }
                send.send_data(Bytes::new(), true).unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    });
    let (sender, connection) = client::handshake(c, Config::default());
    let driver = tokio::spawn(connection);
    tokio::time::timeout(
        Duration::from_secs(20),
        join_all(vec![
            exchange(&sender, 2 * 1024 * 1024, 3),
            exchange(&sender, 100_000, 4),
        ]),
    )
    .await
    .unwrap();
    drop(sender);
    driver.await.unwrap().unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn the_h2_crate_client_against_our_server() {
    let (c, s) = tcp_pair().await;
    let server = tokio::spawn(serve(server::handshake(s, Config::default())));
    let (sender, connection) = h2::client::Builder::new()
        .initial_window_size(128 * 1024)
        .handshake::<_, Bytes>(c)
        .await
        .unwrap();
    let driver = tokio::spawn(connection);
    let run = |seed: usize| {
        let sender = sender.clone();
        async move {
            let request = http::Request::builder()
                .method("POST")
                .uri("https://example.com/echo")
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut sender = sender.ready().await.unwrap();
            let (response, mut send) = sender.send_request(request, false).unwrap();
            let data = Bytes::from(pattern(1024 * 1024 + seed, seed));
            let expected = data.clone();
            let sending = async move {
                let mut data = data;
                while !data.is_empty() {
                    send.reserve_capacity(data.len().min(64 * 1024));
                    let capacity = poll_fn(|cx| send.poll_capacity(cx)).await.unwrap().unwrap();
                    send.send_data(data.split_to(capacity.min(data.len())), false)
                        .unwrap();
                }
                send.send_data(Bytes::new(), true).unwrap();
            };
            let receiving = async move {
                let response = response.await.unwrap();
                assert_eq!(response.status(), 200);
                let mut body = response.into_body();
                let mut got = Vec::new();
                while let Some(data) = body.data().await {
                    let data = data.unwrap();
                    body.flow_control().release_capacity(data.len()).unwrap();
                    got.extend_from_slice(&data);
                }
                got
            };
            let ((), got) = tokio::join!(sending, receiving);
            assert!(got == expected[..], "seed {seed}");
        }
    };
    tokio::time::timeout(
        Duration::from_secs(20),
        join_all(vec![run(5), run(6), run(7)]),
    )
    .await
    .unwrap();
    drop(sender);
    driver.await.unwrap().unwrap();
    assert_eq!(server.await.unwrap(), None);
}

#[tokio::test]
async fn a_dropped_stream_resets_the_peer_and_pings_are_answered() {
    let (c, s) = tcp_pair().await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut connection = server::handshake(s, Config::default());
        let (_, mut stream) = connection.accept().await.unwrap().unwrap();
        let reading = tokio::spawn(async move {
            let mut got = 0;
            loop {
                match poll_fn(|cx| stream.poll_chunk(cx, usize::MAX)).await {
                    Ok(Some(chunk)) => got += chunk.len(),
                    Ok(None) => return Ok(got),
                    Err(error) => return Err(error),
                }
            }
        });
        tokio::spawn(async move { while connection.accept().await.is_some() {} });
        tx.send(reading.await.unwrap()).unwrap();
    });
    let (sender, connection) = client::handshake(c, Config::default());
    tokio::spawn(connection);
    poll_fn(|cx| sender.poll_ping(cx)).await.unwrap();
    let (_response, mut stream) = sender.send_request(&request("/echo"), false).unwrap();
    stream.start_send(Bytes::from(vec![1; 1000]));
    poll_fn(|cx| stream.poll_flush_send(cx)).await.unwrap();
    drop(stream);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap(),
        Err(Error::Stream(Reason::CANCEL))
    );
    poll_fn(|cx| sender.poll_ping(cx)).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn graceful_shutdown_finishes_open_streams_and_refuses_new_ones() {
    let (c, s) = tcp_pair().await;
    let (go, gone) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let mut connection = server::handshake(s, Config::default());
        let (_, stream) = connection.accept().await.unwrap().unwrap();
        let task = tokio::spawn(echo(stream));
        connection.graceful_shutdown();
        let _ = go.send(());
        assert!(connection.accept().await.is_none());
        task.await.unwrap();
    });
    let (sender, connection) = client::handshake(c, Config::default());
    let driver = tokio::spawn(connection);
    let (response, stream) = sender.send_request(&request("/echo"), false).unwrap();
    gone.await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    writer.write_all(b"still served").await.unwrap();
    writer.shutdown().await.unwrap();
    response.await.unwrap();
    let mut got = Vec::new();
    reader.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"still served");
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert!(sender.send_request(&request("/echo"), false).is_err());
    drop((reader, writer, sender));
    let _ = driver.await.unwrap();
}

/// A server that echoes one stream of a raw client and shuts down; returns the client, once the
/// server ended its side with all it sent left unread, and the server's task.
async fn served_and_shut() -> (TcpStream, tokio::task::JoinHandle<()>) {
    let (mut c, s) = tcp_pair().await;
    let server = tokio::spawn(async move {
        let mut connection = server::handshake(s, Config::default());
        let (_, stream) = connection.accept().await.unwrap().unwrap();
        let task = tokio::spawn(echo(stream));
        connection.graceful_shutdown();
        assert!(connection.accept().await.is_none());
        task.await.unwrap();
    });
    let mut out = frame::PREFACE.to_vec();
    put_frame(&mut out, frame::SETTINGS, 0, 0, &[]);
    put_frame(
        &mut out,
        frame::HEADERS,
        frame::END_HEADERS,
        1,
        &request_block("/echo", &[]),
    );
    put_frame(&mut out, frame::DATA, frame::END_STREAM, 1, b"echoed");
    c.write_all(&out).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !c.ready(Interest::READABLE).await.unwrap().is_read_closed() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the server ends its side");
    (c, server)
}

#[tokio::test]
async fn a_done_server_reads_on_until_the_peer_closes() {
    // Frames the peer sends after the server's last, such as WINDOW_UPDATE for what it reads,
    // must not meet a closed socket: the kernel answers them with a reset, which fails the
    // peer's connection before it read all that was sent.
    let (mut c, server) = served_and_shut().await;
    let mut ping = Vec::new();
    put_frame(&mut ping, frame::PING, 0, 0, &[7; 8]);
    c.write_all(&ping).await.unwrap();
    let mut got = Vec::new();
    c.read_to_end(&mut got).await.unwrap();
    assert!(got.windows(6).any(|w| w == b"echoed"), "{got:?}");
    c.write_all(&ping)
        .await
        .expect("frames after the server's end are read");
    c.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("the server ends once the peer closes")
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_done_server_waits_for_the_peer_to_close_a_while_only() {
    for closes in [true, false] {
        let (mut c, s) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut connection = server::handshake(s, Config::default());
            let (_, stream) = connection.accept().await.unwrap().unwrap();
            drop(stream);
            connection.graceful_shutdown();
            assert!(connection.accept().await.is_none());
        });
        let mut out = frame::PREFACE.to_vec();
        put_frame(&mut out, frame::SETTINGS, 0, 0, &[]);
        put_frame(
            &mut out,
            frame::HEADERS,
            frame::END_HEADERS,
            1,
            &request_block("/", &[]),
        );
        c.write_all(&out).await.unwrap();
        c.read_to_end(&mut Vec::new()).await.unwrap();
        let start = tokio::time::Instant::now();
        let held = (!closes).then_some(c);
        server.await.unwrap();
        assert_eq!(start.elapsed().as_secs(), u64::from(!closes));
        drop(held);
    }
}

#[tokio::test]
async fn a_bad_preface_is_a_connection_error_with_goaway() {
    let (mut c, s) = tcp_pair().await;
    let server =
        tokio::spawn(async move { server::handshake(s, Config::default()).accept().await });
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(result, Some(Err(Error::Connection(Reason::PROTOCOL_ERROR)))),
        "{result:?}"
    );
    let mut rest = Vec::new();
    c.read_to_end(&mut rest).await.unwrap();
    let mut kinds = Vec::new();
    let mut at = 0;
    while at + HEADER_LEN <= rest.len() {
        let head = Head::parse(rest[at..at + HEADER_LEN].try_into().unwrap());
        let payload = &rest[at + HEADER_LEN..at + HEADER_LEN + head.len as usize];
        if head.kind == frame::GOAWAY {
            assert_eq!(frame::goaway(payload).unwrap().1, Reason::PROTOCOL_ERROR);
        }
        kinds.push(head.kind);
        at += HEADER_LEN + head.len as usize;
    }
    assert_eq!(kinds.first(), Some(&frame::SETTINGS));
    assert_eq!(kinds.last(), Some(&frame::GOAWAY));
}

/// Kind, flags, stream and payload.
type RawFrame = (u8, u8, u32, Vec<u8>);

fn put_frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    Head {
        len: payload.len() as u32,
        kind,
        flags,
        stream,
    }
    .put(out);
    out.extend_from_slice(payload);
}

fn request_block(path: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    let fields = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "a"),
        (":path", path),
    ];
    for (name, value) in fields.iter().chain(extra) {
        ours_h2::hpack::encode(name.as_bytes(), value.as_bytes(), &mut block);
    }
    block
}

/// A client of raw frames to our server, which holds every stream it accepts except those
/// for `/drop`, which it drops at once.
async fn raw_client() -> TcpStream {
    let (c, s) = tcp_pair().await;
    raw_client_over(c, s).await
}

async fn raw_client_over<C: AsyncWrite + Unpin>(mut c: C, s: impl Io + 'static) -> C {
    tokio::spawn(async move {
        let mut connection = server::handshake(s, Config::default());
        let mut held = Vec::new();
        while let Some(accepted) = connection.accept().await {
            if let Ok((fields, stream)) = accepted
                && fields.get(":path") != Some(b"/drop")
            {
                held.push(stream);
            }
        }
    });
    let mut start = frame::PREFACE.to_vec();
    put_frame(&mut start, frame::SETTINGS, 0, 0, &[]);
    c.write_all(&start).await.unwrap();
    c
}

/// Reads frames until one is `kind` on `stream` with the error code `code` (or any frame of
/// `kind` when `code` is `None`), and returns the frames read before it.
async fn read_until(
    c: &mut (impl AsyncRead + Unpin),
    kind: u8,
    stream: u32,
    code: Option<Reason>,
) -> Vec<(Head, Vec<u8>)> {
    let mut seen = Vec::new();
    let found = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let mut head = [0; HEADER_LEN];
            if c.read_exact(&mut head).await.is_err() {
                return false;
            }
            let head = Head::parse(&head);
            let mut payload = vec![0; head.len as usize];
            c.read_exact(&mut payload).await.unwrap();
            let reason = match head.kind {
                frame::RST_STREAM => frame::rst_stream(&payload).ok(),
                frame::GOAWAY => frame::goaway(&payload).ok().map(|(_, reason)| reason),
                _ => None,
            };
            if head.kind == kind
                && (kind == frame::GOAWAY || head.stream == stream)
                && (code.is_none() || reason == code)
            {
                return true;
            }
            seen.push((head, payload));
        }
    })
    .await;
    let kinds: Vec<_> = seen
        .iter()
        .map(|(head, payload)| (head.kind, head.stream, payload.len()))
        .collect();
    assert_eq!(
        found,
        Ok(true),
        "no frame {kind} on stream {stream} with {code:?}; read (kind, stream, len) {kinds:?}"
    );
    seen
}

#[tokio::test]
async fn protocol_violations_get_the_errors_rfc_9113_asks_for() {
    let priority_on_self = [0, 0, 0, 1, 255];
    let mut with_priority = priority_on_self.to_vec();
    with_priority.extend_from_slice(&request_block("/", &[]));
    let cases: [(&str, Vec<RawFrame>, u8, u32, Reason); 6] = [
        (
            "body shorter than content-length",
            vec![
                (
                    frame::HEADERS,
                    frame::END_HEADERS,
                    1,
                    request_block("/", &[("content-length", "5")]),
                ),
                (frame::DATA, frame::END_STREAM, 1, b"four".to_vec()),
            ],
            frame::RST_STREAM,
            1,
            Reason::PROTOCOL_ERROR,
        ),
        (
            "body longer than content-length",
            vec![
                (
                    frame::HEADERS,
                    frame::END_HEADERS,
                    1,
                    request_block("/", &[("content-length", "1")]),
                ),
                (frame::DATA, 0, 1, b"test".to_vec()),
            ],
            frame::RST_STREAM,
            1,
            Reason::PROTOCOL_ERROR,
        ),
        (
            "HEADERS depending on itself",
            vec![(
                frame::HEADERS,
                frame::END_HEADERS | frame::END_STREAM | frame::PRIORITY_FLAG,
                1,
                with_priority,
            )],
            frame::RST_STREAM,
            1,
            Reason::PROTOCOL_ERROR,
        ),
        (
            "PRIORITY depending on itself",
            vec![(frame::PRIORITY, 0, 1, priority_on_self.to_vec())],
            frame::RST_STREAM,
            1,
            Reason::PROTOCOL_ERROR,
        ),
        (
            "a stream id lower than one opened before",
            vec![
                (
                    frame::HEADERS,
                    frame::END_HEADERS | frame::END_STREAM,
                    5,
                    request_block("/", &[]),
                ),
                (
                    frame::HEADERS,
                    frame::END_HEADERS | frame::END_STREAM,
                    3,
                    request_block("/", &[]),
                ),
            ],
            frame::GOAWAY,
            0,
            Reason::PROTOCOL_ERROR,
        ),
        (
            "DATA after the peer's own RST_STREAM",
            vec![
                (
                    frame::HEADERS,
                    frame::END_HEADERS,
                    1,
                    request_block("/", &[]),
                ),
                (
                    frame::RST_STREAM,
                    0,
                    1,
                    Reason::CANCEL.0.to_be_bytes().to_vec(),
                ),
                (frame::DATA, 0, 1, b"late".to_vec()),
            ],
            frame::RST_STREAM,
            1,
            Reason::STREAM_CLOSED,
        ),
    ];
    for (case, frames, kind, stream, code) in cases {
        let mut c = raw_client().await;
        let mut out = Vec::new();
        for (kind, flags, stream, payload) in frames {
            put_frame(&mut out, kind, flags, stream, &payload);
        }
        c.write_all(&out).await.unwrap();
        let seen = read_until(&mut c, kind, stream, Some(code)).await;
        assert!(
            !seen.iter().any(|(head, _)| head.kind == frame::GOAWAY),
            "{case}: GOAWAY before the expected frame"
        );
    }
}

/// What costs a peer little and a server much, and what oversteps a window, ends the stream or
/// the connection with the error of RFC 9113 (sections 4.2, 5.4, 6.4, 6.6, 6.9, 6.10 and 10.5).
#[tokio::test]
async fn abuse_and_overrun_windows_are_cut_off() {
    let headers = |out: &mut Vec<u8>, flags: u8, stream: u32| {
        put_frame(out, frame::HEADERS, flags, stream, &request_block("/", &[]));
    };
    let repeated = |count: u32, put: &dyn Fn(&mut Vec<u8>, u32)| {
        let mut out = Vec::new();
        (0..count).for_each(|index| put(&mut out, index));
        out
    };
    let mut oversized = Vec::new();
    Head {
        len: Config::default().max_frame_size + 1,
        kind: frame::DATA,
        flags: 0,
        stream: 1,
    }
    .put(&mut oversized);
    let resets = |count| {
        repeated(count, &|out, index| {
            headers(out, frame::END_HEADERS, 2 * index + 1);
            frame::put_rst_stream(out, 2 * index + 1, Reason::CANCEL);
        })
    };
    let after_headers = |flags: u8, rest: Vec<u8>| {
        let mut out = Vec::new();
        headers(&mut out, flags, 1);
        [out, rest].concat()
    };
    let window = frame::MAX_WINDOW.to_be_bytes();
    let cases = [
        (
            "a frame larger than our SETTINGS_MAX_FRAME_SIZE",
            oversized,
            frame::GOAWAY,
            Reason::FRAME_SIZE_ERROR,
        ),
        (
            "requests reset as soon as sent",
            resets(300),
            frame::GOAWAY,
            Reason::ENHANCE_YOUR_CALM,
        ),
        (
            "a header block without an end",
            after_headers(
                0,
                repeated(100, &|out, _| {
                    put_frame(out, frame::CONTINUATION, 0, 1, &[]);
                }),
            ),
            frame::GOAWAY,
            Reason::ENHANCE_YOUR_CALM,
        ),
        (
            "DATA frames with nothing in them",
            after_headers(
                frame::END_HEADERS,
                repeated(1100, &|out, _| put_frame(out, frame::DATA, 0, 1, &[])),
            ),
            frame::GOAWAY,
            Reason::ENHANCE_YOUR_CALM,
        ),
        (
            "a frame inside a header block",
            after_headers(
                0,
                repeated(1, &|out, _| {
                    put_frame(out, frame::PING, 0, 0, &[0; 8]);
                }),
            ),
            frame::GOAWAY,
            Reason::PROTOCOL_ERROR,
        ),
        (
            "a pushed stream",
            after_headers(
                frame::END_HEADERS,
                repeated(1, &|out, _| {
                    put_frame(out, frame::PUSH_PROMISE, 0, 1, &[0, 0, 0, 2]);
                }),
            ),
            frame::GOAWAY,
            Reason::PROTOCOL_ERROR,
        ),
        (
            // Our SETTINGS are not acknowledged: the stream has the default window.
            "DATA past the stream's window",
            after_headers(
                frame::END_HEADERS,
                repeated(5, &|out, _| {
                    put_frame(out, frame::DATA, 0, 1, &[0; 16_384]);
                }),
            ),
            frame::RST_STREAM,
            Reason::FLOW_CONTROL_ERROR,
        ),
        (
            "a stream window past 2^31-1",
            after_headers(
                frame::END_HEADERS,
                repeated(1, &|out, _| {
                    put_frame(out, frame::WINDOW_UPDATE, 0, 1, &window);
                }),
            ),
            frame::RST_STREAM,
            Reason::FLOW_CONTROL_ERROR,
        ),
        (
            "a connection window past 2^31-1",
            repeated(1, &|out, _| {
                put_frame(out, frame::WINDOW_UPDATE, 0, 0, &window);
            }),
            frame::GOAWAY,
            Reason::FLOW_CONTROL_ERROR,
        ),
        (
            "SETTINGS that take a stream's window past 2^31-1",
            after_headers(
                frame::END_HEADERS,
                repeated(1, &|out, _| {
                    frame::put_window_update(out, 1, 1);
                    let entry = [&[0, 4][..], &window].concat();
                    put_frame(out, frame::SETTINGS, 0, 0, &entry);
                }),
            ),
            frame::GOAWAY,
            Reason::FLOW_CONTROL_ERROR,
        ),
    ];
    for (case, out, kind, code) in cases {
        // Not TCP, where a server that gives up with frames unread takes its GOAWAY back with a
        // reset.
        let (c, s) = tokio::io::duplex(1 << 20);
        let mut c = raw_client_over(c, s).await;
        c.write_all(&out).await.unwrap();
        let seen = read_until(&mut c, kind, 1, Some(code)).await;
        assert!(
            !seen.iter().any(|(head, _)| head.kind == frame::GOAWAY),
            "{case}: GOAWAY before the expected frame"
        );
    }

    let mut c = raw_client().await;
    let mut out = resets(100);
    put_frame(&mut out, frame::PING, 0, 0, &[7; 8]);
    c.write_all(&out).await.unwrap();
    let seen = read_until(&mut c, frame::PING, 0, None).await;
    assert!(
        !seen.iter().any(|(head, _)| head.kind == frame::GOAWAY),
        "a hundred resets are a busy client's"
    );
}

/// What a client sent before it saw our reset of a stream is ignored: the connection goes on.
#[tokio::test]
async fn frames_in_flight_after_our_reset_are_ignored() {
    let mut c = raw_client().await;
    let mut out = Vec::new();
    put_frame(
        &mut out,
        frame::HEADERS,
        frame::END_HEADERS,
        1,
        &request_block("/drop", &[]),
    );
    c.write_all(&out).await.unwrap();
    read_until(&mut c, frame::RST_STREAM, 1, Some(Reason::CANCEL)).await;
    out.clear();
    put_frame(&mut out, frame::DATA, 0, 1, b"in flight");
    let mut trailers = Vec::new();
    ours_h2::hpack::encode(b"x-trailer", b"1", &mut trailers);
    put_frame(
        &mut out,
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        1,
        &trailers,
    );
    put_frame(&mut out, frame::PING, 0, 0, &[7; 8]);
    c.write_all(&out).await.unwrap();
    let seen = read_until(&mut c, frame::PING, 0, None).await;
    assert!(
        !seen
            .iter()
            .any(|(head, _)| head.kind == frame::GOAWAY || head.kind == frame::RST_STREAM),
        "{:?}",
        seen.iter().map(|(head, _)| head).collect::<Vec<_>>()
    );
}

/// Our client against a server of raw frames that sent SETTINGS `settings` and read the client's
/// first request.
async fn raw_server(
    settings: &[(u16, u32)],
) -> (client::SendRequest, TcpStream, tokio::task::JoinHandle<()>) {
    let (c, mut s) = tcp_pair().await;
    let (sender, connection) = client::handshake(c, Config::default());
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut payload = Vec::new();
    for (id, value) in settings {
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&value.to_be_bytes());
    }
    let mut out = Vec::new();
    put_frame(&mut out, frame::SETTINGS, 0, 0, &payload);
    s.write_all(&out).await.unwrap();
    let mut preface = [0; 24];
    s.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, frame::PREFACE);
    (sender, s, driver)
}

#[tokio::test]
async fn our_client_learns_extended_connect_and_the_goaway_reason() {
    let (sender, mut s, _driver) = raw_server(&[(0x8, 1)]).await;
    let (response, _stream) = sender.send_request(&request("/"), true).unwrap();
    read_until(&mut s, frame::HEADERS, 1, None).await;
    let learned = tokio::time::timeout(Duration::from_secs(5), async {
        while !sender.extended_connect_enabled() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    assert!(
        learned.await.is_ok(),
        "SETTINGS_ENABLE_CONNECT_PROTOCOL not seen"
    );
    let mut out = Vec::new();
    frame::put_goaway(&mut out, 0, Reason::HTTP_1_1_REQUIRED);
    s.write_all(&out).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .unwrap();
    assert!(result.is_err(), "{result:?}");
    assert_eq!(sender.goaway_reason(), Some(Reason::HTTP_1_1_REQUIRED));
}

/// A server may answer in full and reset with NO_ERROR before the request body is done (RFC
/// 9113, section 8.1): the response still reads to its end.
#[tokio::test]
async fn a_full_response_then_reset_without_error_reads_to_its_end() {
    let (sender, mut s, _driver) = raw_server(&[]).await;
    assert!(!sender.extended_connect_enabled());
    let (response, mut stream) = sender.send_request(&request("/"), false).unwrap();
    read_until(&mut s, frame::HEADERS, 1, None).await;
    let mut block = Vec::new();
    ours_h2::hpack::encode(b":status", b"200", &mut block);
    let mut out = Vec::new();
    put_frame(&mut out, frame::HEADERS, frame::END_HEADERS, 1, &block);
    put_frame(&mut out, frame::DATA, frame::END_STREAM, 1, b"done");
    frame::put_rst_stream(&mut out, 1, Reason::NO_ERROR);
    s.write_all(&out).await.unwrap();
    let fields = tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fields.status(), Some(200));
    let mut body = Vec::new();
    stream.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"done");
}

/// Uploads on many streams at once from several threads, the server only reading: every
/// stream must finish.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_one_way_uploads_all_finish() {
    let (c, s) = tcp_pair().await;
    let server = tokio::spawn(async move {
        let mut connection = server::handshake(s, Config::default());
        let mut tasks = Vec::new();
        while let Some(accepted) = connection.accept().await {
            let (_, mut stream) = accepted.unwrap();
            tasks.push(tokio::spawn(async move {
                stream
                    .send_response(&Fields::new().with(":status", "200"), false)
                    .unwrap();
                let mut total = 0usize;
                while let Some(chunk) = poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
                    .await
                    .unwrap()
                {
                    total += chunk.len();
                }
                stream.start_send(Bytes::from(total.to_string()));
                poll_fn(|cx| stream.poll_finish(cx)).await.unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    });
    let (sender, connection) = client::handshake(c, Config::default());
    let driver = tokio::spawn(connection);
    let upload = |seed: usize| {
        let sender = sender.clone();
        async move {
            let (response, mut stream) = sender.send_request(&request("/up"), false).unwrap();
            let len = 24 * 1024 * 1024 + seed * 4099;
            let block = Bytes::from(pattern(64 * 1024, seed));
            let mut sent = 0;
            while sent < len {
                let n = block.len().min(len - sent);
                poll_fn(|cx| stream.poll_ready_send(cx)).await.unwrap();
                stream.start_send(block.slice(..n));
                sent += n;
            }
            poll_fn(|cx| stream.poll_finish(cx)).await.unwrap();
            response.await.unwrap();
            let mut answer = Vec::new();
            while let Some(chunk) = poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
                .await
                .unwrap()
            {
                answer.extend_from_slice(&chunk);
            }
            assert_eq!(
                String::from_utf8(answer).unwrap(),
                len.to_string(),
                "stream {seed}"
            );
        }
    };
    let uploads: Vec<_> = (0..8).map(|seed| tokio::spawn(upload(seed))).collect();
    tokio::time::timeout(Duration::from_secs(30), async {
        for upload in uploads {
            upload.await.unwrap();
        }
    })
    .await
    .expect("every upload finishes");
    drop(sender);
    driver.await.unwrap().unwrap();
    server.await.unwrap();
}

/// iperf's shape: a control stream trading small messages while a bulk stream uploads, many
/// such pairs opened and closed at once from several threads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_and_bulk_streams_interleave_without_stalling() {
    let (c, s) = tcp_pair().await;
    tokio::spawn(serve(server::handshake(s, Config::default())));
    let (sender, connection) = client::handshake(c, Config::default());
    tokio::spawn(connection);
    let session = |seed: usize| {
        let sender = sender.clone();
        async move {
            for round in 0..3 {
                let (response, control) = sender.send_request(&request("/echo"), false).unwrap();
                response.await.unwrap();
                let (mut control_read, mut control_write) = tokio::io::split(control);
                let bulk = exchange(
                    &sender,
                    4 * 1024 * 1024 + seed * 31 + round,
                    seed * 10 + round,
                );
                let talk = async {
                    for message in 0..20u8 {
                        control_write.write_all(&[message; 37]).await.unwrap();
                        control_write.flush().await.unwrap();
                        let mut back = [0u8; 37];
                        control_read.read_exact(&mut back).await.unwrap();
                        assert_eq!(back, [message; 37], "session {seed} round {round}");
                    }
                    control_write.shutdown().await.unwrap();
                };
                tokio::join!(bulk, talk);
            }
        }
    };
    let sessions: Vec<_> = (0..8).map(|seed| tokio::spawn(session(seed))).collect();
    tokio::time::timeout(Duration::from_secs(60), async {
        for session in sessions {
            session.await.unwrap();
        }
    })
    .await
    .expect("no stream stalls");
}

/// Uploads nobody reads, from their start or after a while, hold a part of the connection's
/// window and leave the rest to an upload beside them. The clock is paused: a stream that waits for
/// a busy machine would pass for an idle one, whose window the others are given too.
#[tokio::test(start_paused = true)]
async fn unread_streams_leave_window_to_the_others() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let config = Config {
        stream_window: 1024 * 1024,
        connection_window: 4 * 1024 * 1024,
        ..Config::default()
    };
    let (c, s) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let mut connection = server::handshake(s, config);
        while let Some(accepted) = connection.accept().await {
            let (fields, mut stream) = accepted.unwrap();
            let stalled = fields.get(":path") == Some(&b"/stall"[..]);
            tokio::spawn(async move {
                stream
                    .send_response(&Fields::new().with(":status", "200"), false)
                    .unwrap();
                let mut total = 0usize;
                while fields.get(":path") == Some(&b"/read-then-stall"[..])
                    && total < 4 * 1024 * 1024
                {
                    total += poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
                        .await
                        .unwrap()
                        .unwrap()
                        .len();
                }
                if stalled || total > 0 {
                    std::future::pending::<()>().await;
                }
                while let Some(chunk) = poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
                    .await
                    .unwrap()
                {
                    total += chunk.len();
                }
                stream.start_send(Bytes::from(total.to_string()));
                poll_fn(|cx| stream.poll_finish(cx)).await.unwrap();
            });
        }
    });
    let (sender, connection) = client::handshake(c, config);
    tokio::spawn(connection);
    let taken = Arc::new(AtomicUsize::new(0));
    // Six whole windows would be more than the connection's.
    let paths = [&["/read-then-stall"; 4][..], &["/stall"; 2]].concat();
    for path in paths {
        let (_, mut stream) = sender.send_request(&request(path), false).unwrap();
        let taken = Arc::clone(&taken);
        tokio::spawn(async move {
            let block = Bytes::from(pattern(16 * 1024, 3));
            loop {
                poll_fn(|cx| stream.poll_ready_send(cx)).await.unwrap();
                stream.start_send(block.clone());
                taken.fetch_add(block.len(), Ordering::Relaxed);
            }
        });
    }
    // What is read, a window each for the streams never read, then nothing more.
    let least = 4 * 4 * 1024 * 1024 + 2 * 1024 * 1024;
    let stalled = tokio::time::timeout(Duration::from_secs(20), async {
        let mut before = 0;
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let now = taken.load(Ordering::Relaxed);
            if now >= least && now == before {
                break;
            }
            before = now;
        }
    });
    assert!(
        stalled.await.is_ok(),
        "the unread streams took {} bytes",
        taken.load(Ordering::Relaxed)
    );

    let (response, mut stream) = sender.send_request(&request("/up"), false).unwrap();
    let len = 16 * 1024 * 1024;
    let upload = async {
        let block = Bytes::from(pattern(64 * 1024, 2));
        for _ in 0..len / block.len() {
            poll_fn(|cx| stream.poll_ready_send(cx)).await.unwrap();
            stream.start_send(block.clone());
        }
        poll_fn(|cx| stream.poll_finish(cx)).await.unwrap();
        response.await.unwrap();
        let mut answer = Vec::new();
        while let Some(chunk) = poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
            .await
            .unwrap()
        {
            answer.extend_from_slice(&chunk);
        }
        assert_eq!(String::from_utf8(answer).unwrap(), len.to_string());
    };
    tokio::time::timeout(Duration::from_secs(10), upload)
        .await
        .expect("the upload beside unread streams finishes");
}

/// Window that was read, but little enough to wait for more before it is given back, must come back
/// once unread streams took what was left: nothing else moves the connection then.
#[tokio::test]
async fn window_read_early_comes_back_when_unread_data_takes_the_rest() {
    const WINDOW: usize = 128 * 1024;
    const READ: usize = 48 * 1024;
    let config = Config {
        stream_window: WINDOW as u32,
        connection_window: WINDOW as u32,
        ..Config::default()
    };
    let (c, s) = tokio::io::duplex(1024 * 1024);
    let (accept, mut accepting) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut server = server::handshake(s, config);
        while let Some(Ok((_, stream))) = server.accept().await {
            accept.send(stream).unwrap();
        }
    });
    let (sender, connection) = client::handshake(c, config);
    tokio::spawn(connection);
    let mut open = Vec::new();
    let mut accepted = Vec::new();
    // One read whole, one never read that takes the rest, and one that needs what the first left.
    for (path, len) in [("/read", READ), ("/unread", WINDOW - READ), ("/late", 1024)] {
        let (_, mut stream) = sender.send_request(&request(path), false).unwrap();
        let sending = async {
            let mut data = Bytes::from(pattern(len, 1));
            while !data.is_empty() {
                let part = data.split_to(data.len().min(16 * 1024));
                poll_fn(|cx| stream.poll_ready_send(cx)).await.unwrap();
                stream.start_send(part);
            }
            poll_fn(|cx| stream.poll_flush_send(cx)).await.unwrap();
        };
        let reading = async {
            let mut stream = accepting.recv().await.unwrap();
            let mut read = 0;
            while path != "/unread" && read < len {
                let chunk = poll_fn(|cx| stream.poll_chunk(cx, usize::MAX));
                read += chunk.await.unwrap().unwrap().len();
            }
            stream
        };
        let both = async { tokio::join!(sending, reading) };
        let done = tokio::time::timeout(Duration::from_secs(5), both).await;
        accepted.push(done.unwrap_or_else(|_| panic!("{path} is stuck")).1);
        open.push(stream);
    }
}

#[tokio::test]
async fn trailers_end_a_side_and_reach_the_peer() {
    let (c, s) = tcp_pair().await;
    let mut server = server::handshake(s, Config::default());
    let (sender, connection) = client::handshake(c, Config::default());
    let driver = tokio::spawn(connection);
    let serving = tokio::spawn(async move {
        let (_, mut stream) = server.accept().await.unwrap().unwrap();
        stream
            .send_response(&Fields::new().with(":status", "200"), false)
            .unwrap();
        let mut got = Vec::new();
        while let Some(chunk) = poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
            .await
            .unwrap()
        {
            got.extend_from_slice(&chunk);
        }
        let trailers = stream.trailers().expect("the client's trailers");
        assert_eq!(trailers.get("x-sum"), Some(&b"3"[..]));
        poll_fn(|cx| stream.poll_ready_send(cx)).await.unwrap();
        stream.start_send(Bytes::from(got));
        poll_fn(|cx| stream.poll_finish_trailers(cx, &Fields::new().with("grpc-status", "0")))
            .await
            .unwrap();
        while server.accept().await.is_some() {}
    });
    let (response, mut stream) = sender.send_request(&request("/t"), false).unwrap();
    stream.start_send(Bytes::from_static(b"abc"));
    poll_fn(|cx| stream.poll_finish_trailers(cx, &Fields::new().with("x-sum", "3")))
        .await
        .unwrap();
    assert_eq!(response.await.unwrap().status(), Some(200));
    let mut got = Vec::new();
    while let Some(chunk) = poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
        .await
        .unwrap()
    {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, b"abc");
    assert_eq!(
        stream
            .trailers()
            .and_then(|t| t.get("grpc-status").map(<[u8]>::to_vec)),
        Some(b"0".to_vec())
    );
    drop((stream, sender));
    tokio::time::timeout(Duration::from_secs(5), driver)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    serving.await.unwrap();
}

/// A peer that sends frames the server answers with RST_STREAM and never reads: the replies
/// queued while the server's writes stall stay bounded, and the connection ends with
/// ENHANCE_YOUR_CALM.
#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_read_its_resets_is_cut_off() {
    type FrameFor = fn(u32) -> Vec<u8>;
    let cases: [(&str, FrameFor); 2] = [
        ("PRIORITY of length 0", |_| {
            let mut out = Vec::new();
            put_frame(&mut out, frame::PRIORITY, 0, 1, &[]);
            out
        }),
        ("HEADERS that are no request", |index| {
            let mut out = Vec::new();
            put_frame(
                &mut out,
                frame::HEADERS,
                frame::END_HEADERS | frame::END_STREAM,
                2 * index + 1,
                &[],
            );
            out
        }),
    ];
    const FRAMES: u32 = 100_000;
    for (case, frame_for) in cases {
        let (mut c, s) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut connection = server::handshake(s, Config::default());
            while connection.accept().await.is_some() {}
        });
        let mut flood = frame::PREFACE.to_vec();
        put_frame(&mut flood, frame::SETTINGS, 0, 0, &[]);
        for index in 0..FRAMES {
            flood.extend_from_slice(&frame_for(index));
        }
        // The server stops reading once it gives up on the peer.
        for chunk in flood.chunks(4096) {
            let write = c.write_all(chunk);
            if tokio::time::timeout(Duration::from_millis(500), write)
                .await
                .is_err()
            {
                break;
            }
        }
        let mut resets = 0;
        let goaway = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let mut head = [0; HEADER_LEN];
                c.read_exact(&mut head).await.ok()?;
                let head = Head::parse(&head);
                let mut payload = vec![0; head.len as usize];
                c.read_exact(&mut payload).await.ok()?;
                match head.kind {
                    frame::RST_STREAM => resets += 1,
                    frame::GOAWAY => return frame::goaway(&payload).ok().map(|(_, r)| r),
                    _ => {}
                }
            }
        })
        .await;
        assert_eq!(
            goaway,
            Ok(Some(Reason::ENHANCE_YOUR_CALM)),
            "{case}: after {resets} RST_STREAM"
        );
        assert!(
            resets <= 3 * 4096,
            "{case}: {resets} RST_STREAM queued for {FRAMES} frames"
        );
    }
}

/// A peer that sends requests the application answers at once (a wrong path's 404) and never
/// reads: the server stops reading it rather than queue answers without end.
#[tokio::test(start_paused = true)]
async fn answers_to_a_peer_that_does_not_read_stay_bounded() {
    const FRAMES: u32 = 100_000;
    let (mut c, s) = tokio::io::duplex(4096);
    // No stream is refused for the limit: only the answers are in question.
    let config = Config {
        max_concurrent_streams: FRAMES,
        ..Config::default()
    };
    let serving = tokio::spawn(async move {
        let mut connection = server::handshake(s, config);
        while let Some(Ok((_, mut send))) = connection.accept().await {
            let _ = send.send_response(
                &Fields::new()
                    .with(":status", "404")
                    .with("content-length", "0"),
                true,
            );
        }
    });
    let mut flood = frame::PREFACE.to_vec();
    put_frame(&mut flood, frame::SETTINGS, 0, 0, &[]);
    // GET https / with :authority "a", not indexed.
    let block = [0x82, 0x87, 0x84, 0x01, 0x01, b'a'];
    for index in 0..FRAMES {
        put_frame(
            &mut flood,
            frame::HEADERS,
            frame::END_HEADERS | frame::END_STREAM,
            2 * index + 1,
            &block,
        );
    }
    let mut written = 0;
    for chunk in flood.chunks(4096) {
        let write = c.write_all(chunk);
        if tokio::time::timeout(Duration::from_millis(500), write)
            .await
            .is_err()
        {
            break;
        }
        written += chunk.len();
    }
    assert!(
        written < flood.len(),
        "the server read all {FRAMES} requests"
    );
    let mut answers = 0;
    let mut head = [0; HEADER_LEN];
    while let Ok(Ok(_)) =
        tokio::time::timeout(Duration::from_millis(500), c.read_exact(&mut head)).await
    {
        let head = Head::parse(&head);
        let mut payload = vec![0; head.len as usize];
        c.read_exact(&mut payload).await.unwrap();
        if head.kind == frame::HEADERS {
            answers += 1;
        }
    }
    serving.abort();
    assert!(
        answers <= 2 * 4096 + 1024,
        "{answers} answers queued for {written} bytes of requests"
    );
}

async fn read_frame(c: &mut TcpStream) -> RawFrame {
    let mut head = [0; HEADER_LEN];
    c.read_exact(&mut head).await.unwrap();
    let head = Head::parse(&head);
    let mut payload = vec![0; head.len as usize];
    c.read_exact(&mut payload).await.unwrap();
    (head.kind, head.flags, head.stream, payload)
}

/// With a window estimate the server sends what grpc-go v1.84 does, frame for frame: nothing
/// but the ACK at the start, the connection's window back on receipt with a quarter used, a
/// BDP PING on the first DATA, and on its ACK twice the sample as both windows.
#[tokio::test]
async fn a_window_estimate_grows_the_windows_as_grpc_go_does() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let (mut c, s) = tcp_pair().await;
        tokio::spawn(async move {
            let config = Config {
                settings_written: true,
                estimate_window: true,
                max_frame_size: 16384,
                ..Config::default()
            };
            let mut connection = server::handshake(s, config);
            let mut held = Vec::new();
            while let Some(Ok((_, stream))) = connection.accept().await {
                held.push(stream);
            }
        });
        let mut out = frame::PREFACE.to_vec();
        put_frame(&mut out, frame::SETTINGS, 0, 0, &[]);
        put_frame(&mut out, frame::SETTINGS, frame::ACK, 0, &[]);
        c.write_all(&out).await.unwrap();
        assert_eq!(
            read_frame(&mut c).await,
            (frame::SETTINGS, frame::ACK, 0, vec![])
        );
        let mut out = Vec::new();
        put_frame(
            &mut out,
            frame::HEADERS,
            frame::END_HEADERS,
            1,
            &request_block("/svc/Tun", &[]),
        );
        for _ in 0..4 {
            put_frame(&mut out, frame::DATA, 0, 1, &[0; 15000]);
        }
        c.write_all(&out).await.unwrap();
        let bdp_ping = vec![2, 4, 16, 16, 9, 14, 7, 7];
        let update = |n: u32| (frame::WINDOW_UPDATE, 0, 0, n.to_be_bytes().to_vec());
        let mut got = Vec::new();
        for _ in 0..3 {
            got.push(read_frame(&mut c).await);
        }
        assert_eq!(
            got,
            [
                update(15000),
                (frame::PING, 0, 0, bdp_ping.clone()),
                update(30000)
            ]
        );
        let mut out = Vec::new();
        put_frame(&mut out, frame::PING, frame::ACK, 0, &bdp_ping);
        c.write_all(&out).await.unwrap();
        let mut got = Vec::new();
        for _ in 0..2 {
            got.push(read_frame(&mut c).await);
        }
        assert_eq!(
            got,
            [
                update(54465),
                (frame::SETTINGS, 0, 0, vec![0, 4, 0, 1, 0xd4, 0xc0])
            ]
        );
    })
    .await
    .unwrap();
}

/// The bytes Go's `x/net/http2` v0.58 client opens with, captured from its socket.
#[tokio::test]
async fn the_go_profile_opens_as_go_s_client_does() {
    const GO: &str = concat!(
        "505249202a20485454502f322e300d0a0d0a534d0d0a0d0a",
        "000018040000000000000200000000000400400000000500004000000600a00000",
        "00000408000000000040000000"
    );
    let (ours, mut peer) = tokio::io::duplex(1 << 16);
    let (_sender, connection) = client::handshake(ours, Config::go_client());
    let driver = tokio::spawn(connection);
    let mut got = vec![0; GO.len() / 2];
    tokio::time::timeout(Duration::from_secs(5), peer.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    let hex: String = got.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, GO);
    driver.abort();
}

/// Connection window assigned to a stream whose own window is nearly used up must not stay with
/// it: nobody reads that stream, and the others wait for the window it cannot use.
#[tokio::test(start_paused = true)]
async fn a_stalled_stream_keeps_no_window_the_others_wait_for() {
    const UNIT: usize = 16 * 1024;
    let config = Config {
        stream_window: 4 * UNIT as u32,
        connection_window: 6 * UNIT as u32,
        ..Config::default()
    };
    let (c, s) = tokio::io::duplex(1024 * 1024);
    let (accept, mut accepting) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut server = server::handshake(s, config);
        while let Some(Ok((_, stream))) = server.accept().await {
            accept.send(stream).unwrap();
        }
    });
    let (sender, connection) = client::handshake(c, config);
    tokio::spawn(connection);
    let settle = || tokio::time::sleep(Duration::from_millis(1));
    async fn send(stream: &mut Stream, len: usize) {
        poll_fn(|cx| stream.poll_ready_send(cx)).await.unwrap();
        stream.start_send(Bytes::from(pattern(len, 1)));
        poll_fn(|cx| stream.poll_flush_send(cx)).await.unwrap();
    }
    let (_a, mut unread) = sender.send_request(&request("/unread"), false).unwrap();
    let (_b, mut read) = sender.send_request(&request("/read"), false).unwrap();
    let _unread_at_server = accepting.recv().await.unwrap();
    let mut read_at_server = accepting.recv().await.unwrap();
    settle().await;
    send(&mut unread, 3 * UNIT).await;
    send(&mut read, 3 * UNIT).await;
    let waiting = tokio::spawn(async move {
        send(&mut unread, 3 * UNIT).await;
        unread
    });
    settle().await;
    let mut got = 0;
    while got < 3 * UNIT {
        let chunk = poll_fn(|cx| read_at_server.poll_chunk(cx, usize::MAX));
        got += chunk.await.unwrap().unwrap().len();
    }
    settle().await;
    tokio::time::timeout(Duration::from_secs(60), send(&mut read, 1024))
        .await
        .expect("the stream that is read goes on");
    assert!(!waiting.is_finished());
}
