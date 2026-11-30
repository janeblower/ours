//! Streams served on another thread than the connection's driver, as a shard hands an HTTP/2
//! stream's relay to another: every wakeup between the two crosses threads.
use bytes::Bytes;
use ours_h2::{Config, Error, Fields, Reason, Stream, client, server};
use std::future::poll_fn;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;

/// A single-threaded runtime on a thread of its own, as a shard is.
struct Shard {
    handle: Handle,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Shard {
    fn start() -> Shard {
        let (handle_sender, handle_receiver) = std::sync::mpsc::channel();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            handle_sender.send(runtime.handle().clone()).unwrap();
            runtime.block_on(async {
                let _ = stopped.await;
            });
        });
        Shard {
            handle: handle_receiver.recv().unwrap(),
            stop: Some(stop),
            thread: Some(thread),
        }
    }
}

impl Drop for Shard {
    fn drop(&mut self) {
        let _ = self.stop.take().map(|stop| stop.send(()));
        let _ = self.thread.take().map(std::thread::JoinHandle::join);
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

/// A server whose connection is driven on `driver` and whose streams are handed to `handler`,
/// one task each, running `serve` there.
async fn serve_apart<F, T>(
    io: TcpStream,
    config: Config,
    driver: &Shard,
    handler: Handle,
    serve: F,
) -> tokio::task::JoinHandle<Vec<T>>
where
    F: Fn(Stream) -> tokio::task::JoinHandle<T> + Send + 'static,
    T: Send + 'static,
{
    let std_io = io.into_std().unwrap();
    driver.handle.spawn(async move {
        let _handler = handler;
        let mut connection = server::handshake(TcpStream::from_std(std_io).unwrap(), config);
        let mut tasks = Vec::new();
        while let Some(Ok((_, stream))) = connection.accept().await {
            tasks.push(serve(stream));
        }
        let mut results = Vec::new();
        for task in tasks {
            results.push(task.await.unwrap());
        }
        results
    })
}

#[tokio::test]
async fn streams_echo_with_their_relay_on_another_thread() {
    let (driver, relays) = (Shard::start(), Shard::start());
    let (c, s) = tcp_pair().await;
    let handle = relays.handle.clone();
    let server = serve_apart(
        s,
        Config::default(),
        &driver,
        relays.handle.clone(),
        move |mut stream| {
            handle.spawn(async move {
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
            })
        },
    )
    .await;
    let (sender, connection) = client::handshake(c, Config::default());
    let client_driver = tokio::spawn(connection);
    let exchanges: Vec<_> = (0..4)
        .map(|seed| {
            let (response, stream) = sender.send_request(&request(), false).unwrap();
            tokio::spawn(async move {
                let data = pattern(3 * 1024 * 1024 + seed * 4099, seed);
                let (mut reader, mut writer) = tokio::io::split(stream);
                let send = async {
                    writer.write_all(&data).await.unwrap();
                    writer.shutdown().await.unwrap();
                };
                let receive = async {
                    assert_eq!(response.await.unwrap().status(), Some(200));
                    let mut got = Vec::new();
                    reader.read_to_end(&mut got).await.unwrap();
                    got
                };
                let ((), got) = tokio::join!(send, receive);
                assert_eq!(got.len(), data.len(), "seed {seed}");
                assert!(got == data, "echo of seed {seed} differs");
            })
        })
        .collect();
    tokio::time::timeout(Duration::from_secs(30), async {
        for exchange in exchanges {
            exchange.await.unwrap();
        }
        drop(sender);
        client_driver.await.unwrap().unwrap();
        assert_eq!(
            server.await.unwrap().len(),
            4,
            "every stream ended and the connection with them"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_relay_that_does_not_read_holds_the_sender_back_across_threads() {
    let (driver, relays) = (Shard::start(), Shard::start());
    let tight = Config {
        stream_window: 64 * 1024,
        connection_window: 128 * 1024,
        max_frame_size: 16_384,
        ..Config::default()
    };
    let (c, s) = tcp_pair().await;
    let (start, started) = tokio::sync::oneshot::channel::<()>();
    let started = std::sync::Mutex::new(Some(started));
    let handle = relays.handle.clone();
    let server = serve_apart(
        s,
        tight,
        &driver,
        relays.handle.clone(),
        move |mut stream| {
            let started = started.lock().unwrap().take().expect("one stream");
            handle.spawn(async move {
                stream
                    .send_response(&Fields::new().with(":status", "200"), false)
                    .unwrap();
                started.await.unwrap();
                let mut got = Vec::new();
                while let Some(chunk) = poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
                    .await
                    .unwrap()
                {
                    got.extend_from_slice(&chunk);
                }
                got
            })
        },
    )
    .await;
    let (sender, connection) = client::handshake(c, tight);
    tokio::spawn(connection);
    let (_response, mut stream) = sender.send_request(&request(), false).unwrap();
    let data = pattern(1024 * 1024, 7);
    let mut sent = 0;
    let stalled = tokio::time::timeout(Duration::from_millis(500), async {
        while sent < data.len() {
            let n = 16 * 1024;
            poll_fn(|cx| stream.poll_ready_send(cx)).await.unwrap();
            stream.start_send(Bytes::copy_from_slice(&data[sent..sent + n]));
            sent += n;
        }
    })
    .await;
    assert!(
        stalled.is_err(),
        "the sender was not held back: {sent} bytes queued"
    );
    // The stream window, what the stream may queue, and the write taken last.
    assert!(
        sent <= 64 * 1024 + 256 * 1024 + 16 * 1024,
        "held back only after {sent} bytes"
    );
    start.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        poll_fn(|cx| stream.poll_flush_send(cx)).await.unwrap();
        while sent < data.len() {
            poll_fn(|cx| stream.poll_ready_send(cx)).await.unwrap();
            stream.start_send(Bytes::copy_from_slice(&data[sent..sent + 16 * 1024]));
            sent += 16 * 1024;
        }
        poll_fn(|cx| stream.poll_finish(cx)).await.unwrap();
        drop((stream, sender));
        let got = server.await.unwrap().pop().unwrap();
        assert_eq!(got.len(), data.len());
        assert!(got == data, "the data arrived changed");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn resets_and_drops_cross_threads_both_ways() {
    let (driver, relays) = (Shard::start(), Shard::start());
    let (c, s) = tcp_pair().await;
    let handle = relays.handle.clone();
    let server = serve_apart(
        s,
        Config::default(),
        &driver,
        relays.handle.clone(),
        move |mut stream| {
            handle.spawn(async move {
                stream
                    .send_response(&Fields::new().with(":status", "200"), false)
                    .unwrap();
                let first = poll_fn(|cx| stream.poll_chunk(cx, usize::MAX)).await;
                match first {
                    // The stream that says "drop" is dropped here, which resets it with CANCEL.
                    Ok(Some(chunk)) if &chunk[..] == b"drop" => Ok(()),
                    // The other one waits, parked on this thread, for the client's reset.
                    _ => loop {
                        match poll_fn(|cx| stream.poll_chunk(cx, usize::MAX)).await {
                            Ok(Some(_)) => {}
                            Ok(None) => break Ok(()),
                            Err(error) => break Err(error),
                        }
                    },
                }
            })
        },
    )
    .await;
    let (sender, connection) = client::handshake(c, Config::default());
    let client_driver = tokio::spawn(connection);
    tokio::time::timeout(Duration::from_secs(10), async {
        let (response, mut dropped) = sender.send_request(&request(), false).unwrap();
        assert_eq!(response.await.unwrap().status(), Some(200));
        dropped.start_send(Bytes::from_static(b"drop"));
        poll_fn(|cx| dropped.poll_flush_send(cx)).await.unwrap();
        let ended = poll_fn(|cx| match dropped.poll_chunk(cx, usize::MAX) {
            Poll::Ready(Ok(Some(_))) => Poll::Pending,
            other => other,
        })
        .await;
        assert_eq!(
            ended,
            Err(Error::Stream(Reason::CANCEL)),
            "the relay's drop reached the client"
        );

        let (response, mut reset) = sender.send_request(&request(), false).unwrap();
        assert_eq!(response.await.unwrap().status(), Some(200));
        reset.start_send(Bytes::from_static(b"wait"));
        poll_fn(|cx| reset.poll_flush_send(cx)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        reset.reset(Reason::CANCEL);
        drop((dropped, reset));
        drop(sender);
        client_driver.await.unwrap().unwrap();
        let results = server.await.unwrap();
        assert_eq!(
            results,
            vec![Ok(()), Err(Error::Stream(Reason::CANCEL))],
            "the parked relay woke to the reset"
        );
    })
    .await
    .unwrap();
}
