//! Client and server of this crate over one connection: both protocols, streams opened and
//! closed, kept alive, and many at once, plus the client pool and the request framing of a
//! connection.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ours_api::Destination;
use ours_api::stream::AsyncStream;
use ours_mod_mux::client::{Client, ClientConfig, RequestStream, ServerConfig, accept_server};
use ours_mod_mux::padding;
use ours_mod_mux::session::{AnySession, ClientStream, Options, ServerStream};
use ours_mod_mux::{Protocol, smux, yamux};
use ours_wire::sing_mux::{self as protocol, Request};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

fn smux_pair() -> (Arc<smux::Session>, Arc<smux::Session>) {
    let (client, server) = duplex(1 << 20);
    let client = smux::Session::client(client, smux::Config::default()).unwrap();
    let server = smux::Session::server(server, smux::Config::default()).unwrap();
    (client, server)
}

fn yamux_pair() -> (Arc<yamux::Session>, Arc<yamux::Session>) {
    let (client, server) = duplex(1 << 20);
    let client = yamux::Session::client(client, yamux::Config::default()).unwrap();
    let server = yamux::Session::server(server, yamux::Config::default()).unwrap();
    (client, server)
}

#[tokio::test]
async fn smux_streams_carry_data_both_ways() {
    let (client, server) = smux_pair();
    let accepting = ours_api::task::spawn(async move {
        let mut stream = server.accept().await.unwrap();
        let mut received = [0u8; 10];
        stream.read_exact(&mut received).await.unwrap();
        stream.write_all(&received).await.unwrap();
        stream.shutdown().await.unwrap();
        (server, received)
    });
    let mut stream = client.open().await.unwrap();
    stream.write_all(b"hello smux").await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"hello smux");
    let (server, received) = accepting.await.unwrap();
    assert_eq!(&received, b"hello smux");
    client.close();
    server.close();
}

#[tokio::test]
async fn yamux_streams_carry_data_both_ways() {
    let (client, server) = yamux_pair();
    let accepting = ours_api::task::spawn(async move {
        let mut stream = server.accept().await.unwrap();
        let mut received = [0u8; 11];
        stream.read_exact(&mut received).await.unwrap();
        stream.write_all(&received).await.unwrap();
        stream.shutdown().await.unwrap();
        (server, received)
    });
    let mut stream = client.open().await.unwrap();
    stream.write_all(b"hello yamux").await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"hello yamux");
    let (server, received) = accepting.await.unwrap();
    assert_eq!(&received, b"hello yamux");
    client.close();
    server.close();
}

#[tokio::test]
async fn smux_carries_many_concurrent_streams() {
    let (client, server) = smux_pair();
    ours_api::task::spawn(async move {
        while let Ok(mut stream) = server.accept().await {
            ours_api::task::spawn(async move {
                let mut data = vec![0u8; 4096];
                if stream.read_exact(&mut data).await.is_ok() {
                    let _ = stream.write_all(&data).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    let mut tasks = Vec::new();
    for index in 0..32u8 {
        let client = Arc::clone(&client);
        tasks.push(ours_api::task::spawn(async move {
            let mut stream = client.open().await.unwrap();
            let message = vec![index; 4096];
            stream.write_all(&message).await.unwrap();
            let mut echoed = vec![0u8; 4096];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, message);
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(client.num_streams(), 0);
    client.close();
}

#[tokio::test]
async fn yamux_carries_many_concurrent_streams() {
    let (client, server) = yamux_pair();
    ours_api::task::spawn(async move {
        while let Ok(mut stream) = server.accept().await {
            ours_api::task::spawn(async move {
                let mut data = vec![0u8; 16 * 1024];
                if stream.read_exact(&mut data).await.is_ok() {
                    let _ = stream.write_all(&data).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    let mut tasks = Vec::new();
    for index in 0..32u8 {
        let client = Arc::clone(&client);
        tasks.push(ours_api::task::spawn(async move {
            let mut stream = client.open().await.unwrap();
            let message = vec![index; 16 * 1024];
            stream.write_all(&message).await.unwrap();
            let mut echoed = vec![0u8; 16 * 1024];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, message);
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(client.num_streams(), 0);
    client.close();
}

#[tokio::test]
async fn yamux_flow_control_carries_more_than_a_window() {
    let (client, server) = yamux_pair();
    let accepting = ours_api::task::spawn(async move {
        let mut stream = server.accept().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        received
    });
    let mut stream = client.open().await.unwrap();
    let payload: Vec<u8> = (0..3 * 1024 * 1024u32).map(|i| (i / 251) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    assert!(accepting.await.unwrap() == payload);
    client.close();
}

#[tokio::test]
async fn smux_peer_close_ends_the_read() {
    let (client, server) = smux_pair();
    let mut stream = client.open().await.unwrap();
    let mut inbound = server.accept().await.unwrap();
    inbound.write_all(b"last words").await.unwrap();
    inbound.shutdown().await.unwrap();
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"last words");
    client.close();
}

#[tokio::test]
async fn yamux_half_close_leaves_the_read_open() {
    let (client, server) = yamux_pair();
    let accepting = ours_api::task::spawn(async move {
        let mut stream = server.accept().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        stream.write_all(b"answer").await.unwrap();
        stream.shutdown().await.unwrap();
        (server, received)
    });
    let mut stream = client.open().await.unwrap();
    stream.write_all(b"question").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut answered = Vec::new();
    stream.read_to_end(&mut answered).await.unwrap();
    assert_eq!(answered, b"answer");
    assert_eq!(accepting.await.unwrap().1, b"question");
    client.close();
}

/// Keepalive is what keeps an idle session open: one whose peer sends none goes.
#[tokio::test(start_paused = true)]
async fn smux_keepalive_keeps_an_idle_session_open() {
    let config = smux::Config {
        keepalive: Some(Duration::from_secs(10)),
        keepalive_timeout: Duration::from_secs(30),
        ..smux::Config::default()
    };
    let (client, server) = duplex(1 << 16);
    let client = smux::Session::client(client, config.clone()).unwrap();
    let server = smux::Session::server(server, config.clone()).unwrap();
    let (alone, _peer) = duplex(1 << 16);
    let alone = smux::Session::client(alone, config).unwrap();
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(!client.is_closed());
    assert!(!server.is_closed());
    assert!(alone.is_closed());
    let mut stream = client.open().await.unwrap();
    stream.write_all(b"still here").await.unwrap();
    let mut inbound = server.accept().await.unwrap();
    let mut received = [0u8; 10];
    inbound.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"still here");
    client.close();
    server.close();
}

#[tokio::test(start_paused = true)]
async fn yamux_ping_measures_a_round_trip() {
    let (client, mut server) = duplex(1 << 16);
    let client = yamux::Session::client(client, yamux::Config::default()).unwrap();
    let answer = async {
        let mut ping = [0u8; 12];
        server.read_exact(&mut ping).await.unwrap();
        assert_eq!(ping[..4], [0, 2, 0, 1]);
        tokio::time::sleep(Duration::from_secs(2)).await;
        ping[3] = 2;
        server.write_all(&ping).await.unwrap();
    };
    let (round_trip, ()) = tokio::join!(client.ping(), answer);
    let round_trip = round_trip.unwrap();
    assert!((2..3).contains(&round_trip.as_secs()), "{round_trip:?}");
    client.close();
}

#[tokio::test]
async fn a_closed_session_ends_its_streams() {
    let (client, server) = smux_pair();
    let mut stream = client.open().await.unwrap();
    let _inbound = server.accept().await.unwrap();
    server.close();
    let mut buffer = [0u8; 8];
    let result = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer))
        .await
        .unwrap();
    assert_eq!(
        result.unwrap(),
        0,
        "a stream of a closed session reads its end"
    );
    assert!(stream.write_all(b"x").await.is_err());
    client.close();
}

/// A download cut off with its connection must not look complete.
#[tokio::test]
async fn a_connection_lost_within_a_frame_cuts_its_smux_streams_off() {
    // SYN of stream 1, then data of 10 bytes: the header alone, a part of it, a part of the data.
    let syn = [1, 0, 0, 0, 1, 0, 0, 0];
    let data = *b"\x01\x02\x0a\x00\x01\x00\x00\x00half";
    for cut in [3, 8, 12] {
        let (mut peer, conn) = duplex(1024);
        let server = smux::Session::server(conn, smux::Config::default()).unwrap();
        peer.write_all(&syn).await.unwrap();
        peer.write_all(&data[..cut]).await.unwrap();
        let mut stream = server.accept().await.unwrap();
        drop(peer);
        let mut buffer = [0; 16];
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buffer));
        let error = read.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof, "{cut}");
    }
}

#[tokio::test]
async fn padded_connection_round_trips_a_session() {
    let (client_conn, server_conn) = duplex(1 << 20);
    let config = smux::Config::default();
    let client = smux::Session::client(padding::Padded::new(client_conn), config.clone()).unwrap();
    let server = smux::Session::server(padding::Padded::new(server_conn), config).unwrap();
    let accepting = ours_api::task::spawn(async move {
        let mut stream = server.accept().await.unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        data
    });
    let mut stream = client.open().await.unwrap();
    stream.write_all(b"padded").await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(accepting.await.unwrap(), b"padded");
    client.close();
}

#[tokio::test]
async fn smux_session_counts_its_streams() {
    let (client, server) = smux_pair();
    let stream = client.open().await.unwrap();
    assert_eq!(client.num_streams(), 1);
    let _inbound = server.accept().await.unwrap();
    assert_eq!(server.num_streams(), 1);
    drop(stream);
    assert_eq!(client.num_streams(), 0);
    assert!(client.can_take_new_request());
    client.close();
}

#[tokio::test]
async fn the_client_opens_a_session_and_frames_the_request() {
    // One session over a channel; both sides run this crate.
    let dialed = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&dialed);
    let (client_conn, server_conn) = duplex(1 << 20);
    let config = ServerConfig::default();
    let server = ours_api::task::spawn(async move {
        let session = accept_server(Box::new(server_conn) as Box<dyn AsyncStream>, &config)
            .await
            .unwrap();
        let stream = session.accept().await.unwrap();
        let (mut stream, request) = ServerStream::accept(stream).await.unwrap();
        let mut data = vec![0u8; 16];
        stream.read_exact(&mut data).await.unwrap();
        stream.write_all(&data).await.unwrap();
        stream.shutdown().await.unwrap();
        request.destination
    });
    let shared_conn = Arc::new(tokio::sync::Mutex::new(Some(client_conn)));
    let dialer: ours_mod_mux::client::Dialer = Arc::new(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        let shared_conn = Arc::clone(&shared_conn);
        Box::pin(async move {
            let conn = shared_conn.lock().await.take().expect("one session");
            Ok(ours_api::Stream::Boxed(Box::new(conn)))
        })
    });
    let options = Options {
        enabled: true,
        protocol: "smux".into(),
        ..Options::default()
    };
    let client = Client::new(ClientConfig::new(options).unwrap(), dialer);
    let destination = Destination::Domain("example.com".into(), 443);
    let mut stream = client.connect(&to(destination.clone())).await.unwrap();
    stream.write_all(b"through the pool").await.unwrap();
    let mut echoed = vec![0u8; 16];
    stream.read_exact(&mut echoed).await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(echoed, b"through the pool");
    assert_eq!(server.await.unwrap(), destination);
    assert_eq!(dialed.load(Ordering::SeqCst), 1);
    client.reset();
}

#[tokio::test]
async fn request_goes_before_the_first_write() {
    let (raw, mut peer) = duplex(4096);
    let mut stream = RequestStream::new(raw, Some(Request::unpadded(protocol::PROTOCOL_SMUX)));
    stream.write_all(b"payload").await.unwrap();
    let mut wire = [0u8; 9];
    peer.read_exact(&mut wire).await.unwrap();
    assert_eq!(&wire, b"\x00\x00payload");
}

#[tokio::test]
async fn client_stream_frames_the_destination() {
    let (raw_client, mut raw_server) = duplex(4096);
    let mut stream = ClientStream::new(raw_client, Destination::Domain("example.com".into(), 443));
    stream.write_all(b"x").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut wire = Vec::new();
    raw_server.read_to_end(&mut wire).await.unwrap();
    assert_eq!(&wire[..2], &[0, 0]);
    assert_eq!(wire[2], 3);
    assert_eq!(wire[3], 11);
    assert_eq!(&wire[4..15], b"example.com");
}

#[tokio::test]
async fn h2mux_exchanges_multiple_streams() {
    let options = Options {
        enabled: true,
        ..Options::default()
    };
    assert_eq!(options.protocol(), Protocol::H2Mux);
    assert!(ClientConfig::new(options).is_ok());
    let (client, server) = duplex(64 * 1024);
    let client = AnySession::client(
        Protocol::H2Mux,
        ours_api::Stream::Boxed(Box::new(client)),
        &Default::default(),
    )
    .unwrap();
    let server = AnySession::server(Protocol::H2Mux, server, &Default::default()).unwrap();
    let mut first = client.open().await.unwrap();
    let mut second = client.open().await.unwrap();
    let mut a = server.accept().await.unwrap();
    let mut b = server.accept().await.unwrap();
    first.write_all(b"first").await.unwrap();
    second.write_all(b"other").await.unwrap();
    let mut data = [0; 5];
    a.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"first");
    b.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"other");
    a.write_all(b"reply").await.unwrap();
    first.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"reply");
    client.close();
    server.close();
}

/// Writes until the stream stops taking data; how much it took.
async fn fill(stream: &mut (impl tokio::io::AsyncWrite + Unpin)) -> usize {
    let block = vec![7u8; 16 * 1024];
    let mut taken = 0;
    while let Ok(result) =
        tokio::time::timeout(Duration::from_millis(300), stream.write_all(&block)).await
    {
        result.unwrap();
        taken += block.len();
    }
    taken
}

#[tokio::test(start_paused = true)]
async fn h2mux_session_holds_at_most_its_connection_window() {
    const MIB: usize = 1024 * 1024;
    // Queued on the sending side and in the pipe, not held by the receiver.
    const SLACK: usize = 256 * 1024 + 64 * 1024;
    let (client, server) = duplex(64 * 1024);
    let client = AnySession::client(
        Protocol::H2Mux,
        ours_api::Stream::Boxed(Box::new(client)),
        &Default::default(),
    )
    .unwrap();
    let server = AnySession::server(Protocol::H2Mux, server, &Default::default()).unwrap();
    let mut streams = Vec::new();
    let mut accepted = Vec::new();
    let mut first = client.open().await.unwrap();
    accepted.push(server.accept().await.unwrap());
    let alone = fill(&mut first).await;
    assert!(
        (4 * MIB..=4 * MIB + SLACK).contains(&alone),
        "a lone unread stream took {alone} bytes"
    );
    streams.push(first);
    let mut total = alone;
    for _ in 0..7 {
        let mut stream = client.open().await.unwrap();
        accepted.push(server.accept().await.unwrap());
        total += fill(&mut stream).await;
        streams.push(stream);
    }
    assert!(
        total <= 8 * MIB + streams.len() * SLACK,
        "eight unread streams took {total} bytes"
    );
    client.close();
    server.close();
}

/// The server side of a session, as an inbound uses it: streams arrive with their request.
#[tokio::test]
async fn server_accepts_streams_with_their_requests() {
    use ours_mod_mux::server::{StreamHandler, serve};
    use std::sync::Mutex as StdMutex;

    struct Echoes {
        seen: StdMutex<Vec<(ours_api::Network, Destination)>>,
    }

    impl StreamHandler for Echoes {
        fn handle(
            &self,
            network: ours_api::Network,
            destination: Destination,
            mut stream: ServerStream<Box<dyn ours_api::stream::Splice>>,
        ) {
            self.seen.lock().unwrap().push((network, destination));
            ours_api::task::spawn(async move {
                let mut data = vec![0u8; 4];
                match stream.read_exact(&mut data).await {
                    Ok(_) => {
                        let _ = stream.write_all(&data).await;
                        let _ = stream.shutdown().await;
                    }
                    Err(error) => {
                        let _ = stream.fail(&format!("multiplex: {error}")).await;
                    }
                }
            });
        }
    }

    let (client_conn, server_conn) = duplex(1 << 20);
    let server_session = smux::Session::server(server_conn, smux::Config::default()).unwrap();
    let any = Arc::new(AnySession::Smux(server_session));
    let handler = Arc::new(Echoes {
        seen: StdMutex::new(Vec::new()),
    });
    ours_api::task::spawn(serve(Arc::clone(&any), Arc::clone(&handler) as _));

    let client = smux::Session::client(client_conn, smux::Config::default()).unwrap();
    let mut stream = ClientStream::new(
        client.open().await.unwrap(),
        Destination::Domain("a.example".into(), 80),
    );
    stream.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
    assert_eq!(
        handler.seen.lock().unwrap().as_slice(),
        &[(
            ours_api::Network::Tcp,
            Destination::Domain("a.example".into(), 80)
        )]
    );
    any.close();
    client.close();
}

/// A connection that takes one byte at a time, so every frame write comes up short.
struct Trickle {
    inner: tokio::io::DuplexStream,
}

impl tokio::io::AsyncRead for Trickle {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.remaining();
        let mut one = [0u8; 1];
        let mut single = tokio::io::ReadBuf::new(&mut one);
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, &mut single) {
            std::task::Poll::Ready(Ok(())) => {
                let filled = single.filled();
                if !filled.is_empty() && before > 0 {
                    buf.put_slice(filled);
                }
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl tokio::io::AsyncWrite for Trickle {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, &buf[..buf.len().min(1)])
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn streams_carry_a_frame_a_connection_does_not_take_at_once() {
    let (client_conn, server_conn) = duplex(1 << 16);
    let server =
        smux::Session::server(Trickle { inner: server_conn }, smux::Config::default()).unwrap();
    let accepting = ours_api::task::spawn(async move {
        let mut stream = server.accept().await.unwrap();
        let mut data = vec![0u8; 8];
        stream.read_exact(&mut data).await.unwrap();
        data
    });
    let client =
        smux::Session::client(Trickle { inner: client_conn }, smux::Config::default()).unwrap();
    let mut stream = client.open().await.unwrap();
    stream.write_all(b"trickled").await.unwrap();
    stream.flush().await.unwrap();
    assert_eq!(accepting.await.unwrap(), b"trickled");
    client.close();
}

#[tokio::test]
async fn a_request_a_connection_does_not_take_at_once_goes_out_whole() {
    let (client_conn, mut server_conn) = duplex(1 << 16);
    let request = Request::unpadded(protocol::PROTOCOL_SMUX);
    let mut stream = RequestStream::new(Trickle { inner: client_conn }, Some(request));
    stream.write_all(b"data").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut wire = Vec::new();
    server_conn.read_to_end(&mut wire).await.unwrap();
    assert_eq!(wire, [request.encode(b""), b"data".to_vec()].concat());
}

#[tokio::test]
async fn a_padded_session_carries_streams() {
    let (client_conn, server_conn) = duplex(1 << 20);
    let server_config = ServerConfig {
        padding_required: true,
        ..ServerConfig::default()
    };
    let server = ours_api::task::spawn(async move {
        let session = accept_server(
            Box::new(server_conn) as Box<dyn AsyncStream>,
            &server_config,
        )
        .await
        .unwrap();
        let stream = session.accept().await.unwrap();
        let (mut stream, request) = ServerStream::accept(stream).await.unwrap();
        let mut data = vec![0u8; 6];
        stream.read_exact(&mut data).await.unwrap();
        stream.write_all(&data).await.unwrap();
        request.destination
    });
    let request = Request {
        version: 1,
        protocol: protocol::PROTOCOL_SMUX,
        padding: true,
        padding_len: 300,
    };
    // The request goes out bare; the padding starts with the session's first frame.
    let framed = padding::Padded::new(RequestStream::new(client_conn, Some(request)));
    let config = ours_mod_mux::session::SessionConfig::default();
    let client = AnySession::client(
        Protocol::Smux,
        ours_api::Stream::Boxed(Box::new(framed)),
        &config,
    )
    .unwrap();
    let mut stream = ClientStream::new(
        client.open().await.unwrap(),
        Destination::Domain("padded.example".into(), 80),
    );
    stream.write_all(b"secret").await.unwrap();
    let mut echoed = [0u8; 6];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"secret");
    assert_eq!(
        server.await.unwrap(),
        Destination::Domain("padded.example".into(), 80)
    );
    client.close();
}

#[tokio::test]
async fn an_unpadded_connection_is_refused_when_padding_is_required() {
    let (mut client_conn, server_conn) = duplex(4096);
    client_conn.write_all(&[0, 0]).await.unwrap();
    let conn = Box::new(server_conn) as Box<dyn AsyncStream>;
    let config = ServerConfig {
        padding_required: true,
        ..ServerConfig::default()
    };
    let error = match accept_server(conn, &config).await {
        Ok(_) => panic!("an unpadded connection must be refused"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    drop(client_conn);
}

/// The padding a request may announce is bounded: no more is read, or waited for.
#[tokio::test]
async fn a_request_with_too_much_padding_is_refused() {
    let length = protocol::MAX_REQUEST_PADDING as u16;
    for (length, refused) in [(length, false), (length + 1, true)] {
        let (mut client_conn, server_conn) = duplex(1 << 16);
        let [high, low] = length.to_be_bytes();
        let request = [&[1, 0, 1, high, low][..], &vec![0; usize::from(length)]].concat();
        client_conn.write_all(&request).await.unwrap();
        let conn = Box::new(server_conn) as Box<dyn AsyncStream>;
        let accepted = accept_server(conn, &ServerConfig::default()).await;
        assert_eq!(accepted.is_err(), refused, "{length}");
    }
}

#[tokio::test]
async fn padding_under_a_session_echoes() {
    let (client_conn, server_conn) = duplex(1 << 20);
    let server = ours_api::task::spawn(async move {
        let mut reader = padding::Padded::new(server_conn);
        let mut data = vec![0u8; 7];
        reader.read_exact(&mut data).await.unwrap();
        data
    });
    let mut writer = padding::Padded::new(client_conn);
    writer.write_all(b"1234567").await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(server.await.unwrap(), b"1234567");
}

/// One session's worth of connections, dialed one after another.
fn dialer_over(
    conns: Vec<Box<dyn AsyncStream>>,
) -> (ours_mod_mux::client::Dialer, Arc<AtomicUsize>) {
    let shared = Arc::new(tokio::sync::Mutex::new(conns));
    let dialed = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&dialed);
    let dialer: ours_mod_mux::client::Dialer = Arc::new(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        let shared = Arc::clone(&shared);
        Box::pin(async move {
            let conn = shared
                .lock()
                .await
                .pop()
                .ok_or_else(|| std::io::Error::other("no connection"))?;
            Ok(ours_api::Stream::Boxed(conn))
        })
    });
    (dialer, dialed)
}

/// A connection whose peer never answers, so a session on it stays open.
struct Silent {
    inner: tokio::io::DuplexStream,
}

impl tokio::io::AsyncRead for Silent {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Silent {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn mux_options(protocol: &str) -> Options {
    Options {
        enabled: true,
        protocol: protocol.into(),
        ..Options::default()
    }
}

#[tokio::test]
async fn a_closed_stream_returns_its_place_in_the_pool() {
    let (client_conn, _peer) = duplex(1 << 20);
    let (dialer, dialed) = dialer_over(vec![
        Box::new(Silent { inner: client_conn }) as Box<dyn AsyncStream>
    ]);
    // One connection carries every stream, so the count is the pool's, not a fresh session's.
    let options = Options {
        max_connections: 1,
        ..mux_options("smux")
    };
    let client = Client::new(ClientConfig::new(options).unwrap(), dialer);
    let destination = Destination::Domain("example.com".into(), 443);
    let mut streams = Vec::new();
    for _ in 0..3 {
        streams.push(client.connect(&to(destination.clone())).await.unwrap());
    }
    assert_eq!(client.num_streams(), 3);
    assert_eq!(
        dialed.load(Ordering::SeqCst),
        1,
        "one connection carries all three"
    );
    drop(streams);
    assert_eq!(
        client.num_streams(),
        0,
        "a dropped stream must free its place"
    );
    assert_eq!(client.num_sessions(), 1);
    client.reset();
}

/// A stream given up while its session cannot take it leaves its place to the next one.
#[tokio::test(start_paused = true)]
async fn a_stream_given_up_returns_its_place_in_the_pool() {
    for protocol in ["smux", "yamux"] {
        // The pipe takes the session's request and less than a SYN, and nobody reads it.
        let (client_conn, _peer) = duplex(3);
        let (dialer, _dialed) = dialer_over(vec![Box::new(client_conn) as Box<dyn AsyncStream>]);
        let client = Client::new(ClientConfig::new(mux_options(protocol)).unwrap(), dialer);
        let destination = to(Destination::Domain("example.com".into(), 443));
        let connect = client.connect_keeping(&destination, true);
        let connect = tokio::time::timeout(Duration::from_secs(1), connect).await;
        assert!(
            connect.is_err(),
            "{protocol}: opened on a stalled connection"
        );
        assert_eq!(client.num_streams(), 0, "{protocol}");
        client.reset();
    }
}

#[tokio::test(start_paused = true)]
async fn close_idle_closes_a_session_that_emptied() {
    let (client_conn, _peer) = duplex(1 << 20);
    let (dialer, _dialed) = dialer_over(vec![
        Box::new(Silent { inner: client_conn }) as Box<dyn AsyncStream>
    ]);
    let config = ClientConfig {
        keep_idle: Duration::from_millis(10),
        ..ClientConfig::new(mux_options("smux")).unwrap()
    };
    let client = Client::new(config, dialer);
    let stream = client
        .connect(&to(Destination::Domain("example.com".into(), 443)))
        .await
        .unwrap();
    drop(stream);
    assert_eq!(client.num_streams(), 0);
    tokio::time::sleep(Duration::from_millis(30)).await;
    client.close_idle();
    assert_eq!(client.num_sessions(), 0, "an idle session must close");
}

#[tokio::test]
async fn a_disabled_multiplexer_builds_no_client() {
    let options = Options {
        enabled: false,
        protocol: "smux".into(),
        ..Options::default()
    };
    assert!(ClientConfig::new(options).is_err());
}

#[tokio::test]
async fn a_repeated_syn_is_ignored() {
    let (mut raw_client, server_conn) = duplex(1 << 16);
    let server = smux::Session::server(server_conn, smux::Config::default()).unwrap();
    let mut wire = Vec::new();
    protocol_frame(&mut wire, 0, 1, b"");
    raw_client.write_all(&wire).await.unwrap();
    let mut inbound = server.accept().await.unwrap();
    // The same SYN again, straight on the wire: smux ignores it and the session lives on.
    raw_client.write_all(&wire).await.unwrap();
    let mut data = Vec::new();
    protocol_frame(&mut data, 2, 1, b"still alive");
    raw_client.write_all(&data).await.unwrap();
    let mut received = [0u8; 11];
    inbound.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"still alive");
    assert!(
        !server.is_closed(),
        "a repeated SYN must not close the session"
    );
    server.close();
}

/// One smux frame as it goes on the wire.
fn protocol_frame(out: &mut Vec<u8>, cmd: u8, sid: u32, payload: &[u8]) {
    out.push(1);
    out.push(cmd);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(&sid.to_le_bytes());
    out.extend_from_slice(payload);
}

#[tokio::test]
async fn a_long_domain_is_refused_instead_of_truncated() {
    let long = "a".repeat(300);
    let request =
        ours_mod_mux::protocol::StreamRequest::tcp(Destination::Domain(long.clone().into(), 80));
    let error = request.encode().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    let mut stream = ClientStream::new(duplex(64).0, Destination::Domain(long.into(), 80));
    stream.write_all(b"x").await.unwrap_err();
}

#[tokio::test]
async fn a_cancelled_accept_leaves_the_session_accepting() {
    let (client_conn, server_conn) = duplex(1 << 16);
    let client = smux::Session::client(client_conn, smux::Config::default()).unwrap();
    let server = smux::Session::server(server_conn, smux::Config::default()).unwrap();
    // Nothing to accept yet: the future is dropped while it waits on the receiver.
    let cancelled = tokio::time::timeout(Duration::from_millis(20), server.accept()).await;
    assert!(cancelled.is_err());
    let mut opened = client.open().await.unwrap();
    let mut inbound = server.accept().await.unwrap();
    opened.write_all(b"after").await.unwrap();
    let mut received = [0u8; 5];
    inbound.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"after");
    client.close();
    server.close();
}

#[tokio::test]
async fn a_server_refusal_reaches_the_client_as_an_error() {
    use ours_mod_mux::server::{StreamHandler, serve};

    struct Refuses;

    impl StreamHandler for Refuses {
        fn handle(
            &self,
            _network: ours_api::Network,
            _destination: Destination,
            stream: ServerStream<Box<dyn ours_api::stream::Splice>>,
        ) {
            ours_api::task::spawn(async move {
                let _ = stream.fail("no route to the destination").await;
            });
        }
    }

    let (client_conn, server_conn) = duplex(1 << 20);
    let server_session = smux::Session::server(server_conn, smux::Config::default()).unwrap();
    ours_api::task::spawn(serve(
        Arc::new(AnySession::Smux(Arc::clone(&server_session))),
        Arc::new(Refuses),
    ));
    let client = smux::Session::client(client_conn, smux::Config::default()).unwrap();
    let mut stream = ClientStream::new(
        client.open().await.unwrap(),
        Destination::Domain("refused.example".into(), 80),
    );
    stream.write_all(b"ping").await.unwrap();
    let mut buffer = [0u8; 4];
    let error = stream.read(&mut buffer).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
    assert!(error.to_string().contains("no route"), "{error}");
    client.close();
    server_session.close();
}

use std::io;
#[tokio::test(start_paused = true)]
async fn mux_reserves_pending_dials() {
    use ours_mod_mux::{
        client::{Client, ClientConfig},
        session::Options,
    };
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let peers = Arc::new(std::sync::Mutex::new(vec![]));
    let dial = {
        let calls = Arc::clone(&calls);
        let peers = Arc::clone(&peers);
        Arc::new(move |_: &ours_api::Metadata| {
            let calls = Arc::clone(&calls);
            let peers = Arc::clone(&peers);
            Box::pin(async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                let (io, peer) = tokio::io::duplex(65536);
                peers.lock().unwrap().push(peer);
                Ok(ours_api::Stream::Boxed(Box::new(io)))
            })
                as std::pin::Pin<
                    Box<dyn std::future::Future<Output = io::Result<ours_api::Stream>> + Send>,
                >
        })
    };
    let config = ClientConfig::new(Options {
        enabled: true,
        protocol: "smux".into(),
        max_connections: 1,
        ..Options::default()
    })
    .unwrap();
    let client = Client::new(config, dial);
    let dst: ours_api::Destination = "127.0.0.1:80"
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .into();
    let dst = to(dst);
    let (a, b) = tokio::join!(client.connect(&dst), client.connect(&dst));
    assert!(a.is_ok() && b.is_ok());
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "max_connections=1 must include in-progress dials"
    );
}

/// A dialer that hands out the given connections in turn, then dials forever.
fn queued_dialer(
    conns: Vec<tokio::io::DuplexStream>,
) -> (ours_mod_mux::client::Dialer, Arc<AtomicUsize>) {
    let dialed = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&dialed);
    let conns = Arc::new(std::sync::Mutex::new(conns.into_iter()));
    let dialer: ours_mod_mux::client::Dialer = Arc::new(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        let next = conns.lock().unwrap().next();
        Box::pin(async move {
            match next {
                Some(conn) => Ok(ours_api::Stream::Boxed(Box::new(conn))),
                None => std::future::pending().await,
            }
        })
    });
    (dialer, dialed)
}

#[tokio::test(start_paused = true)]
async fn a_dial_that_hangs_holds_up_no_stream_with_room() {
    let (client_conn, _server_conn) = duplex(1 << 20);
    let (dialer, dialed) = queued_dialer(vec![client_conn]);
    let options = Options {
        enabled: true,
        protocol: "smux".into(),
        max_streams: 1,
        ..Options::default()
    };
    let client = Client::new(ClientConfig::new(options).unwrap(), dialer);
    let destination = Destination::Domain("example.com".into(), 443);
    let first = client
        .connect_keeping(&to(destination.clone()), true)
        .await
        .unwrap();
    let hanging = ours_api::task::spawn({
        let client = Arc::clone(&client);
        let destination = destination.clone();
        async move { client.connect(&to(destination)).await.map(drop) }
    });
    while dialed.load(Ordering::SeqCst) < 2 {
        tokio::task::yield_now().await;
    }
    drop(first);
    tokio::time::timeout(Duration::from_secs(1), client.connect(&to(destination)))
        .await
        .expect("a stream with room on a session waits for no dial")
        .unwrap();
    let error = hanging.await.unwrap().unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
    client.reset();
}

#[tokio::test(start_paused = true)]
async fn closing_idle_sessions_wakes_a_stream_waiting_for_room() {
    let (first_conn, mut first_server) = duplex(1 << 20);
    let (second_conn, _second_server) = duplex(1 << 20);
    let (dialer, dialed) = queued_dialer(vec![first_conn, second_conn]);
    let options = Options {
        enabled: true,
        protocol: "yamux".into(),
        max_connections: 1,
        ..Options::default()
    };
    let client = Client::new(ClientConfig::new(options).unwrap(), dialer);
    let destination = Destination::Domain("example.com".into(), 443);
    let first = client
        .connect_keeping(&to(destination.clone()), true)
        .await
        .unwrap();
    // yamux GoAway, normal termination: the session takes no new stream.
    first_server
        .write_all(&[0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    let waiting = ours_api::task::spawn({
        let client = Arc::clone(&client);
        async move { client.connect(&to(destination)).await.map(drop) }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    drop(first);
    tokio::time::sleep(Duration::from_secs(31)).await;
    client.close_idle();
    tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .expect("the waiting stream opens a session in place of the closed one")
        .unwrap()
        .unwrap();
    assert_eq!(dialed.load(Ordering::SeqCst), 2);
    client.reset();
}

#[tokio::test(start_paused = true)]
async fn a_stream_that_sends_no_request_is_closed() {
    use ours_mod_mux::server::{REQUEST_TIMEOUT, StreamHandler, serve};

    struct Unreachable;
    impl StreamHandler for Unreachable {
        fn handle(
            &self,
            _: ours_api::Network,
            _: Destination,
            _: ServerStream<Box<dyn ours_api::stream::Splice>>,
        ) {
            unreachable!("no request was sent")
        }
    }

    let (client_conn, server_conn) = duplex(1 << 20);
    let server_session = smux::Session::server(server_conn, smux::Config::default()).unwrap();
    let any = Arc::new(AnySession::Smux(server_session));
    ours_api::task::spawn(serve(Arc::clone(&any), Arc::new(Unreachable)));
    let client = smux::Session::client(client_conn, smux::Config::default()).unwrap();
    let mut stream = client.open().await.unwrap();
    let started = tokio::time::Instant::now();
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(2 * REQUEST_TIMEOUT, stream.read(&mut byte))
        .await
        .expect("the server closes a stream that never names its destination");
    assert!(matches!(read, Ok(0) | Err(_)), "got {read:?}");
    assert!(started.elapsed() >= REQUEST_TIMEOUT);
    any.close();
    client.close();
}

#[tokio::test]
async fn yamux_refuses_streams_past_its_limit() {
    let (client, server) = yamux_pair();
    let mut open = Vec::new();
    for _ in 0..1024 {
        let mut stream = client.open().await.unwrap();
        stream.write_all(b"x").await.unwrap();
        open.push((stream, server.accept().await.unwrap()));
    }
    let mut extra = client.open().await.unwrap();
    let _ = extra.write_all(b"x").await;
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), extra.read(&mut byte))
        .await
        .expect("the stream past the limit is reset");
    assert!(read.is_err() || read.unwrap() == 0);
    drop(open.pop());
    client.close();
    server.close();
}

#[tokio::test]
async fn a_stream_closed_before_any_write_still_sends_its_request() {
    let (raw, mut peer) = duplex(4096);
    let destination = Destination::Domain("example.com".into(), 443);
    let mut stream = ClientStream::new(raw, destination.clone());
    stream.shutdown().await.unwrap();
    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.unwrap();
    let (_, request) = ServerStream::accept(std::io::Cursor::new(wire))
        .await
        .unwrap();
    assert_eq!(request.destination, destination);
}

/// A connection to `destination`, as the outbound hands it to the client.
fn to(destination: Destination) -> ours_api::Metadata {
    ours_api::Metadata::new(
        "test".into(),
        "test",
        ours_api::Network::Tcp,
        "127.0.0.1:1".parse().unwrap(),
        destination,
    )
}
