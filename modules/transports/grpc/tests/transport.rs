use ours_api::{Destination, Stream};
use ours_mod_transport_grpc::Config;
use ours_mod_transport_grpc::options;
use ours_testkit::transport::{echo, exchange, pair};
use ours_transport_api::{ClientTransport, Request, ServerTransport, Setup};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn request() -> Request {
    Request::new(Destination::Socket("127.0.0.1:9999".parse().unwrap()))
}

#[tokio::test]
async fn cleartext_and_tls_shape_with_early_bulk_and_reuse() {
    for tls in [false, true] {
        tokio::time::timeout(Duration::from_secs(8), async {
            let config = Config {
                service_name: "/test/service %space".into(),
                session_mode: "shared".into(),
                ..Default::default()
            };
            let setup = Setup {
                tls,
                ..Default::default()
            };
            let client = options::client(&config, &setup).unwrap();
            let server = options::server(&config, &setup).unwrap();
            let (c, s) = pair().await;
            let task = ours_api::task::spawn(async move {
                let mut incoming = server
                    .accept_session(s, "127.0.0.1:80".parse().unwrap())
                    .await
                    .unwrap();
                let mut tasks = Vec::new();
                for _ in 0..2 {
                    let conn = incoming.receiver.recv().await.unwrap().unwrap();
                    tasks.push(ours_api::task::spawn(echo(conn.stream)));
                }
                let _ = incoming.receiver.recv().await;
                for t in tasks {
                    t.await.unwrap();
                }
            });
            let first = client
                .connect(c, request().with_early(b"early".to_vec()))
                .await
                .unwrap();
            let second = client
                .reuse(request().with_early(b"more".to_vec()))
                .await
                .unwrap()
                .unwrap();
            tokio::join!(
                exchange(first.stream, b"early"),
                exchange(second.stream, b"more")
            );
            drop(client);
            task.await.unwrap();
        })
        .await
        .unwrap();
    }
}
#[tokio::test]
async fn relays_hand_buffers_to_and_from_the_stream_both_ways() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let config = Config::default();
        let setup = Setup {
            tls: true,
            ..Default::default()
        };
        let client = options::client(&config, &setup).unwrap();
        let server = options::server(&config, &setup).unwrap();
        let (c, s) = pair().await;
        let (target, target_proxy) = pair().await;
        let server_task = ours_api::task::spawn(async move {
            let mut incoming = server
                .accept_session(s, "127.0.0.1:80".parse().unwrap())
                .await
                .unwrap();
            let conn = incoming.receiver.recv().await.unwrap().unwrap();
            ours_relay::relay_stream(conn.stream, target_proxy)
                .await
                .unwrap()
        });
        let echo_task = ours_api::task::spawn(echo(target));
        let tunnel = client.connect(c, request()).await.unwrap();
        let (mut app, app_proxy) = pair().await;
        let client_task = ours_api::task::spawn(ours_relay::relay_stream(app_proxy, tunnel.stream));
        // Not a multiple of any buffer size, so the last write and read are partial.
        let data: Vec<u8> = (0..4 * 1024 * 1024 + 4321)
            .map(|n| (n % 251) as u8)
            .collect();
        let (mut r, mut w) = tokio::io::split(&mut app);
        let ((), got) = tokio::join!(
            async {
                w.write_all(&data).await.unwrap();
                w.shutdown().await.unwrap();
            },
            async {
                let mut got = Vec::new();
                r.read_to_end(&mut got).await.unwrap();
                got
            }
        );
        assert_eq!(got.len(), data.len());
        assert!(got == data, "echoed bytes differ from those sent");
        let expected = (data.len() as u64, data.len() as u64);
        assert_eq!(client_task.await.unwrap().unwrap(), expected);
        assert_eq!(server_task.await.unwrap(), expected);
        echo_task.await.unwrap();
    })
    .await
    .unwrap();
}

fn tls_data(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../system/tls/tests/data")
            .join(name),
    )
    .unwrap()
}

/// Both ends over TLS of our own, whose records h2 frames are read straight into.
async fn own_tls_pair() -> (Stream, Stream) {
    use ours_codec::types::Listable;
    use ours_tls_options::{InboundTLSOptions, OutboundTLSOptions};
    let server = ours_mod_tls::Server::new(&InboundTLSOptions {
        certificate: Listable(vec![tls_data("server.pem")]),
        key: Listable(vec![tls_data("server.key")]),
        ..Default::default()
    })
    .unwrap();
    let client = ours_mod_tls::Client::new(
        &OutboundTLSOptions {
            server_name: "example.com".into(),
            certificate: Listable(vec![tls_data("ca.pem")]),
            ..Default::default()
        },
        "",
        &ours_mod_tls::Certificates::new(None).unwrap(),
    )
    .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (c, s) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
    let (c, s) = tokio::join!(
        client.connect_tcp(c.unwrap(), false),
        server.accept_tcp(s.unwrap().0, false)
    );
    let (ours_mod_tls::TcpTls::Own(c), (ours_mod_tls::TcpTls::Own(s), _)) =
        (c.unwrap(), s.unwrap())
    else {
        panic!("TLS 1.3 of our own expected")
    };
    assert!(c.record_room().is_some() && s.record_room().is_some());
    (Stream::Spliced(c), Stream::Spliced(s))
}

#[tokio::test]
async fn relays_over_own_tls_send_frames_sealed_in_place_both_ways() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let config = Config::default();
        let setup = Setup {
            tls: true,
            ..Default::default()
        };
        let client = options::client(&config, &setup).unwrap();
        let server = options::server(&config, &setup).unwrap();
        let (c, s) = own_tls_pair().await;
        let (target, target_proxy) = pair().await;
        let server_task = ours_api::task::spawn(async move {
            let mut incoming = server
                .accept_session(s, "127.0.0.1:80".parse().unwrap())
                .await
                .unwrap();
            let conn = incoming.receiver.recv().await.unwrap().unwrap();
            ours_relay::relay_stream(conn.stream, target_proxy)
                .await
                .unwrap()
        });
        let echo_task = ours_api::task::spawn(echo(target));
        let tunnel = client.connect(c, request()).await.unwrap();
        let (mut app, app_proxy) = pair().await;
        let client_task = ours_api::task::spawn(ours_relay::relay_stream(app_proxy, tunnel.stream));
        let data: Vec<u8> = (0..8 * 1024 * 1024 + 4321)
            .map(|n| (n % 251) as u8)
            .collect();
        let (mut r, mut w) = tokio::io::split(&mut app);
        let ((), got) = tokio::join!(
            async {
                for chunk in data.chunks(100_003) {
                    w.write_all(chunk).await.unwrap();
                }
                w.shutdown().await.unwrap();
            },
            async {
                let mut got = Vec::new();
                r.read_to_end(&mut got).await.unwrap();
                got
            }
        );
        assert_eq!(got.len(), data.len());
        assert!(got == data, "echoed bytes differ from those sent");
        let expected = (data.len() as u64, data.len() as u64);
        assert_eq!(client_task.await.unwrap().unwrap(), expected);
        assert_eq!(server_task.await.unwrap(), expected);
        echo_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn early_payload_to_a_stalled_peer_has_a_deadline() {
    let client = options::client(
        &Default::default(),
        &Setup {
            handshake_timeout: Duration::from_millis(20),
            ..Default::default()
        },
    )
    .unwrap();
    let (c, _stalled) = pair().await;
    let error = client
        .connect(c, request().with_early(vec![1; 1024 * 1024]))
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
}

fn call(path: &str) -> ours_h2::Fields {
    typed(path, "application/grpc")
}

fn typed(path: &str, content_type: &str) -> ours_h2::Fields {
    ours_h2::Fields::new()
        .with(":method", "POST")
        .with(":scheme", "http")
        .with(":authority", "example.com")
        .with(":path", path)
        .with("content-type", content_type)
}

/// The payload of gRPC-lite messages, each one field.
fn payload(mut wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while wire.len() > 5 {
        let len = u32::from_be_bytes(wire[1..5].try_into().unwrap()) as usize;
        let message = &wire[5..5 + len];
        out.extend_from_slice(&message[2..]);
        wire = &wire[5 + len..];
    }
    out
}

async fn body(stream: &mut ours_h2::Stream) -> Vec<u8> {
    let mut got = Vec::new();
    while let Some(chunk) = std::future::poll_fn(|cx| stream.poll_chunk(cx, usize::MAX))
        .await
        .unwrap()
    {
        got.extend_from_slice(&chunk);
    }
    got
}

/// What a grpc-go client sees of our server: an unknown call ends at once with grpc-go's
/// status, and a call of the multi stream reads every field of a message and ends with OK.
#[tokio::test]
async fn the_server_answers_as_grpc_go_does() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let server = options::server(
            &Config {
                service_name: "svc".into(),
                ..Default::default()
            },
            &Setup::default(),
        )
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
        let (c, s) = (c.unwrap(), Stream::Tcp(s.unwrap().0));
        ours_api::task::spawn(async move {
            let mut incoming = server
                .accept_session(s, "127.0.0.1:80".parse().unwrap())
                .await
                .unwrap();
            while let Some(Ok(conn)) = incoming.receiver.recv().await {
                ours_api::task::spawn(echo(conn.stream));
            }
        });
        let (sender, driver) = ours_h2::client::handshake(c, ours_h2::Config::default());
        ours_api::task::spawn(driver);
        for (path, message) in [
            ("/other/Tun", "unknown service other"),
            ("/svc/Nope", "unknown method Nope for service svc"),
        ] {
            let (response, _stream) = sender.send_request(&call(path), true).unwrap();
            let response = response.await.unwrap();
            assert_eq!(
                (response.status(), response.get("grpc-status")),
                (Some(200), Some(&b"12"[..])),
                "{path}"
            );
            assert_eq!(
                response.get("grpc-message"),
                Some(message.as_bytes()),
                "{path}"
            );
        }
        let (response, _stream) = sender
            .send_request(&typed("/svc/Tun", "text/plain"), true)
            .unwrap();
        assert_eq!(response.await.unwrap().status(), Some(415));
        let (response, mut stream) = sender.send_request(&call("/svc/TunMulti"), false).unwrap();
        stream.start_send(bytes::Bytes::from_static(&[
            0, 0, 0, 0, 8, 10, 2, b'a', b'b', 10, 2, b'c', b'd',
        ]));
        std::future::poll_fn(|cx| stream.poll_finish(cx))
            .await
            .unwrap();
        let response = response.await.unwrap();
        assert_eq!(
            (response.status(), response.get("content-type")),
            (Some(200), Some(&b"application/grpc"[..]))
        );
        let echoed = body(&mut stream).await;
        assert_eq!(payload(&echoed), b"abcd", "{echoed:?}");
        assert_eq!(
            stream
                .trailers()
                .map(|t| t.get("grpc-status").map(<[u8]>::to_vec)),
            Some(Some(b"0".to_vec()))
        );
    })
    .await
    .unwrap();
}

/// grpc-go writes its SETTINGS before reading anything and closes on a greeting that is not
/// the HTTP/2 preface, with nothing more.
#[tokio::test]
async fn the_server_greets_and_closes_on_http1_as_grpc_go_does() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let server = options::server(&Config::default(), &Setup::default()).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
        let (mut c, s) = (c.unwrap(), Stream::Tcp(s.unwrap().0));
        let accepted = ours_api::task::spawn(async move {
            server
                .accept_session(s, "127.0.0.1:80".parse().unwrap())
                .await
                .err()
        });
        let mut greeting = [0; 15];
        c.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0x40, 0]);
        c.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        assert!(accepted.await.unwrap().is_some(), "HTTP/1 accepted");
        let mut rest = Vec::new();
        let _ = c.read_to_end(&mut rest).await;
        assert!(rest.is_empty(), "after the greeting: {rest:?}");
    })
    .await
    .unwrap();
}

/// The bytes grpc-go v1.84's server sends at the start of an HTTP/2 connection: its one
/// SETTINGS, and the ACK of the client's, with no WINDOW_UPDATE or SETTINGS of our own.
#[tokio::test]
async fn the_server_starts_with_the_bytes_grpc_go_sends() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let server = options::server(&Config::default(), &Setup::default()).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
        let (mut c, s) = (c.unwrap(), Stream::Tcp(s.unwrap().0));
        ours_api::task::spawn(async move {
            let _incoming = server
                .accept_session(s, "127.0.0.1:80".parse().unwrap())
                .await;
            std::future::pending::<()>().await;
        });
        let mut start = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        start.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0]);
        c.write_all(&start).await.unwrap();
        let mut got = Vec::new();
        let mut buf = [0; 64];
        while let Ok(Ok(n @ 1..)) =
            tokio::time::timeout(Duration::from_millis(300), c.read(&mut buf)).await
        {
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(
            got,
            [
                0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0x40, 0, //
                0, 0, 0, 4, 1, 0, 0, 0, 0,
            ]
        );
    })
    .await
    .unwrap();
}

/// Like grpc-go, the server announces no stream limit, yet refuses a 251st open stream.
#[tokio::test]
async fn the_server_refuses_streams_past_250_unannounced() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let server = options::server(
            &Config {
                service_name: "svc".into(),
                ..Default::default()
            },
            &Setup::default(),
        )
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
        let (c, s) = (c.unwrap(), Stream::Tcp(s.unwrap().0));
        ours_api::task::spawn(async move {
            let mut incoming = server
                .accept_session(s, "127.0.0.1:80".parse().unwrap())
                .await
                .unwrap();
            while let Some(Ok(conn)) = incoming.receiver.recv().await {
                ours_api::task::spawn(echo(conn.stream));
            }
        });
        let (sender, driver) = ours_h2::client::handshake(c, ours_h2::Config::default());
        ours_api::task::spawn(driver);
        let mut open = Vec::new();
        for _ in 0..250 {
            open.push(sender.send_request(&call("/svc/Tun"), false).unwrap());
        }
        let (refused, _stream) = sender.send_request(&call("/svc/Tun"), false).unwrap();
        assert!(
            matches!(
                refused.await,
                Err(ours_h2::Error::Stream(ours_h2::Reason::REFUSED_STREAM))
            ),
            "stream 251 not refused"
        );
        let (first, mut stream) = open.swap_remove(0);
        stream.start_send(bytes::Bytes::from_static(&[
            0, 0, 0, 0, 4, 10, 2, b'a', b'b',
        ]));
        assert_eq!(first.await.unwrap().status(), Some(200));
        assert_eq!(sender.max_send_streams(), u32::MAX as usize);
    })
    .await
    .unwrap();
}

/// A status other than OK in the server's trailers fails our client's read.
#[tokio::test]
async fn a_failed_status_fails_the_client() {
    tokio::time::timeout(Duration::from_secs(8), async {
        let client = options::client(
            &Config {
                service_name: "svc".into(),
                ..Default::default()
            },
            &Setup::default(),
        )
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
        let (c, s) = (Stream::Tcp(c.unwrap()), s.unwrap().0);
        ours_api::task::spawn(async move {
            let mut connection = ours_h2::server::handshake(s, ours_h2::Config::default());
            let (_, mut stream) = connection.accept().await.unwrap().unwrap();
            ours_api::task::spawn(async move { while connection.accept().await.is_some() {} });
            stream
                .send_response(
                    &ours_h2::Fields::new()
                        .with(":status", "200")
                        .with("content-type", "application/grpc"),
                    false,
                )
                .unwrap();
            stream.start_send(bytes::Bytes::from_static(&[0, 0, 0, 0, 3, 10, 1, b'x']));
            let failed = ours_h2::Fields::new()
                .with("grpc-status", "14")
                .with("grpc-message", "gone%21");
            std::future::poll_fn(|cx| stream.poll_finish_trailers(cx, &failed))
                .await
                .unwrap();
            body(&mut stream).await;
        });
        let mut stream = client.connect(c, request()).await.unwrap().stream;
        let mut got = Vec::new();
        let error = stream.read_to_end(&mut got).await.unwrap_err();
        assert_eq!(got, b"x");
        assert_eq!(error.to_string(), "gRPC status 14: gone!");
    })
    .await
    .unwrap();
}

/// The client's fields go in grpc-go's order, its `:scheme` telling TLS from cleartext.
#[tokio::test]
async fn the_client_sends_its_fields_in_grpc_go_s_order() {
    for (tls, scheme) in [(false, "http"), (true, "https")] {
        let client = options::client(
            &Config {
                service_name: "svc".into(),
                ..Default::default()
            },
            &Setup {
                tls,
                ..Default::default()
            },
        )
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
        let (c, s) = (Stream::Tcp(c.unwrap()), s.unwrap().0);
        let names = ours_api::task::spawn(async move {
            let mut connection = ours_h2::server::handshake(s, ours_h2::Config::default());
            let (request, _stream) = connection.accept().await.unwrap().unwrap();
            request
                .iter()
                .map(|(name, value)| match name {
                    b":scheme" => String::from_utf8_lossy(value).into_owned(),
                    _ => String::from_utf8_lossy(name).into_owned(),
                })
                .collect::<Vec<_>>()
        });
        let _stream = client.connect(c, request()).await;
        assert_eq!(
            names.await.unwrap(),
            [
                ":method",
                scheme,
                ":path",
                ":authority",
                "content-type",
                "user-agent",
                "te"
            ],
            "tls {tls}"
        );
    }
}

/// Each way of a stream goes on after the other ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_stream_carries_on() {
    let config = Config {
        service_name: "test".into(),
        ..Default::default()
    };
    let server = std::sync::Arc::new(options::server(&config, &Setup::default()).unwrap());
    ours_testkit::transport::half_close("grpc", true, async |target| {
        let (c, s) = pair().await;
        let server = std::sync::Arc::clone(&server);
        ours_api::task::spawn(async move {
            let mut incoming = server
                .accept_session(s, "127.0.0.1:80".parse().unwrap())
                .await
                .unwrap();
            let connection = incoming.receiver.recv().await.unwrap().unwrap();
            ours_testkit::transport::relay(connection.stream, target).await;
        });
        // A client each: one would carry the next stream in the session of the last.
        let client = options::client(&config, &Setup::default()).unwrap();
        client.connect(c, request()).await.unwrap().stream
    })
    .await;
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_is_held_back_by_the_stream() {
    let config = Config {
        service_name: "test".into(),
        ..Default::default()
    };
    let server = std::sync::Arc::new(options::server(&config, &Setup::default()).unwrap());
    ours_testkit::transport::held("grpc", async |target| {
        let (c, s) = pair().await;
        let server = std::sync::Arc::clone(&server);
        ours_api::task::spawn(async move {
            let mut incoming = server
                .accept_session(s, "127.0.0.1:80".parse().unwrap())
                .await
                .unwrap();
            let connection = incoming.receiver.recv().await.unwrap().unwrap();
            ours_testkit::transport::relay(connection.stream, target).await;
        });
        // A client each: one would carry the next stream in the session of the last.
        let client = options::client(&config, &Setup::default()).unwrap();
        client.connect(c, request()).await.unwrap().stream
    })
    .await;
}
