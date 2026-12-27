use ours_proto::h2::Config;
use ours_proto::h2::{Client, Options, Server, SessionMode};
use ours_testkit::transport::{echo, exchange, pair};

use ours_api::{Destination, Stream};
use ours_transport_api::{ClientTransport, Request, ServerTransport, Setup};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn request() -> Request {
    Request::new(Destination::Socket("127.0.0.1:9999".parse().unwrap()))
}

#[tokio::test]
async fn h1_and_h2_early_bulk_half_close() {
    for tls in [false, true] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let o = Options::new(&Config {
                path: "/test".into(),
                ..Default::default()
            })
            .unwrap();
            let setup = Setup {
                tls,
                ..Default::default()
            };
            let client = Client::new(o.clone(), setup.clone());
            let server = Server::new(o, setup);
            let (c, s) = pair().await;
            let task = ours_api::task::spawn(async move {
                let mut incoming = server
                    .accept_session(s, "127.0.0.1:80".parse().unwrap())
                    .await
                    .unwrap();
                let conn = incoming.receiver.recv().await.unwrap().unwrap();
                let worker = ours_api::task::spawn(echo(conn.stream));
                if tls {
                    let _ = incoming.receiver.recv().await;
                }
                worker.await.unwrap();
            });
            let conn = client
                .connect(c, request().with_early(b"early".to_vec()))
                .await
                .unwrap();
            exchange(conn.stream, b"early").await;
            drop(client);
            task.await.unwrap();
        })
        .await
        .unwrap();
    }
}
#[tokio::test]
async fn h2_reuses_one_connection_for_multiple_streams() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let setup = Setup {
            tls: true,
            ..Default::default()
        };
        let o = Options::new(&Config {
            session_mode: "shared".into(),
            ..Default::default()
        })
        .unwrap();
        let client = Client::new(o.clone(), setup.clone());
        let server = Server::new(o, setup);
        let (c, s) = pair().await;
        let task = ours_api::task::spawn(async move {
            let mut incoming = server
                .accept_session(s, "127.0.0.1:80".parse().unwrap())
                .await
                .unwrap();
            let mut workers = Vec::new();
            for _ in 0..3 {
                let conn = incoming.receiver.recv().await.unwrap().unwrap();
                workers.push(ours_api::task::spawn(echo(conn.stream)));
            }
            let _ = incoming.receiver.recv().await;
            for t in workers {
                t.await.unwrap();
            }
        });
        let first = client
            .connect(c, request().with_early(b"one".to_vec()))
            .await
            .unwrap();
        let second = client
            .reuse(request().with_early(b"two".to_vec()))
            .await
            .unwrap()
            .unwrap();
        let third = client
            .reuse(request().with_early(b"three".to_vec()))
            .await
            .unwrap()
            .unwrap();
        tokio::join!(
            exchange(first.stream, b"one"),
            exchange(second.stream, b"two"),
            exchange(third.stream, b"three")
        );
        drop(client);
        task.await.unwrap();
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn h1_content_length_is_returned_before_coalesced_tunnel_bytes() {
    let server = Server::new(Options::new(&Config::default()).unwrap(), Setup::default());
    let (mut c, s) = pair().await;
    let task = ours_api::task::spawn(async move {
        let mut conn = server
            .accept(s, "127.0.0.1:80".parse().unwrap())
            .await
            .unwrap();
        let mut data = [0; 8];
        conn.stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"bodytail");
    });
    c.write_all(b"PUT / HTTP/1.1\r\nHost: foo\r\nContent-Length: 4\r\n\r\nbodytail")
        .await
        .unwrap();
    task.await.unwrap();
}
#[tokio::test]
async fn h1_rejects_oversized_body_before_allocating() {
    let server = Server::new(Options::new(&Config::default()).unwrap(), Setup::default());
    let (mut c, s) = pair().await;
    let task = ours_api::task::spawn(async move {
        assert!(
            server
                .accept(s, "127.0.0.1:80".parse().unwrap())
                .await
                .is_err()
        );
    });
    c.write_all(b"PUT / HTTP/1.1\r\nHost: foo\r\nContent-Length: 999999999\r\n\r\n")
        .await
        .unwrap();
    let mut got = String::new();
    c.read_to_string(&mut got).await.unwrap();
    assert!(got.starts_with("HTTP/1.1 413"));
    task.await.unwrap();
}

#[tokio::test]
async fn silent_peer_times_out_and_reuse_without_session_does_not_dial() {
    let o = Options::new(&Config::default()).unwrap();
    let server = Server::new(
        o.clone(),
        Setup {
            handshake_timeout: Duration::from_millis(20),
            ..Default::default()
        },
    );
    let (_c, s) = pair().await;
    assert_eq!(
        server
            .accept(s, "127.0.0.1:80".parse().unwrap())
            .await
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::TimedOut
    );
    assert!(
        Client::new(
            o,
            Setup {
                tls: true,
                ..Default::default()
            }
        )
        .reuse(request())
        .await
        .unwrap()
        .is_none()
    );
}

#[tokio::test]
async fn h2_responds_early_before_body_and_driver_survives_single_accept() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let o = Options::new(&Config::default()).unwrap();
        let setup = Setup {
            tls: true,
            ..Default::default()
        };
        let client = Client::new(o.clone(), setup.clone());
        let server = Server::new(o, setup);
        let (c, s) = pair().await;
        let task = ours_api::task::spawn(async move {
            let conn = server
                .accept(s, "127.0.0.1:80".parse().unwrap())
                .await
                .unwrap();
            echo(conn.stream).await;
        });
        let mut conn = client.connect(c, request()).await.unwrap();
        conn.stream.write_all(b"hello").await.unwrap();
        let mut got = [0; 5];
        conn.stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        conn.stream.shutdown().await.unwrap();
        let mut rest = Vec::new();
        conn.stream.read_to_end(&mut rest).await.unwrap();
        task.await.unwrap();
    })
    .await
    .unwrap();
}

/// A shard is a thread with a runtime of its own: with `per_shard`, another thread does not get
/// this one's session and dials its own, while a second stream on the same thread joins it.
#[test]
fn sessions_per_shard_stay_with_their_thread() {
    for per_shard in [false, true] {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mode = if per_shard { "" } else { "shared" };
        let config = Config {
            session_mode: mode.into(),
            ..Default::default()
        };
        let o = Options::new(&config).unwrap();
        let setup = Setup {
            tls: true,
            ..Default::default()
        };
        let client = std::sync::Arc::new(Client::new(o.clone(), setup.clone()));
        let server = Server::new(o, setup);
        let reused = runtime.block_on(async {
            let (c, s) = pair().await;
            ours_api::task::spawn(async move {
                let mut incoming = server
                    .accept_session(s, "127.0.0.1:80".parse().unwrap())
                    .await
                    .unwrap();
                let mut held = Vec::new();
                while let Some(conn) = incoming.receiver.recv().await {
                    held.push(conn);
                }
            });
            let first = client
                .connect(c, request().with_early(b"one".to_vec()))
                .await
                .unwrap();
            let same = client.reuse(request()).await.unwrap();
            assert!(
                same.is_some(),
                "a second stream on the shard joins its busy session"
            );
            let other = std::sync::Arc::clone(&client);
            let reused = tokio::task::spawn_blocking(move || {
                let shard = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                shard
                    .block_on(tokio::time::timeout(
                        Duration::from_secs(5),
                        other.reuse(request()),
                    ))
                    .unwrap()
                    .unwrap()
                    .is_some()
            })
            .await
            .unwrap();
            drop((first, same));
            reused
        });
        assert_eq!(reused, !per_shard, "session_mode = {mode:?}");
    }
}

/// With `per_stream` a stream does not join a session another stream is using: the
/// client dials one more, which closes with its stream, while the first stays for later ones.
#[tokio::test]
async fn busy_sessions_are_not_shared_and_extra_ones_close_with_their_stream() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let setup = Setup {
            tls: true,
            ..Default::default()
        };
        let o = Options::new(&Config {
            session_mode: "per_stream".into(),
            ..Default::default()
        })
        .unwrap();
        let client = Client::new(o.clone(), setup.clone());
        let server = std::sync::Arc::new(Server::new(o, setup));
        let serve = |s: Stream| {
            let server = std::sync::Arc::clone(&server);
            ours_api::task::spawn(async move {
                let mut incoming = server
                    .accept_session(s, "127.0.0.1:80".parse().unwrap())
                    .await
                    .unwrap();
                let mut streams = 0;
                while let Some(conn) = incoming.receiver.recv().await {
                    ours_api::task::spawn(echo(conn.unwrap().stream));
                    streams += 1;
                }
                streams
            })
        };
        let (c1, s1) = pair().await;
        let first_session = serve(s1);
        let first = client
            .connect(c1, request().with_early(b"one".to_vec()))
            .await
            .unwrap();
        assert!(
            client.reuse(request()).await.unwrap().is_none(),
            "a busy session must not be reused"
        );
        let (c2, s2) = pair().await;
        let second_session = serve(s2);
        let second = client
            .connect(c2, request().with_early(b"two".to_vec()))
            .await
            .unwrap();
        tokio::join!(
            exchange(first.stream, b"one"),
            exchange(second.stream, b"two")
        );
        assert_eq!(
            second_session.await.unwrap(),
            1,
            "the extra session ends with its stream"
        );
        let third = client
            .reuse(request().with_early(b"three".to_vec()))
            .await
            .unwrap()
            .expect("the idle first session");
        exchange(third.stream, b"three").await;
        drop(client);
        assert_eq!(first_session.await.unwrap(), 2);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_dialed_connection_carries_its_stream_though_a_session_has_room() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let setup = Setup {
            tls: true,
            ..Default::default()
        };
        let o = Options::new(&Config {
            session_mode: "shared".into(),
            ..Default::default()
        })
        .unwrap();
        let client = Client::new(o.clone(), setup.clone());
        let server = std::sync::Arc::new(Server::new(o, setup));
        let serve = |s: Stream| {
            let server = std::sync::Arc::clone(&server);
            ours_api::task::spawn(async move {
                let mut incoming = server
                    .accept_session(s, "127.0.0.1:80".parse().unwrap())
                    .await
                    .unwrap();
                let conn = incoming.receiver.recv().await.unwrap().unwrap();
                echo(conn.stream).await;
            })
        };
        let (c1, s1) = pair().await;
        let first_session = serve(s1);
        let first = client
            .connect(c1, request().with_early(b"one".to_vec()))
            .await
            .unwrap();
        let (c2, s2) = pair().await;
        let second_session = serve(s2);
        let second = client
            .connect(c2, request().with_early(b"two".to_vec()))
            .await
            .unwrap();
        tokio::join!(
            exchange(first.stream, b"one"),
            exchange(second.stream, b"two")
        );
        first_session.await.unwrap();
        second_session.await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn session_modes() {
    use SessionMode::*;
    for (mode, expected) in [
        ("", Ok(SessionMode::default())),
        ("per_shard", Ok(PerShard)),
        ("shared", Ok(Shared)),
        ("per_stream", Ok(PerStream)),
        ("pooled", Err(())),
    ] {
        let got = SessionMode::resolve(mode).map_err(|_| ());
        assert_eq!(got, expected, "session_mode = {mode:?}");
    }
}

/// What came back until the peer stopped for a moment after as much as `want`, with the `Date`
/// value as `<date>`.
async fn answer(stream: &mut Stream, want: &str) -> String {
    // A date is 29 bytes.
    let length = want.len() + 23 * want.matches("<date>").count();
    let mut got = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let wait = Duration::from_millis(if got.len() < length { 5000 } else { 200 });
        match tokio::time::timeout(wait, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => {
                got.extend_from_slice(b"<closed>");
                break;
            }
            Ok(Ok(n)) => got.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    let text = String::from_utf8(got).unwrap();
    let mut parts = text.split("Date: ");
    let mut out = parts.next().unwrap_or("").to_owned();
    for part in parts {
        assert_eq!(part.find(" GMT\r\n"), Some(25), "{text:?}");
        out.push_str("Date: <date>");
        out.push_str(&part[29..]);
    }
    out
}

// sing-box answers through Go's server: a refusal keeps the connection, which then takes the
// tunnel; the tunnel's head is Go's, with the chunked body it announces but never sends.
#[tokio::test]
async fn h1_answers_as_go_does() {
    let mut headers = ours_codec::types::HttpHeader::default();
    headers.insert("x-served-by".into(), vec!["edge".to_string()].into());
    let options = Options::new(&Config {
        path: "/tunnel".into(),
        headers,
        ..Default::default()
    })
    .unwrap();
    let server = Server::new(options, Setup::default());
    let (mut client, stream) = pair().await;
    let task = ours_api::task::spawn(async move {
        server
            .accept(stream, "127.0.0.1:80".parse().unwrap())
            .await
            .unwrap()
    });
    client.write_all(b"GET / HTTP/1.1\r\nHost: foo\r\n\r\nPUT /tunnel HTTP/1.1\r\nHost: foo\r\nContent-Length: 4\r\n\r\nbody").await.unwrap();
    let want = "HTTP/1.1 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\n\r\n\
         HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nX-Served-By: edge\r\nDate: <date>\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(answer(&mut client, want).await, want);
    let mut body = [0; 4];
    task.await
        .unwrap()
        .stream
        .read_exact(&mut body)
        .await
        .unwrap();
    assert_eq!(&body, b"body");
}

/// A client gets at most 250 streams open on one connection to the server at once, as Go's
/// HTTP/2 server gives: each one waits for a protocol header, which costs its sender nothing.
#[tokio::test]
async fn h2_server_limits_the_streams_of_a_connection() {
    let server = Server::new(Options::new(&Config::default()).unwrap(), Setup::default());
    let (c, s) = pair().await;
    let accepted = ours_api::task::spawn(async move {
        server
            .accept_session(s, "127.0.0.1:80".parse().unwrap())
            .await
    });
    let (sender, connection) =
        ours_h2::client::handshake(ours_proto::h2::H2Io::new(c), ours_h2::Config::default());
    ours_api::task::spawn(connection);
    tokio::time::timeout(Duration::from_secs(5), async {
        while sender.max_send_streams() == u32::MAX as usize {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the server's SETTINGS arrive");
    assert_eq!(sender.max_send_streams(), 250);
    accepted.abort();
}

/// Streams refused for a wrong path do not count as the first request: the server still gives
/// up on the connection at the handshake deadline however often they come.
#[tokio::test]
async fn h2_wrong_paths_do_not_hold_the_first_request_deadline() {
    let options = Options::new(&Config {
        path: "/tunnel".into(),
        ..Default::default()
    })
    .unwrap();
    let server = Server::new(
        options,
        Setup {
            handshake_timeout: Duration::from_millis(200),
            ..Default::default()
        },
    );
    let (c, s) = pair().await;
    let accepted = ours_api::task::spawn(async move {
        server
            .accept_session(s, "127.0.0.1:80".parse().unwrap())
            .await
    });
    let (sender, connection) =
        ours_h2::client::handshake(ours_proto::h2::H2Io::new(c), ours_h2::Config::default());
    ours_api::task::spawn(connection);
    let _incoming = accepted.await.unwrap().unwrap();
    let wrong = ours_h2::Fields::new()
        .with(":method", "GET")
        .with(":scheme", "http")
        .with(":authority", "example.com")
        .with(":path", "/wrong");
    let started = tokio::time::Instant::now();
    let ended = tokio::time::timeout(Duration::from_secs(3), async {
        while sender.goaway_reason().is_none() {
            let Ok((response, _stream)) = sender.send_request(&wrong, true) else {
                return;
            };
            match response.await {
                Ok(response) => assert_eq!(response.get_str(":status"), Some("404")),
                // On its way when the server gave up, which took no more streams.
                Err(error) => {
                    assert_eq!(
                        error,
                        ours_h2::Error::Stream(ours_h2::Reason::REFUSED_STREAM)
                    );
                    assert!(sender.goaway_reason().is_some());
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        ended.is_ok(),
        "the connection lived {:?} past a deadline of 200ms",
        started.elapsed()
    );
}

/// Go's `x/net/http2` order: its pseudo-headers, then the configured fields, repeats together;
/// those of the connection stay out.
#[tokio::test]
async fn the_h2_client_sends_configured_fields_in_order() {
    let headers = [
        ("Connection", &["close"][..]),
        ("Content-Length", &["1"]),
        ("Host", &["other.example"]),
        ("Transfer-Encoding", &["chunked"]),
        ("X-Upper", &["0"]),
        ("a-first", &["1"]),
        ("cookie", &["b=2", "a=1", "b=2"]),
        ("te", &["trailers"]),
        ("user-agent", &["test"]),
        ("x-last", &["z", "y"]),
    ]
    .map(|(name, values)| {
        let values: Vec<_> = values.iter().map(|value| value.to_string()).collect();
        (name.to_owned(), values.into())
    });
    let options = Options::new(&Config {
        host: vec!["example.com".to_owned()].into(),
        path: "/tunnel".into(),
        headers: headers.into(),
        ..Default::default()
    })
    .unwrap();
    let client = Client::new(
        options,
        Setup {
            tls: true,
            ..Default::default()
        },
    );
    let (c, s) = pair().await;
    let fields = ours_api::task::spawn(async move {
        let mut connection =
            ours_h2::server::handshake(ours_proto::h2::H2Io::new(s), ours_h2::Config::default());
        let (request, _stream) = connection.accept().await.unwrap().unwrap();
        request
            .iter()
            .map(|(name, value)| {
                let text = |bytes| String::from_utf8_lossy(bytes).into_owned();
                format!("{}={}", text(name), text(value))
            })
            .collect::<Vec<_>>()
    });
    let _stream = client.connect(c, request()).await;
    assert_eq!(
        fields.await.unwrap(),
        [
            ":authority=example.com",
            ":method=PUT",
            ":path=/tunnel",
            ":scheme=https",
            "x-upper=0",
            "a-first=1",
            "cookie=b=2",
            "cookie=a=1",
            "cookie=b=2",
            "te=trailers",
            "user-agent=test",
            "x-last=z",
            "x-last=y",
        ]
    );
}

/// Each way of a stream goes on after the other ended, over HTTP/1.1 and HTTP/2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_stream_carries_on() {
    for tls in [false, true] {
        let options = Options::new(&Config {
            path: "/test".into(),
            ..Default::default()
        })
        .unwrap();
        let setup = Setup {
            tls,
            ..Default::default()
        };
        let server = std::sync::Arc::new(Server::new(options.clone(), setup.clone()));
        let case = if tls { "h2" } else { "h1" };
        ours_testkit::transport::half_close(case, true, async |target| {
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
            let client = Client::new(options.clone(), setup.clone());
            client.connect(c, request()).await.unwrap().stream
        })
        .await;
    }
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_is_held_back_by_the_stream() {
    for tls in [false, true] {
        let options = Options::new(&Config {
            path: "/test".into(),
            ..Default::default()
        })
        .unwrap();
        let setup = Setup {
            tls,
            ..Default::default()
        };
        let server = std::sync::Arc::new(Server::new(options.clone(), setup.clone()));
        let case = if tls { "h2" } else { "h1" };
        ours_testkit::transport::held(case, async |target| {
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
            let client = Client::new(options.clone(), setup.clone());
            client.connect(c, request()).await.unwrap().stream
        })
        .await;
    }
}
