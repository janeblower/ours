use ours_api::Stream;
use ours_mod_transport_xhttp::Config;
use ours_transport_api::{ClientTransport, Request, ServerTransport, Setup};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[tokio::test]
async fn modes_versions_and_pool() {
    for version in ["1.1", "2"] {
        for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let options = Config {
                path: "/test".into(),
                http_version: version.into(),
                mode: mode.into(),
                xmux: ours_mod_transport_xhttp::MuxConfig {
                    max_connections: 1,
                    ..Default::default()
                },
                posts: ours_mod_transport_xhttp::Posts {
                    min_interval: 1,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut server_options = options.clone();
            server_options.http_version = String::new();
            let server = Arc::new(
                ours_mod_transport_xhttp::Server::new(&server_options, &Setup::default()).unwrap(),
            );
            let task = ours_api::task::spawn(async move {
                loop {
                    let (io, peer) = listener.accept().await.unwrap();
                    let server = Arc::clone(&server);
                    ours_api::task::spawn(async move {
                        let mut incoming =
                            server.accept_session(Stream::Tcp(io), peer).await.unwrap();
                        while let Some(c) = incoming.receiver.recv().await {
                            let c = c.unwrap();
                            ours_api::task::spawn(async move {
                                let (mut r, mut w) = tokio::io::split(c.stream);
                                let _ = tokio::io::copy(&mut r, &mut w).await;
                                let _ = w.shutdown().await;
                            });
                        }
                    });
                }
            });
            let client =
                ours_mod_transport_xhttp::Client::new(&options, &Setup::default()).unwrap();
            let dial: ours_transport_api::Dial = Arc::new(move || {
                Box::pin(
                    async move { Ok(Stream::Tcp(tokio::net::TcpStream::connect(addr).await?)) },
                )
            });
            for _ in 0..2 {
                let r = Request::new(ours_api::Destination::Socket(addr)).with_early(vec![9; 123]);
                let c = match client.reuse(r.clone()).await.unwrap() {
                    Some(c) => c,
                    None => client
                        .connect_dial(dial().await.unwrap(), r, Arc::clone(&dial))
                        .await
                        .unwrap(),
                };
                let payload: Vec<_> = (0..300_001).map(|n| (n % 251) as u8).collect();
                let (mut r, mut w) = tokio::io::split(c.stream);
                let mut early = [0; 123];
                tokio::time::timeout(std::time::Duration::from_secs(10), r.read_exact(&mut early))
                    .await
                    .unwrap_or_else(|_| panic!("early-data timeout {version} {mode}"))
                    .unwrap();
                assert_eq!(early, [9; 123]);
                let data = payload.clone();
                let send = async {
                    w.write_all(&data).await.unwrap();
                    w.flush().await.unwrap();
                };
                let recv = async {
                    let mut result = vec![0; payload.len()];
                    r.read_exact(&mut result).await.unwrap();
                    assert_eq!(result, payload, "{version} {mode}");
                };
                tokio::time::timeout(std::time::Duration::from_secs(15), async {
                    tokio::join!(send, recv);
                })
                .await
                .unwrap_or_else(|_| panic!("timeout {version} {mode}"));
            }
            task.abort();
        }
    }
}

#[tokio::test]
async fn a_full_h2_carrier_rotates_without_closing_held_streams() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let options = Config {
        http_version: "2".into(),
        mode: "stream-one".into(),
        xmux: ours_mod_transport_xhttp::MuxConfig {
            max_connections: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let server =
        Arc::new(ours_mod_transport_xhttp::Server::new(&options, &Setup::default()).unwrap());
    let accept = ours_api::task::spawn(async move {
        loop {
            let (io, peer) = listener.accept().await.unwrap();
            let server = Arc::clone(&server);
            ours_api::task::spawn(async move {
                let mut incoming = server.accept_session(Stream::Tcp(io), peer).await.unwrap();
                while let Some(Ok(c)) = incoming.receiver.recv().await {
                    ours_api::task::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(c.stream);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                }
            });
        }
    });
    let dials = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&dials);
    let dial: ours_transport_api::Dial = Arc::new(move || {
        let count = Arc::clone(&count);
        Box::pin(async move {
            count.fetch_add(1, Ordering::Relaxed);
            Ok(Stream::Tcp(tokio::net::TcpStream::connect(addr).await?))
        })
    });
    let setup = Setup {
        handshake_timeout: std::time::Duration::from_secs(1),
        ..Setup::default()
    };
    let client = ours_mod_transport_xhttp::Client::new(&options, &setup).unwrap();
    let mut held = Vec::new();
    // The real server advertises 128 concurrent streams per HTTP/2 connection.
    for index in 0..129u8 {
        let token = [index; 8];
        let request = Request::new(addr.into()).with_early(token.to_vec());
        let connection = match client
            .reuse(request.clone())
            .await
            .unwrap_or_else(|e| panic!("stream {index}: {e}"))
        {
            Some(c) => c,
            None => client
                .connect_dial(dial().await.unwrap(), request, Arc::clone(&dial))
                .await
                .unwrap(),
        };
        let mut stream = connection.stream;
        let mut reply = [0; 8];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_exact(&mut reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(reply, token, "stream {index}");
        held.push(stream);
    }
    assert_eq!(
        dials.load(Ordering::Relaxed),
        2,
        "saturation must open a new carrier"
    );
    for (index, stream) in held.iter_mut().enumerate() {
        let token = [255 - index as u8; 8];
        stream.write_all(&token).await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = [0; 8];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_exact(&mut reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(reply, token, "rotation closed held stream {index}");
    }
    accept.abort();
}

#[tokio::test]
async fn xmux_rotates_requests_and_bounds_concurrency() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(
        ours_mod_transport_xhttp::Server::new(&Config::default(), &Setup::default()).unwrap(),
    );
    let accept = ours_api::task::spawn(async move {
        loop {
            let (io, peer) = listener.accept().await.unwrap();
            let server = Arc::clone(&server);
            ours_api::task::spawn(async move {
                let mut incoming = server.accept_session(Stream::Tcp(io), peer).await.unwrap();
                while let Some(Ok(c)) = incoming.receiver.recv().await {
                    ours_api::task::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(c.stream);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                }
            });
        }
    });
    let counter = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&counter);
    let dial: ours_transport_api::Dial = Arc::new(move || {
        let count = Arc::clone(&count);
        Box::pin(async move {
            count.fetch_add(1, Ordering::Relaxed);
            Ok(Stream::Tcp(tokio::net::TcpStream::connect(addr).await?))
        })
    });
    let options = Config {
        http_version: "2".into(),
        mode: "packet-up".into(),
        xmux: ours_mod_transport_xhttp::MuxConfig {
            max_concurrency: 1,
            h_max_request_times: 2,
            ..Default::default()
        },
        posts: ours_mod_transport_xhttp::Posts {
            min_interval: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let client = ours_mod_transport_xhttp::Client::new(&options, &Setup::default()).unwrap();
    let request = Request::new(addr.into());
    let mut c = client
        .connect_dial(dial().await.unwrap(), request.clone(), Arc::clone(&dial))
        .await
        .unwrap();
    assert!(
        client.reuse(request.clone()).await.unwrap().is_none(),
        "active concurrency cap"
    );
    for _ in 0..6 {
        c.stream.write_all(b"sample").await.unwrap();
        c.stream.flush().await.unwrap();
        let mut b = [0; 6];
        c.stream.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"sample");
    }
    assert_eq!(
        counter.load(Ordering::Relaxed),
        4,
        "one GET and six POSTs at two requests per HTTP connection"
    );
    drop(c);
    assert!(
        client.reuse(request.clone()).await.unwrap().is_some(),
        "released concurrency lease"
    );
    let mut one = options;
    one.xmux.c_max_reuse_times = 1;
    let client = ours_mod_transport_xhttp::Client::new(&one, &Setup::default()).unwrap();
    let c = client
        .connect_dial(dial().await.unwrap(), request.clone(), Arc::clone(&dial))
        .await
        .unwrap();
    drop(c);
    assert!(
        client.reuse(request).await.unwrap().is_none(),
        "logical reuse limit retires the HTTP client"
    );
    accept.abort();
}

#[tokio::test(start_paused = true)]
async fn silent_http_preface_expires() {
    let setup = Setup {
        handshake_timeout: std::time::Duration::from_millis(20),
        ..Default::default()
    };
    let server = ours_mod_transport_xhttp::Server::new(&Config::default(), &setup).unwrap();
    let (_peer, io) = tokio::io::duplex(128);
    let mut incoming = server
        .accept_session(Stream::Boxed(Box::new(io)), "127.0.0.1:1".parse().unwrap())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(1), incoming.receiver.recv())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn relays_move_whole_buffers_in_every_mode() {
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    ours_api::task::spawn(async move {
        loop {
            let (mut io, _) = echo.accept().await.unwrap();
            ours_api::task::spawn(async move {
                let (mut r, mut w) = io.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    for version in ["1.1", "2"] {
        for mode in ["packet-up", "stream-up", "stream-one"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let options = Config {
                path: "/test".into(),
                http_version: version.into(),
                mode: mode.into(),
                posts: ours_mod_transport_xhttp::Posts {
                    min_interval: 1,
                    ..Default::default()
                },
                ..Default::default()
            };
            let server = Arc::new(
                ours_mod_transport_xhttp::Server::new(&options, &Setup::default()).unwrap(),
            );
            let task = ours_api::task::spawn(async move {
                loop {
                    let (io, peer) = listener.accept().await.unwrap();
                    let server = Arc::clone(&server);
                    ours_api::task::spawn(async move {
                        let mut incoming =
                            server.accept_session(Stream::Tcp(io), peer).await.unwrap();
                        while let Some(Ok(c)) = incoming.receiver.recv().await {
                            ours_api::task::spawn(async move {
                                let target =
                                    tokio::net::TcpStream::connect(echo_addr).await.unwrap();
                                let _ =
                                    ours_relay::relay_stream(c.stream, Stream::Tcp(target)).await;
                            });
                        }
                    });
                }
            });
            let client =
                ours_mod_transport_xhttp::Client::new(&options, &Setup::default()).unwrap();
            let dial: ours_transport_api::Dial = Arc::new(move || {
                Box::pin(
                    async move { Ok(Stream::Tcp(tokio::net::TcpStream::connect(addr).await?)) },
                )
            });
            let r = Request::new(ours_api::Destination::Socket(addr));
            let c = client
                .connect_dial(dial().await.unwrap(), r, Arc::clone(&dial))
                .await
                .unwrap();
            let (app, near) = tokio::io::duplex(256 * 1024);
            let relay = ours_api::task::spawn(ours_relay::relay_stream(
                Stream::Boxed(Box::new(near)),
                c.stream,
            ));
            let payload: Vec<u8> = (0..3_000_001u32).map(|n| (n % 251) as u8).collect();
            let (mut r, mut w) = tokio::io::split(app);
            let data = payload.clone();
            let send = async {
                w.write_all(&data).await.unwrap();
            };
            let recv = async {
                let mut result = vec![0; payload.len()];
                r.read_exact(&mut result).await.unwrap();
                let differs = result.iter().zip(&payload).position(|(a, b)| a != b);
                assert!(
                    differs.is_none(),
                    "{version} {mode}: echo differs at byte {differs:?}"
                );
            };
            tokio::time::timeout(std::time::Duration::from_secs(30), async {
                tokio::join!(send, recv)
            })
            .await
            .unwrap_or_else(|_| panic!("timeout {version} {mode}"));
            relay.abort();
            task.abort();
        }
    }
}

/// A packet-up session with its server-side connection handed back on a channel. Its HTTP
/// connections are in memory, so its tests can run on a paused clock.
async fn packet_session(
    version: &str,
) -> (
    ours_transport_api::Connection,
    ours_transport_api::Connection,
    ours_mod_transport_xhttp::Client,
) {
    packet_session_with(version, &Setup::default(), 1).await
}

async fn packet_session_with(
    version: &str,
    server_setup: &Setup,
    interval_ms: u32,
) -> (
    ours_transport_api::Connection,
    ours_transport_api::Connection,
    ours_mod_transport_xhttp::Client,
) {
    let addr = "127.0.0.1:1".parse().unwrap();
    let options = Config {
        path: "/test".into(),
        http_version: version.into(),
        mode: "packet-up".into(),
        posts: ours_mod_transport_xhttp::Posts {
            min_interval: interval_ms,
            ..Default::default()
        },
        ..Default::default()
    };
    let server = Arc::new(ours_mod_transport_xhttp::Server::new(&options, server_setup).unwrap());
    let (tx, mut accepted) = tokio::sync::mpsc::channel(1);
    let client = ours_mod_transport_xhttp::Client::new(&options, &Setup::default()).unwrap();
    let dial: ours_transport_api::Dial = Arc::new(move || {
        let (server, tx) = (Arc::clone(&server), tx.clone());
        Box::pin(async move {
            let (near, far) = tokio::io::duplex(1 << 20);
            ours_api::task::spawn(async move {
                let far = Stream::Boxed(Box::new(far));
                let mut incoming = server.accept_session(far, addr).await.unwrap();
                while let Some(Ok(c)) = incoming.receiver.recv().await {
                    let _ = tx.send(c).await;
                }
            });
            Ok(Stream::Boxed(Box::new(near)))
        })
    });
    let r = Request::new(ours_api::Destination::Socket(addr));
    let near = client
        .connect_dial(dial().await.unwrap(), r, Arc::clone(&dial))
        .await
        .unwrap();
    let far = tokio::time::timeout(std::time::Duration::from_secs(10), accepted.recv())
        .await
        .unwrap()
        .unwrap();
    (near, far, client)
}

#[tokio::test(start_paused = true)]
async fn a_download_outlives_any_pause_in_the_upload() {
    for version in ["1.1", "2"] {
        let (mut near, mut far, _client) = packet_session(version).await;
        let mut byte = [0u8; 1];
        let waiting = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            far.stream.read(&mut byte),
        )
        .await;
        assert!(
            waiting.is_err(),
            "{version}: the upload read ended before any upload: {waiting:?}"
        );
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        let exchange = async {
            far.stream.write_all(b"down").await.unwrap();
            far.stream.flush().await.unwrap();
            let mut got = [0u8; 4];
            near.stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"down", "{version}");
            near.stream.write_all(b"up").await.unwrap();
            let mut got = [0u8; 2];
            far.stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"up", "{version}");
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), exchange)
            .await
            .unwrap_or_else(|_| panic!("{version}: no exchange after an hour without upload"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_closed_download_ends_the_session() {
    for version in ["1.1", "2"] {
        let (near, mut far, client) = packet_session(version).await;
        drop(near);
        drop(client);
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            far.stream.read(&mut byte),
        )
        .await
        .unwrap_or_else(|_| panic!("{version}: the session outlived its download request"));
        assert!(read.is_err(), "{version}: expected an error, read {read:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_reader_holds_the_upload_back_instead_of_breaking_it() {
    for version in ["1.1", "2"] {
        let (near, mut far, _client) = packet_session(version).await;
        let payload: Vec<u8> = (0..24_000_001u32).map(|n| (n % 251) as u8).collect();
        let data = payload.clone();
        let (_r, mut w) = tokio::io::split(near.stream);
        let send = ours_api::task::spawn(async move {
            w.write_all(&data).await.unwrap();
            w.shutdown().await.unwrap();
            w
        });
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert!(
            !send.is_finished(),
            "{version}: 24 MB were taken with nobody reading"
        );
        let mut result = vec![0; payload.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            far.stream.read_exact(&mut result),
        )
        .await
        .unwrap_or_else(|_| panic!("{version}: the upload stalled"))
        .unwrap_or_else(|error| panic!("{version}: the upload broke: {error}"));
        let differs = result.iter().zip(&payload).position(|(a, b)| a != b);
        assert!(
            differs.is_none(),
            "{version}: upload differs at byte {differs:?}"
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), send)
            .await
            .unwrap()
            .unwrap();
    }
}

/// Xray's default pause between requests would hold a busy connection to 1 MB per 30 ms.
#[tokio::test(start_paused = true)]
async fn a_busy_upload_does_not_wait_out_the_default_pause() {
    for version in ["1.1", "2"] {
        let (near, mut far, _client) = packet_session_with(version, &Setup::default(), 0).await;
        let total = 24_000_000;
        let (_r, mut w) = tokio::io::split(near.stream);
        let send = ours_api::task::spawn(async move {
            w.write_all(&vec![7u8; total]).await.unwrap();
            w
        });
        let started = tokio::time::Instant::now();
        let mut got = vec![0; total];
        far.stream.read_exact(&mut got).await.unwrap();
        let took = started.elapsed();
        assert!(
            took < std::time::Duration::from_millis(360),
            "{version}: 24 MB took {took:?}"
        );
        send.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn uploads_resume_after_pauses_longer_than_the_handshake_timeout() {
    let setup = Setup {
        handshake_timeout: std::time::Duration::from_millis(300),
        ..Setup::default()
    };
    let (mut near, mut far, _client) = packet_session_with("1.1", &setup, 1).await;
    for round in 0..3 {
        near.stream.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            far.stream.read_exact(&mut got),
        )
        .await
        .unwrap_or_else(|_| panic!("round {round}: the upload was lost"))
        .unwrap();
        assert_eq!(&got, b"ping", "round {round}");
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    }
}

/// Xray's request shapes other than its defaults carry a connection in both versions.
#[tokio::test]
async fn placements_methods_and_padding_modes_carry_a_connection() {
    let shaped = |mode: &str| Config {
        path: "/shaped?ed=1".into(),
        mode: mode.into(),
        no_grpc_header: true,
        no_sse_header: true,
        posts: ours_mod_transport_xhttp::Posts {
            min_interval: 1,
            ..Default::default()
        },
        padding_obfs: ours_mod_transport_xhttp::PaddingObfs {
            on: true,
            method: "tokenish".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let cases = [
        Config {
            uplink: ours_mod_transport_xhttp::Uplink {
                method: "GET".into(),
                data_placement: "header".into(),
                ..shaped("packet-up").uplink
            },
            session: ours_mod_transport_xhttp::Session {
                placement: "query".into(),
                ..shaped("packet-up").session
            },
            seq: ours_mod_transport_xhttp::Seq {
                placement: "cookie".into(),
                ..shaped("packet-up").seq
            },
            padding_obfs: ours_mod_transport_xhttp::PaddingObfs {
                placement: "cookie".into(),
                ..shaped("packet-up").padding_obfs
            },
            posts: ours_mod_transport_xhttp::Posts {
                max_bytes: 6000,
                ..shaped("packet-up").posts
            },
            ..shaped("packet-up")
        },
        Config {
            uplink: ours_mod_transport_xhttp::Uplink {
                method: "OPTIONS".into(),
                data_placement: "cookie".into(),
                chunk_size: 1000,
                ..shaped("packet-up").uplink
            },
            session: ours_mod_transport_xhttp::Session {
                placement: "header".into(),
                table: "hex".into(),
                length: 20,
                ..shaped("packet-up").session
            },
            padding_obfs: ours_mod_transport_xhttp::PaddingObfs {
                placement: "query".into(),
                ..shaped("packet-up").padding_obfs
            },
            posts: ours_mod_transport_xhttp::Posts {
                max_bytes: 3000,
                ..shaped("packet-up").posts
            },
            ..shaped("packet-up")
        },
        Config {
            uplink: ours_mod_transport_xhttp::Uplink {
                method: "PUT".into(),
                ..shaped("stream-up").uplink
            },
            session: ours_mod_transport_xhttp::Session {
                placement: "cookie".into(),
                ..shaped("stream-up").session
            },
            padding_obfs: ours_mod_transport_xhttp::PaddingObfs {
                placement: "header".into(),
                ..shaped("stream-up").padding_obfs
            },
            ..shaped("stream-up")
        },
        Config {
            uplink: ours_mod_transport_xhttp::Uplink {
                method: "PATCH".into(),
                ..shaped("stream-one").uplink
            },
            ..shaped("stream-one")
        },
    ];
    for version in ["1.1", "2"] {
        for options in &cases {
            let options = Config {
                http_version: version.into(),
                ..options.clone()
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = Arc::new(
                ours_mod_transport_xhttp::Server::new(
                    &Config {
                        http_version: String::new(),
                        ..options.clone()
                    },
                    &Setup::default(),
                )
                .unwrap(),
            );
            let task = ours_api::task::spawn(async move {
                loop {
                    let (io, peer) = listener.accept().await.unwrap();
                    let server = Arc::clone(&server);
                    ours_api::task::spawn(async move {
                        let mut incoming =
                            server.accept_session(Stream::Tcp(io), peer).await.unwrap();
                        while let Some(Ok(c)) = incoming.receiver.recv().await {
                            ours_api::task::spawn(async move {
                                let (mut r, mut w) = tokio::io::split(c.stream);
                                let _ = tokio::io::copy(&mut r, &mut w).await;
                                let _ = w.shutdown().await;
                            });
                        }
                    });
                }
            });
            let client =
                ours_mod_transport_xhttp::Client::new(&options, &Setup::default()).unwrap();
            let dial: ours_transport_api::Dial = Arc::new(move || {
                Box::pin(
                    async move { Ok(Stream::Tcp(tokio::net::TcpStream::connect(addr).await?)) },
                )
            });
            let request = Request::new(ours_api::Destination::Socket(addr)).with_early(vec![7; 10]);
            let case = format!("{version} {} {}", options.mode, options.uplink.method);
            let c = client
                .connect_dial(dial().await.unwrap(), request, Arc::clone(&dial))
                .await
                .unwrap_or_else(|e| panic!("{case}: {e}"));
            let payload: Vec<_> = (0..50_000).map(|n| (n % 251) as u8).collect();
            let (mut r, mut w) = tokio::io::split(c.stream);
            let expected: Vec<u8> = [vec![7; 10], payload.clone()].concat();
            let (_, got) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                tokio::join!(async { w.write_all(&payload).await.unwrap() }, async {
                    let mut got = vec![0; expected.len()];
                    r.read_exact(&mut got).await.unwrap();
                    got
                })
            })
            .await
            .unwrap_or_else(|_| panic!("{case}: timeout"));
            assert!(got == expected, "{case}: payload differs");
            task.abort();
        }
    }
}

// Xray answers through Go's server: what it refuses for the path keeps the connection and has
// none of its own headers; what it refuses later has them, by Go's names and in Go's order.
#[tokio::test]
async fn h1_refusals_answer_as_go_does() {
    let server = ours_mod_transport_xhttp::Server::new(
        &Config {
            path: "/a".into(),
            ..Default::default()
        },
        &Setup::default(),
    )
    .unwrap();
    let (mut peer, io) = tokio::io::duplex(1 << 16);
    let _incoming = server
        .accept_session(Stream::Boxed(Box::new(io)), "127.0.0.1:1".parse().unwrap())
        .await
        .unwrap();
    peer.write_all(
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\nGET /a/x HTTP/1.1\r\nHost: x\r\n\r\nhello there\r\n\r\n",
    )
    .await
    .unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        peer.read_to_end(&mut got),
    )
    .await
    .unwrap()
    .unwrap();
    let mut text = String::from_utf8(got).unwrap();
    let mut from = 0;
    for (name, end) in [
        ("Date: ", " GMT"),
        ("X-Padding: ", "\r"),
        ("Date: ", " GMT"),
    ] {
        let start = from
            + text[from..]
                .find(name)
                .unwrap_or_else(|| panic!("no {name} in {text:?}"))
            + name.len();
        let stop = start + text[start..].find(end).unwrap();
        text.replace_range(start..stop, "<>");
        from = start;
    }
    assert_eq!(
        text,
        "HTTP/1.1 404 Not Found\r\nDate: <> GMT\r\nContent-Length: 0\r\n\r\n\
         HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nX-Padding: <>\r\nDate: <> GMT\r\nContent-Length: 0\r\n\r\n\
         HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request"
    );
}

#[tokio::test]
async fn forwarded_source_only_from_trusted_proxies() {
    use ours_codec::types::{IpPrefix, Listable, Prefixable};
    for version in ["1.1", "2"] {
        for mode in ["stream-one", "packet-up"] {
            for (peer, source) in [
                ("173.245.49.1:443", "203.0.113.9:443"),
                ("198.51.100.1:443", "198.51.100.1:443"),
                ("127.0.0.1:443", "127.0.0.1:443"),
            ] {
                let peer: std::net::SocketAddr = peer.parse().unwrap();
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let mut options = Config {
                    path: "/x".into(),
                    http_version: version.into(),
                    mode: mode.into(),
                    ..Default::default()
                };
                options.headers.insert(
                    "X-Forwarded-For".into(),
                    Listable(vec!["6.6.6.6, 203.0.113.9".into()]),
                );
                let client =
                    ours_mod_transport_xhttp::Client::new(&options, &Setup::default()).unwrap();
                options.http_version = String::new();
                let cdn = IpPrefix::parse("173.245.48.0/20").unwrap();
                options.trusted_proxies = Listable(vec![Prefixable(cdn)]);
                let server = Arc::new(
                    ours_mod_transport_xhttp::Server::new(&options, &Setup::default()).unwrap(),
                );
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
                let accept = ours_api::task::spawn(async move {
                    loop {
                        let (io, _) = listener.accept().await.unwrap();
                        let (server, tx) = (Arc::clone(&server), tx.clone());
                        ours_api::task::spawn(async move {
                            let mut incoming =
                                server.accept_session(Stream::Tcp(io), peer).await.unwrap();
                            while let Some(Ok(c)) = incoming.receiver.recv().await {
                                let _ = tx.send(c.remote);
                            }
                        });
                    }
                });
                let dial: ours_transport_api::Dial = Arc::new(move || {
                    Box::pin(
                        async move { Ok(Stream::Tcp(tokio::net::TcpStream::connect(addr).await?)) },
                    )
                });
                let request = Request::new(ours_api::Destination::Socket(addr)).with_early(vec![1]);
                let _connection = client
                    .connect_dial(dial().await.unwrap(), request, Arc::clone(&dial))
                    .await
                    .unwrap();
                let remote = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                    .await
                    .unwrap_or_else(|_| panic!("no stream: {version} {mode} {peer}"));
                assert_eq!(
                    remote.flatten(),
                    Some(source.parse().unwrap()),
                    "{version} {mode} {peer}"
                );
                accept.abort();
            }
        }
    }
}

#[tokio::test]
async fn a_carrier_that_fails_a_session_leaves_the_pool() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let options = Config {
        http_version: "2".into(),
        mode: "stream-one".into(),
        xmux: ours_mod_transport_xhttp::MuxConfig {
            max_connections: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let server =
        Arc::new(ours_mod_transport_xhttp::Server::new(&options, &Setup::default()).unwrap());
    let accept = ours_api::task::spawn(async move {
        loop {
            let (io, peer) = listener.accept().await.unwrap();
            let server = Arc::clone(&server);
            ours_api::task::spawn(async move {
                let mut incoming = server.accept_session(Stream::Tcp(io), peer).await.unwrap();
                while let Some(Ok(c)) = incoming.receiver.recv().await {
                    ours_api::task::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(c.stream);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                }
            });
        }
    });
    let dial: ours_transport_api::Dial = Arc::new(move || {
        Box::pin(async move { Ok(Stream::Tcp(tokio::net::TcpStream::connect(addr).await?)) })
    });
    let setup = Setup {
        handshake_timeout: std::time::Duration::from_secs(1),
        ..Setup::default()
    };
    let client = ours_mod_transport_xhttp::Client::new(&options, &setup).unwrap();
    let request = Request::new(addr.into()).with_early(b"ping".to_vec());
    let echo = async |c: ours_transport_api::Connection| {
        let mut stream = c.stream;
        let mut reply = [0; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_exact(&mut reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&reply, b"ping");
        stream
    };
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let near = tokio::net::TcpStream::connect(relay.local_addr().unwrap())
        .await
        .unwrap();
    let carrier = ours_api::task::spawn(async move {
        let (mut a, _) = relay.accept().await.unwrap();
        let mut b = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
    });
    let no_redial: ours_transport_api::Dial =
        Arc::new(|| Box::pin(async { Err(std::io::Error::other("no redial")) }));
    let first = client
        .connect_dial(Stream::Tcp(near), request.clone(), no_redial)
        .await
        .unwrap();
    drop(echo(first).await);
    carrier.abort();
    let given_up = async {
        while client.reuse(request.clone()).await.unwrap().is_some() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), given_up)
        .await
        .expect("the dead carrier cannot open a session");
    let second = client
        .connect_dial(dial().await.unwrap(), request.clone(), Arc::clone(&dial))
        .await
        .unwrap();
    let _held = echo(second).await;
    let again = client
        .reuse(request)
        .await
        .unwrap()
        .expect("the live carrier, not the dead one, is chosen");
    drop(echo(again).await);
    accept.abort();
}

/// Each way of a session goes on after the other ended, in every mode and HTTP version.
#[tokio::test]
async fn a_half_closed_session_carries_on() {
    for version in ["1.1", "2"] {
        for mode in ["packet-up", "stream-up", "stream-one"] {
            let options = Config {
                path: "/test".into(),
                http_version: version.into(),
                mode: mode.into(),
                ..Default::default()
            };
            let mut server_options = options.clone();
            server_options.http_version = String::new();
            let case = format!("{version} {mode}");
            // Packet-up has no end of the upload to carry, as in Xray.
            let ends = mode != "packet-up";
            ours_testkit::transport::half_close(&case, ends, async |target| {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let server = Arc::new(
                    ours_mod_transport_xhttp::Server::new(&server_options, &Setup::default())
                        .unwrap(),
                );
                // Over HTTP/1.1 the upload and the download are connections of their own.
                ours_api::task::spawn(async move {
                    loop {
                        let (io, peer) = listener.accept().await.unwrap();
                        let server = Arc::clone(&server);
                        ours_api::task::spawn(async move {
                            let mut incoming =
                                server.accept_session(Stream::Tcp(io), peer).await.unwrap();
                            while let Some(connection) = incoming.receiver.recv().await {
                                let stream = connection.unwrap().stream;
                                ours_api::task::spawn(ours_testkit::transport::relay(
                                    stream, target,
                                ));
                            }
                        });
                    }
                });
                let client =
                    ours_mod_transport_xhttp::Client::new(&options, &Setup::default()).unwrap();
                let dial: ours_transport_api::Dial = Arc::new(move || {
                    Box::pin(async move {
                        Ok(Stream::Tcp(tokio::net::TcpStream::connect(address).await?))
                    })
                });
                let request = Request::new(ours_api::Destination::Socket(target));
                client
                    .connect_dial(dial().await.unwrap(), request, Arc::clone(&dial))
                    .await
                    .unwrap()
                    .stream
            })
            .await;
        }
    }
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test]
async fn a_stalled_peer_is_held_back_by_the_session() {
    for version in ["1.1", "2"] {
        for mode in ["packet-up", "stream-up", "stream-one"] {
            let options = Config {
                path: "/test".into(),
                http_version: version.into(),
                mode: mode.into(),
                ..Default::default()
            };
            let mut server_options = options.clone();
            server_options.http_version = String::new();
            let case = format!("{version} {mode}");
            ours_testkit::transport::held(&case, async |target| {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let server = Arc::new(
                    ours_mod_transport_xhttp::Server::new(&server_options, &Setup::default())
                        .unwrap(),
                );
                // Over HTTP/1.1 the upload and the download are connections of their own.
                ours_api::task::spawn(async move {
                    loop {
                        let (io, peer) = listener.accept().await.unwrap();
                        let server = Arc::clone(&server);
                        ours_api::task::spawn(async move {
                            let mut incoming =
                                server.accept_session(Stream::Tcp(io), peer).await.unwrap();
                            while let Some(connection) = incoming.receiver.recv().await {
                                let stream = connection.unwrap().stream;
                                ours_api::task::spawn(ours_testkit::transport::relay(
                                    stream, target,
                                ));
                            }
                        });
                    }
                });
                let client =
                    ours_mod_transport_xhttp::Client::new(&options, &Setup::default()).unwrap();
                let dial: ours_transport_api::Dial = Arc::new(move || {
                    Box::pin(async move {
                        Ok(Stream::Tcp(tokio::net::TcpStream::connect(address).await?))
                    })
                });
                let request = Request::new(ours_api::Destination::Socket(target));
                client
                    .connect_dial(dial().await.unwrap(), request, Arc::clone(&dial))
                    .await
                    .unwrap()
                    .stream
            })
            .await;
        }
    }
}
