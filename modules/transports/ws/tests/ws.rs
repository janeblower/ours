//! The `ws` transport on a real TCP socket pair: client and server in both directions, early
//! data split at the boundary, and a refused path.
//!
//! The mock protocol on top stands for VLESS: it writes a fixed header as its
//! first payload and then data, and reads the peer's bytes the same way.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use ours_api::{Destination, Stream};
use ours_codec::types::Listable;
use ours_mod_transport_ws::Config;
use ours_mod_transport_ws::options::Options;
use ours_mod_transport_ws::{Client, Server};
use ours_transport_api::{ClientTransport, Request, ServerTransport, Setup};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn options(path: &str, max_early_data: u32, header_name: &str) -> Options {
    let raw = Config {
        path: path.to_string(),
        max_early_data,
        early_data_header_name: header_name.to_string(),
        ..Default::default()
    };
    Options::new(&raw).unwrap()
}

fn with_host(mut options: Options, host: &str) -> Options {
    let mut headers = BTreeMap::new();
    headers.insert("Host".to_string(), Listable(vec![host.to_string()]));
    options.headers = headers;
    options
}

fn destination(address: SocketAddr) -> Destination {
    Destination::Socket(address)
}

/// Runs `server` against one connection and `client` against the other.
type Side = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

async fn exchange(
    server: Server,
    client: Client,
    early: Vec<u8>,
    client_side: impl FnOnce(Stream) -> Side + Send + 'static,
    server_side: impl FnOnce(ours_transport_api::Connection) -> Side + Send + 'static,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = ours_api::task::spawn(async move {
        let (tcp, peer) = listener.accept().await.unwrap();
        let connection = server.accept(Stream::Tcp(tcp), peer).await.unwrap();
        assert_eq!(connection.remote, Some(peer));
        server_side(connection).await;
    });
    let tcp = TcpStream::connect(address).await.unwrap();
    let request = Request::new(destination(address)).with_early(early);
    let connection = client.connect(Stream::Tcp(tcp), request).await.unwrap();
    client_side(connection.stream).await;
    tokio::time::timeout(std::time::Duration::from_secs(10), accepted)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn client_and_server_carry_bytes_each_way() {
    let server = Server::new(options("/ws", 0, ""), Setup::default());
    let client = Client::new(options("/ws", 0, ""), Setup::default());

    exchange(
        server,
        client,
        Vec::new(),
        |mut stream: Stream| -> Side {
            Box::pin(async move {
                stream.write_all(b"request header").await.unwrap();
                stream.flush().await.unwrap();
                let mut reply = [0u8; 8];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"response");
            }) as Side
        },
        |connection: ours_transport_api::Connection| -> Side {
            Box::pin(async move {
                let mut stream = connection.stream;
                let mut header = [0u8; 14];
                stream.read_exact(&mut header).await.unwrap();
                assert_eq!(&header, b"request header");
                stream.write_all(b"response").await.unwrap();
                stream.flush().await.unwrap();
            }) as Side
        },
    )
    .await;
}

#[tokio::test]
async fn early_data_at_the_split_boundary_arrives_first() {
    // 16 bytes ride in the path, the rest in the first binary frame after the 101.
    let server = Server::new(options("/ws", 16, ""), Setup::default());
    let client = Client::new(options("/ws", 16, ""), Setup::default());
    let early = b"0123456789abcdef-and-the-rest".to_vec();
    let expected = early.clone();

    exchange(
        server,
        client,
        early,
        |mut stream: Stream| -> Side {
            Box::pin(async move {
                stream.write_all(b"more").await.unwrap();
                stream.flush().await.unwrap();
            }) as Side
        },
        |connection: ours_transport_api::Connection| -> Side {
            Box::pin(async move {
                let mut stream = connection.stream;
                let mut all = vec![0u8; expected.len() + 4];
                stream.read_exact(&mut all).await.unwrap();
                assert_eq!(&all[..expected.len()], expected.as_slice());
                assert_eq!(&all[expected.len()..], b"more");
            }) as Side
        },
    )
    .await;
}

/// The path takes less than `max_early_data` allows: the rest follows in a frame.
#[tokio::test]
async fn early_data_too_long_for_the_path_arrives_whole() {
    let server = Server::new(options("/a b", 8192, ""), Setup::default());
    let client = Client::new(options("/a b", 8192, ""), Setup::default());
    let early: Vec<u8> = (0..8192u32).map(|i| (i * 7 + i / 251) as u8).collect();
    let expected = early.clone();
    exchange(
        server,
        client,
        early,
        |_| -> Side { Box::pin(async {}) },
        |mut connection: ours_transport_api::Connection| -> Side {
            Box::pin(async move {
                let mut early = vec![0u8; expected.len()];
                connection.stream.read_exact(&mut early).await.unwrap();
                assert!(early == expected, "the early data arrived changed");
            })
        },
    )
    .await;
}

#[tokio::test]
async fn a_path_the_client_escapes_is_accepted() {
    for (max_early_data, header_name) in [(0, ""), (16, ""), (16, "X-Early")] {
        let path = "/a b/ü%";
        let server = Server::new(options(path, max_early_data, header_name), Setup::default());
        let client = Client::new(options(path, max_early_data, header_name), Setup::default());
        exchange(
            server,
            client,
            b"early".to_vec(),
            |_| -> Side { Box::pin(async {}) },
            |mut connection: ours_transport_api::Connection| -> Side {
                Box::pin(async move {
                    let mut early = [0u8; 5];
                    connection.stream.read_exact(&mut early).await.unwrap();
                    assert_eq!(&early, b"early");
                })
            },
        )
        .await;
    }
}

#[tokio::test]
async fn early_data_in_a_header_keeps_the_exact_path() {
    let server = Server::new(options("/ws", 16, "X-Early"), Setup::default());
    let client = Client::new(options("/ws", 16, "X-Early"), Setup::default());

    exchange(
        server,
        client,
        b"in-a-header".to_vec(),
        |_stream: Stream| -> Side { Box::pin(async move {}) as Side },
        |connection: ours_transport_api::Connection| -> Side {
            Box::pin(async move {
                let mut stream = connection.stream;
                let mut all = [0u8; 11];
                stream.read_exact(&mut all).await.unwrap();
                assert_eq!(&all, b"in-a-header");
            }) as Side
        },
    )
    .await;
}

#[tokio::test]
async fn early_data_shorter_than_the_limit_stays_in_the_handshake() {
    let server = Server::new(options("/ws", 1024, ""), Setup::default());
    let client = Client::new(options("/ws", 1024, ""), Setup::default());

    exchange(
        server,
        client,
        b"all of it".to_vec(),
        |_stream: Stream| -> Side { Box::pin(async move {}) as Side },
        |connection: ours_transport_api::Connection| -> Side {
            Box::pin(async move {
                let mut stream = connection.stream;
                let mut all = [0u8; 9];
                stream.read_exact(&mut all).await.unwrap();
                assert_eq!(&all, b"all of it");
            }) as Side
        },
    )
    .await;
}

#[tokio::test]
async fn a_host_header_is_sent_and_not_checked() {
    let mut server_options = options("/ws", 0, "");
    server_options
        .headers
        .insert("Host".into(), Listable(vec!["ignored.example".into()]));
    let server = Server::new(server_options, Setup::default());
    let client = Client::new(
        with_host(options("/ws", 0, ""), "cdn.example"),
        Setup::default(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();

    // The raw request is inspected on the server side of a plain socket.
    let raw = ours_api::task::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tcp.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        let text = String::from_utf8(head).unwrap();
        assert!(text.contains("\r\nHost: cdn.example\r\n"), "{text}");
        let key = text
            .lines()
            .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
            .expect("the request carries a key");
        let accept = ours_mod_transport_ws::accept_key(key);
        let answer = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        tcp.write_all(answer.as_bytes()).await.unwrap();
        tcp.write_all(&[0x82, 0x02, b'o', b'k']).await.unwrap();
        tcp.flush().await.unwrap();
        let _ = server;
    });

    let tcp = TcpStream::connect(address).await.unwrap();
    let connection = client
        .connect(Stream::Tcp(tcp), Request::new(destination(address)))
        .await
        .unwrap();
    let mut stream = connection.stream;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    raw.await.unwrap();
}

#[tokio::test]
async fn a_wrong_path_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = Arc::new(Server::new(options("/ws", 0, ""), Setup::default()));

    let accepted = ours_api::task::spawn(async move {
        let (tcp, peer) = listener.accept().await.unwrap();
        let error = server
            .accept(Stream::Tcp(tcp), peer)
            .await
            .err()
            .expect("the path is not this transport's");
        assert!(error.to_string().contains("bad path"), "{error}");
    });
    let tcp = TcpStream::connect(address).await.unwrap();
    let client = Client::new(options("/other", 0, ""), Setup::default());
    let error = client
        .connect(Stream::Tcp(tcp), Request::new(destination(address)))
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("404"), "{error}");
    accepted.await.unwrap();
}

#[tokio::test]
async fn a_silent_peer_hits_the_handshake_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let setup = Setup {
        handshake_timeout: std::time::Duration::from_millis(100),
        ..Setup::default()
    };
    let server = Server::new(options("/ws", 0, ""), setup);

    let accepted = ours_api::task::spawn(async move {
        let (tcp, peer) = listener.accept().await.unwrap();
        let error = server
            .accept(Stream::Tcp(tcp), peer)
            .await
            .err()
            .expect("the peer said nothing");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    });
    let _tcp = TcpStream::connect(address).await.unwrap();
    accepted.await.unwrap();
}

/// What came back until the peer stopped for a moment after as much as `want`, with the `Date`
/// value as `<date>`.
async fn answer(stream: &mut TcpStream, want: &str) -> String {
    // A date is 29 bytes.
    let length = want.len() + 23 * want.matches("<date>").count();
    let mut got = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let wait = std::time::Duration::from_millis(if got.len() < length { 5000 } else { 200 });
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

// Refusals as sing-box answers them: Go's server for a path that is not this transport's, on a
// connection it keeps; gobwas/ws for a request on the path that does not upgrade, on a
// connection it neither reads nor closes.
#[tokio::test]
async fn refusals_answer_as_sing_box_does() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = Arc::new(Server::new(options("/ws", 0, ""), Setup::default()));
    ours_api::task::spawn(async move {
        loop {
            let (tcp, peer) = listener.accept().await.unwrap();
            let server = Arc::clone(&server);
            ours_api::task::spawn(async move {
                server
                    .accept(Stream::Tcp(tcp), peer)
                    .await
                    .err()
                    .expect("refused")
            });
        }
    });
    let not_found = "HTTP/1.1 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\n\r\n";
    let gobwas = |status: &str, what: &str| {
        let body = format!("handshake error: {what}");
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let cases = [
        ("GET / HTTP/1.1\r\nHost: example.com\r\n\r\nGET /x HTTP/1.1\r\nHost: example.com\r\n\r\n".to_owned(), format!("{not_found}{not_found}")),
        ("GET /ws HTTP/1.1\r\nHost: example.com\r\n\r\n".to_owned(), gobwas("400 Bad Request", r#"bad "Upgrade" header"#)),
        ("POST /ws HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n".to_owned(), gobwas("405 Method Not Allowed", "bad HTTP request method")),
        ("hello there\r\n\r\n".to_owned(), "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request<closed>".to_owned()),
    ];
    for (request, want) in cases {
        let mut tcp = TcpStream::connect(address).await.unwrap();
        tcp.write_all(request.as_bytes()).await.unwrap();
        assert_eq!(answer(&mut tcp, &want).await, want, "{request:?}");
    }
}

#[tokio::test]
async fn a_request_without_the_upgrade_headers_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = Server::new(options("/ws", 0, ""), Setup::default());

    let accepted = ours_api::task::spawn(async move {
        let (tcp, peer) = listener.accept().await.unwrap();
        let error = server
            .accept(Stream::Tcp(tcp), peer)
            .await
            .err()
            .expect("a plain GET is not an upgrade");
        assert!(error.to_string().contains("Upgrade"), "{error}");
    });
    let mut tcp = TcpStream::connect(address).await.unwrap();
    tcp.write_all(b"GET /ws HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let mut answer = [0u8; 12];
    let read = tcp.read(&mut answer).await.unwrap();
    assert!(String::from_utf8_lossy(&answer[..read]).starts_with("HTTP/1.1 400"));
    drop(tcp);
    accepted.await.unwrap();
}

#[tokio::test]
async fn a_wrong_accept_key_fails_the_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let wrong = ours_api::task::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tcp.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        tcp.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
        )
        .await
        .unwrap();
    });
    let tcp = TcpStream::connect(address).await.unwrap();
    let client = Client::new(options("/ws", 0, ""), Setup::default());
    let error = client
        .connect(Stream::Tcp(tcp), Request::new(destination(address)))
        .await
        .err()
        .unwrap();
    assert!(
        error.to_string().contains("Sec-WebSocket-Accept"),
        "{error}"
    );
    wrong.await.unwrap();
}

/// The head of the request `client` sends; the peer hangs up without answering.
async fn request_head(client: Client) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peer = ours_api::task::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tcp.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        String::from_utf8(head).unwrap()
    });
    let tcp = TcpStream::connect(address).await.unwrap();
    let _ = client
        .connect(Stream::Tcp(tcp), Request::new(destination(address)))
        .await;
    peer.await.unwrap()
}

// sing-box sets Go's User-Agent when none is configured; a request without one stands out.
#[tokio::test]
async fn the_request_carries_a_user_agent() {
    let head = request_head(Client::new(options("/ws", 0, ""), Setup::default())).await;
    assert!(
        head.contains("\r\nUser-Agent: Go-http-client/1.1\r\n"),
        "{head}"
    );

    let mut configured = options("/ws", 0, "");
    configured
        .headers
        .insert("user-agent".into(), Listable(vec!["Mozilla/5.0".into()]));
    let head = request_head(Client::new(configured.clone(), Setup::default())).await;
    assert!(head.contains("\r\nuser-agent: Mozilla/5.0\r\n"), "{head}");
    assert!(!head.contains("Go-http-client"), "{head}");

    // Under a browser's hello the request says it is that browser, unless configured otherwise.
    let browser = Setup {
        browser: Some("Mozilla/5.0 (X11; Linux x86_64) Chrome/133.0.0.0"),
        ..Setup::default()
    };
    let head = request_head(Client::new(options("/ws", 0, ""), browser.clone())).await;
    assert!(
        head.contains("\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) Chrome/133.0.0.0\r\n"),
        "{head}"
    );
    let head = request_head(Client::new(configured, browser)).await;
    assert!(
        head.contains("\r\nuser-agent: Mozilla/5.0\r\n") && !head.contains("Chrome"),
        "{head}"
    );
}

#[tokio::test]
async fn forwarded_source_only_from_trusted_proxies() {
    use ours_codec::types::{IpPrefix, Prefixable};
    let mut config = Config {
        path: "/ws".into(),
        ..Default::default()
    };
    config.headers.insert(
        "X-Forwarded-For".into(),
        Listable(vec!["6.6.6.6, 203.0.113.9".into()]),
    );
    let client = Client::new(Options::new(&config).unwrap(), Setup::default());
    let cdn = IpPrefix::parse("2400:cb00::/32").unwrap();
    config.trusted_proxies = Listable(vec![Prefixable(cdn)]);
    let server = Arc::new(Server::new(
        Options::new(&config).unwrap(),
        Setup::default(),
    ));
    for (peer, source) in [
        ("[2400:cb00::7]:443", "203.0.113.9:443"),
        ("198.51.100.1:443", "198.51.100.1:443"),
        ("127.0.0.1:443", "127.0.0.1:443"),
    ] {
        let (c, s) = ours_testkit::transport::pair().await;
        let server = Arc::clone(&server);
        let task = ours_api::task::spawn(async move {
            let conn = server.accept(s, peer.parse().unwrap()).await.unwrap();
            assert_eq!(conn.remote.unwrap(), source.parse().unwrap(), "peer {peer}");
        });
        let request = Request::new(destination("127.0.0.1:9".parse().unwrap()));
        client.connect(c, request).await.unwrap();
        task.await.unwrap();
    }
}

/// Each way of a connection goes on after the other ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_connection_carries_on() {
    let client = Client::new(options("/ws", 0, ""), Setup::default());
    let server = Arc::new(Server::new(options("/ws", 0, ""), Setup::default()));
    ours_testkit::transport::half_close("ws", true, async |target| {
        let (c, s) = ours_testkit::transport::pair().await;
        let server = Arc::clone(&server);
        ours_api::task::spawn(async move {
            let connection = server.accept(s, "127.0.0.1:80".parse().unwrap()).await;
            ours_testkit::transport::relay(connection.unwrap().stream, target).await;
        });
        let request = Request::new(destination(target));
        client.connect(c, request).await.unwrap().stream
    })
    .await;
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_is_held_back() {
    let client = Client::new(options("/ws", 0, ""), Setup::default());
    let server = Arc::new(Server::new(options("/ws", 0, ""), Setup::default()));
    ours_testkit::transport::held("ws", async |target| {
        let (c, s) = ours_testkit::transport::pair().await;
        let server = Arc::clone(&server);
        ours_api::task::spawn(async move {
            let connection = server.accept(s, "127.0.0.1:80".parse().unwrap()).await;
            ours_testkit::transport::relay(connection.unwrap().stream, target).await;
        });
        let request = Request::new(destination(target));
        client.connect(c, request).await.unwrap().stream
    })
    .await;
}
