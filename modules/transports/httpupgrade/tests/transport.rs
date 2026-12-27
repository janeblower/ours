use ours_mod_transport_httpupgrade::Config;
use ours_mod_transport_httpupgrade::{Client, Options, Server};
use ours_testkit::transport::{echo, exchange, pair};

use ours_api::{Destination, Stream};
use ours_transport_api::{ClientTransport, Request, ServerTransport, Setup};
use std::sync::Arc;
use std::{io, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn request() -> Request {
    Request::new(Destination::Socket("127.0.0.1:9999".parse().unwrap()))
}

#[tokio::test]
async fn tunnel_early_bulk_and_half_close() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let o = Options::new(&Config {
            path: "/test".into(),
            host: "cdn.test".into(),
            ..Default::default()
        })
        .unwrap();
        let client = Client::new(o.clone(), Setup::default());
        let server = Server::new(o, Setup::default());
        let (c, s) = pair().await;
        let task = ours_api::task::spawn(async move {
            echo(
                server
                    .accept(s, "127.0.0.1:80".parse().unwrap())
                    .await
                    .unwrap()
                    .stream,
            )
            .await
        });
        let conn = client
            .connect(c, request().with_early(b"early".to_vec()))
            .await
            .unwrap();
        exchange(conn.stream, b"early").await;
        task.await.unwrap();
    })
    .await
    .unwrap();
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
    let mut out = String::new();
    for (n, part) in text.split("Date: ").enumerate() {
        if n > 0 {
            out.push_str("Date: <date>");
            assert_eq!(part.find(" GMT\r\n"), Some(25), "{text:?}");
            out.push_str(&part[29..]);
        } else {
            out.push_str(part);
        }
    }
    out
}

// A refused request is answered as sing-box's Go server answers it, on a connection it keeps.
#[tokio::test]
async fn refusals_answer_as_go_does() {
    const NOT_FOUND: &str = "HTTP/1.1 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\n\r\n";
    let options = Options::new(&Config {
        path: "/test".into(),
        host: "cdn.test".into(),
        ..Default::default()
    })
    .unwrap();
    let server = std::sync::Arc::new(Server::new(options, Setup::default()));
    let cases: [(&[u8], String); 8] = [
        (b"GET / HTTP/1.1\r\nHost: cdn.test\r\n\r\nPOST /test HTTP/1.1\r\nHost: cdn.test\r\nContent-Length: 5\r\n\r\nhello", format!("{NOT_FOUND}{NOT_FOUND}")),
        (b"GET /test HTTP/1.1\r\nHost: other.test\r\n\r\n", "HTTP/1.1 400 Bad Request\r\nDate: <date>\r\nContent-Length: 0\r\n\r\n".into()),
        (b"GET / HTTP/1.1\r\nHost: cdn.test\r\nConnection: close\r\n\r\n", "HTTP/1.1 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\nConnection: close\r\n\r\n<closed>".into()),
        (b"GET / HTTP/1.0\r\nHost: cdn.test\r\n\r\n", "HTTP/1.0 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\n\r\n<closed>".into()),
        (b"hello there\r\n\r\n", "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request<closed>".into()),
        (b"GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 400 Bad Request: missing required Host header\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request: missing required Host header<closed>".into()),
        (b"GET /test HTTP/1.1\r\nHost: cdn.test\r\nHost: cdn.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request<closed>".into()),
        (b"GET /test HTTP/1.1\r\nHost: cdn test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", "HTTP/1.1 400 Bad Request: malformed Host header\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request: malformed Host header<closed>".into()),
    ];
    for (request, want) in cases {
        let (mut client, stream) = pair().await;
        let server = Arc::clone(&server);
        let task = ours_api::task::spawn(async move {
            server
                .accept(stream, "127.0.0.1:80".parse().unwrap())
                .await
                .map(|_| ())
        });
        client.write_all(request).await.unwrap();
        assert_eq!(
            answer(&mut client, &want).await,
            want,
            "{:?}",
            String::from_utf8_lossy(request)
        );
        drop(client);
        assert!(task.await.unwrap().is_err());
    }
}

// The connection a refusal kept takes an upgrade, as Go's server would serve the next request.
#[tokio::test]
async fn a_kept_connection_upgrades_later() {
    let options = Options::new(&Config {
        path: "/test".into(),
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
    client.write_all(b"GET / HTTP/1.1\r\nHost: cdn\r\n\r\nGET /test HTTP/1.1\r\nHost: cdn\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\nearly").await.unwrap();
    let want = "HTTP/1.1 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nDate: <date>\r\n\r\n";
    assert_eq!(answer(&mut client, want).await, want);
    let mut early = [0; 5];
    task.await
        .unwrap()
        .stream
        .read_exact(&mut early)
        .await
        .unwrap();
    assert_eq!(&early, b"early");
}
#[tokio::test]
async fn xray_websocket_key_receives_accept_header() {
    let options = Options::new(&Config {
        path: "/test".into(),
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
    client.write_all(b"GET /test HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        response.push(client.read_u8().await.unwrap());
    }
    let response = std::str::from_utf8(&response).unwrap();
    assert!(response.starts_with("HTTP/1.1 101"));
    assert!(response.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    task.await.unwrap();
}
#[tokio::test]
async fn timeout_and_coalesced_response() {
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
        io::ErrorKind::TimedOut
    );
    let (c, mut s) = pair().await;
    let task = ours_api::task::spawn(async move {
        let (_, stream) = ours_proto::http1::read_head(s).await.unwrap();
        s = stream;
        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\ncoalesced").await.unwrap();
    });
    let mut conn = Client::new(o, Setup::default())
        .connect(c, request())
        .await
        .unwrap();
    let mut got = Vec::new();
    conn.stream.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"coalesced");
    task.await.unwrap();
}

#[tokio::test]
async fn escaped_path_and_forwarded_source() {
    let mut config = Config {
        path: "/space here?literal%CE".into(),
        ..Default::default()
    };
    config.headers.insert(
        "X-Forwarded-For".into(),
        ours_codec::types::Listable(vec!["garbage, ::ffff:192.0.2.8".into()]),
    );
    let o = Options::new(&config).unwrap();
    let server = Server::new(o.clone(), Setup::default());
    let client = Client::new(o, Setup::default());
    let (c, s) = pair().await;
    let task = ours_api::task::spawn(async move {
        let conn = server
            .accept(s, "127.0.0.1:80".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(conn.remote.unwrap(), "192.0.2.8:80".parse().unwrap());
    });
    client.connect(c, request()).await.unwrap();
    task.await.unwrap();
}

#[test]
fn malformed_options_fail_at_construction() {
    for host in [
        "a\r\nInjected: yes",
        "a b",
        "пример.рф",
        "a@b",
        "a/b",
        "a\"b",
    ] {
        assert!(
            Options::new(&Config {
                host: host.into(),
                ..Default::default()
            })
            .is_err(),
            "{host:?}"
        );
    }
    for host in [
        "",
        "example.com:443",
        "[fe80::1%25eth0]:80",
        "xn--e1afmkfd.xn--p1ai",
    ] {
        assert!(
            Options::new(&Config {
                host: host.into(),
                ..Default::default()
            })
            .is_ok(),
            "{host:?}"
        );
    }
}

async fn request_head(client: Client) -> String {
    let (c, mut s) = pair().await;
    let peer = ours_api::task::spawn(async move {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        String::from_utf8(head).unwrap()
    });
    let _ = client.connect(c, request()).await;
    peer.await.unwrap()
}

// sing-box writes the request with Go's `Request.Write`: `User-Agent` right after `Host`.
#[tokio::test]
async fn the_request_carries_a_user_agent() {
    let o = Options::new(&Config::default()).unwrap();
    let head = request_head(Client::new(o.clone(), Setup::default())).await;
    assert!(
        head.starts_with(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:9999\r\nUser-Agent: Go-http-client/1.1\r\n"
        ),
        "{head}"
    );

    let mut config = Config::default();
    config.headers.insert(
        "User-Agent".into(),
        ours_codec::types::Listable(vec!["Mozilla/5.0".into()]),
    );
    let head = request_head(Client::new(
        Options::new(&config).unwrap(),
        Setup::default(),
    ))
    .await;
    assert!(head.contains("\r\nUser-Agent: Mozilla/5.0\r\n"), "{head}");
    assert_eq!(head.matches("Mozilla/5.0").count(), 1, "{head}");
    assert!(!head.contains("Go-http-client"), "{head}");

    // Under a browser's hello the request says it is that browser, unless configured otherwise.
    let browser = Setup {
        browser: Some("Mozilla/5.0 (X11; Linux x86_64) Chrome/133.0.0.0"),
        ..Setup::default()
    };
    let head = request_head(Client::new(o, browser.clone())).await;
    assert!(head.contains("\r\nHost: 127.0.0.1:9999\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) Chrome/133.0.0.0\r\n"), "{head}");
    let head = request_head(Client::new(Options::new(&config).unwrap(), browser)).await;
    assert!(
        head.contains("\r\nUser-Agent: Mozilla/5.0\r\n") && !head.contains("Chrome"),
        "{head}"
    );
}

#[tokio::test]
async fn forwarded_source_only_from_trusted_proxies() {
    let mut config = Config {
        path: "/x".into(),
        ..Default::default()
    };
    config.headers.insert(
        "X-Forwarded-For".into(),
        ours_codec::types::Listable(vec!["6.6.6.6, 203.0.113.9".into()]),
    );
    let client = Client::new(Options::new(&config).unwrap(), Setup::default());
    let cdn = ours_codec::types::IpPrefix::parse("173.245.48.0/20").unwrap();
    config.trusted_proxies = ours_codec::types::Listable(vec![ours_codec::types::Prefixable(cdn)]);
    let server = Arc::new(Server::new(
        Options::new(&config).unwrap(),
        Setup::default(),
    ));
    for (peer, source) in [
        ("173.245.49.1:443", "203.0.113.9:443"),
        ("198.51.100.1:443", "198.51.100.1:443"),
        ("127.0.0.1:443", "127.0.0.1:443"),
    ] {
        let (c, s) = pair().await;
        let server = Arc::clone(&server);
        let task = ours_api::task::spawn(async move {
            let conn = server.accept(s, peer.parse().unwrap()).await.unwrap();
            assert_eq!(conn.remote.unwrap(), source.parse().unwrap(), "peer {peer}");
        });
        client.connect(c, request()).await.unwrap();
        task.await.unwrap();
    }
}

/// Each way of a tunnel goes on after the other ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_tunnel_carries_on() {
    let options = Options::new(&Config {
        path: "/test".into(),
        host: "cdn.test".into(),
        ..Default::default()
    })
    .unwrap();
    let client = Client::new(options.clone(), Setup::default());
    let server = Arc::new(Server::new(options, Setup::default()));
    ours_testkit::transport::half_close("httpupgrade", true, async |target| {
        let (c, s) = pair().await;
        let server = Arc::clone(&server);
        ours_api::task::spawn(async move {
            let connection = server.accept(s, "127.0.0.1:80".parse().unwrap()).await;
            ours_testkit::transport::relay(connection.unwrap().stream, target).await;
        });
        client.connect(c, request()).await.unwrap().stream
    })
    .await;
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_is_held_back_by_the_tunnel() {
    let options = Options::new(&Config {
        path: "/test".into(),
        host: "cdn.test".into(),
        ..Default::default()
    })
    .unwrap();
    let client = Client::new(options.clone(), Setup::default());
    let server = Arc::new(Server::new(options, Setup::default()));
    ours_testkit::transport::held("httpupgrade", async |target| {
        let (c, s) = pair().await;
        let server = Arc::clone(&server);
        ours_api::task::spawn(async move {
            let connection = server.accept(s, "127.0.0.1:80".parse().unwrap()).await;
            ours_testkit::transport::relay(connection.unwrap().stream, target).await;
        });
        client.connect(c, request()).await.unwrap().stream
    })
    .await;
}
