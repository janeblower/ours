//! HTTP/2 and the version choices around it, against a local server the test drives itself: the
//! `h2` crate's server side over the crate's own TLS (so ALPN decides the version), a local TLS
//! server that offers only HTTP/1.1, and a plain TCP listener that speaks the HTTP/1.1 `101`
//! upgrade. Nothing here reaches the network, so the default test run runs it.

use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use h2::RecvStream;
use h2::server::{self, SendResponse};
use http::Response as HttpResponse;
use ours_api::{Destination, Stream};
use ours_codec::types::Listable;
use ours_http::{Client, Dialer, Options, RequestHead, Version};
use ours_mod_tls::CertificateOptions;
use ours_mod_tls::Certificates;
use ours_tls_options::{InboundTLSOptions, OutboundTLSOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CA: &[u8] = include_bytes!("data/ca.pem");
const CERTIFICATE: &[u8] = include_bytes!("data/server.pem");
const KEY: &[u8] = include_bytes!("data/server.key");

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// Plain TCP; the tests use it for both sides of every local server.
struct Direct;

impl Dialer for Direct {
    fn dial(&self, destination: Destination) -> ours_http::BoxFuture<std::io::Result<Stream>> {
        Box::pin(async move {
            let address = match destination {
                Destination::Socket(address) => address,
                Destination::Domain(host, port) => tokio::net::lookup_host((host.as_ref(), port))
                    .await?
                    .next()
                    .ok_or_else(|| std::io::Error::other("no address"))?,
            };
            Ok(Stream::Tcp(TcpStream::connect(address).await?))
        })
    }
}

/// The store that trusts the test CA alone.
fn store() -> ours_tls_options::Tls {
    let options = CertificateOptions {
        store: "none".to_string(),
        certificate: Listable(vec![text(CA)]),
        ..Default::default()
    };
    ours_tls_options::Tls::new(Certificates::new(Some(&options)).unwrap())
}

/// A client of `version` reaching `http://` and `https://` through the direct dialer, trusting
/// the test CA.
fn client(version: Version, fallback: bool) -> Client {
    let tls = OutboundTLSOptions {
        certificate: Listable(vec![text(CA)]),
        ..Default::default()
    };
    let options = Options {
        version,
        disable_version_fallback: fallback,
        tls,
        ..Default::default()
    };
    Client::with_dialer(options, &store(), Arc::new(Direct)).unwrap()
}

/// A TLS server offering `alpn`, secured by the test certificate.
fn tls_acceptor(alpn: &[&str]) -> Arc<ours_mod_tls::Server> {
    let options = InboundTLSOptions {
        certificate: Listable(vec![text(CERTIFICATE)]),
        key: Listable(vec![text(KEY)]),
        alpn: Listable(alpn.iter().map(|protocol| protocol.to_string()).collect()),
        ..Default::default()
    };
    ours_mod_tls::Server::new(&options).unwrap()
}

/// Echoes what the client sends on one HTTP/2 stream, back over the same stream.
async fn echo(mut recv: RecvStream, mut send: h2::SendStream<Bytes>) {
    while let Some(Ok(data)) = recv.data().await {
        let mut at = 0;
        while at < data.len() {
            let mut capacity = 0;
            while capacity == 0 {
                send.reserve_capacity(data.len() - at);
                match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                    Some(Ok(value)) => capacity = value,
                    _ => return,
                }
            }
            let len = capacity.min(data.len() - at);
            if send
                .send_data(Bytes::copy_from_slice(&data[at..at + len]), false)
                .is_err()
            {
                return;
            }
            at += len;
        }
        let _ = recv.flow_control().release_capacity(data.len());
    }
    let _ = send.send_data(Bytes::new(), true);
}

async fn answer(mut send: SendResponse<Bytes>, mut recv: RecvStream, connect: bool) {
    let response = if connect {
        HttpResponse::builder().status(200).body(()).unwrap()
    } else {
        HttpResponse::builder()
            .status(200)
            .header("x-version", "h2")
            .body(())
            .unwrap()
    };
    let Ok(mut stream) = send.send_response(response, false) else {
        return;
    };
    if connect {
        echo(recv, stream).await;
    } else {
        // A POST echoes its body, which is what a DNS-over-HTTPS query does.
        let mut body = Vec::new();
        while let Some(Ok(data)) = recv.data().await {
            body.extend_from_slice(&data);
            let _ = recv.flow_control().release_capacity(data.len());
        }
        let body = if body.is_empty() {
            Bytes::from_static(b"hello over h2")
        } else {
            Bytes::from(body)
        };
        let _ = stream.send_data(body, true);
    }
}

/// Serves HTTP/2 over TLS, echoing `CONNECT` tunnels and answering other requests; the
/// connection count is shared so a test can tell one connection from two.
async fn h2_server(alpn: &[&str]) -> SocketAddr {
    h2_server_counting(alpn).await.1
}

async fn h2_server_counting(alpn: &[&str]) -> (Arc<AtomicUsize>, SocketAddr) {
    h2_server_with(alpn, false, Arc::new(Mutex::new(Vec::new())))
        .await
        .0
}

/// The same, recording each request's method, authority and headers, and advertising extended
/// `CONNECT` when `extended` is set.
async fn h2_server_with(
    alpn: &[&str],
    extended: bool,
    seen: Arc<Mutex<Vec<String>>>,
) -> ((Arc<AtomicUsize>, SocketAddr), Arc<Mutex<Vec<String>>>) {
    let accepted = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepted);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = tls_acceptor(alpn);
    let seen_server = Arc::clone(&seen);
    ours_api::task::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let acceptor = Arc::clone(&acceptor);
            let seen = Arc::clone(&seen_server);
            ours_api::task::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut builder = server::Builder::new();
                if extended {
                    builder.enable_connect_protocol();
                }
                let Ok(mut connection) = builder.handshake::<_, Bytes>(tls).await else {
                    return;
                };
                while let Some(Ok((request, send))) = connection.accept().await {
                    let connect = request.method() == http::Method::CONNECT;
                    let mut line = format!("{} {}", request.method(), request.uri());
                    for (name, value) in request.headers() {
                        line.push_str(&format!(
                            " {name}: {}",
                            String::from_utf8_lossy(value.as_bytes())
                        ));
                    }
                    seen.lock().unwrap().push(line);
                    let body = request.into_body();
                    ours_api::task::spawn(answer(send, body, connect));
                }
            });
        }
    });
    ((accepted, address), seen)
}

/// Waits until no connection to the server of `seen` is left: each one's task holds a share of it,
/// besides the test and the listener.
async fn connections_end(seen: &Arc<Mutex<Vec<String>>>) {
    let ended = async {
        while Arc::strong_count(seen) > 2 {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), ended)
        .await
        .expect("a connection stays open");
}

/// A server that answers a request with GOAWAY HTTP_1_1_REQUIRED does not speak HTTP/2 for it:
/// a client whose version is fixed refuses.
#[tokio::test]
async fn goaway_http_1_1_required_is_a_version_refusal() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tls_acceptor(&["h2"]);
    ours_api::task::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = Arc::clone(&acceptor);
            ours_api::task::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut connection) = server::Builder::new().handshake::<_, Bytes>(tls).await
                else {
                    return;
                };
                if let Some(Ok(_)) = connection.accept().await {
                    connection.abrupt_shutdown(h2::Reason::HTTP_1_1_REQUIRED);
                    while connection.accept().await.is_some() {}
                }
            });
        }
    });
    let request = RequestHead::get(&format!("https://127.0.0.1:{port}/")).unwrap();
    let result = client(Version::Http2, true).send(&request).await;
    assert!(
        matches!(result, Err(ours_http::Error::VersionRefused(_))),
        "{:?}",
        result.err()
    );
}

#[tokio::test]
async fn http2_drops_a_connection_that_sits_idle() {
    let ((accepted, address), seen) =
        h2_server_with(&["h2"], false, Arc::new(Mutex::new(Vec::new()))).await;
    let tls = OutboundTLSOptions {
        certificate: Listable(vec![text(CA)]),
        ..Default::default()
    };
    let http2 = ours_config::options::HTTP2Options {
        idle_timeout: ours_codec::types::Duration(50_000_000),
        ..Default::default()
    };
    let options = Options {
        version: Version::Http2,
        tls,
        http2,
        ..Default::default()
    };
    let client = Client::with_dialer(options, &store(), Arc::new(Direct)).unwrap();
    let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    client
        .send(&request)
        .await
        .unwrap()
        .read_all()
        .await
        .unwrap();
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Past the idle time the connection is closed; a later request opens another.
    connections_end(&seen).await;
    client
        .send(&request)
        .await
        .unwrap()
        .read_all()
        .await
        .unwrap();
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// The idle task and the keep-alive task both wait for the connection to go quiet; one signal
/// must wake both, or the idle close never happens once a keep-alive period is set. The task
/// that loses the race parks forever, so a single round is not enough to catch it: the sequence
/// repeats until the race has had its chances.
#[tokio::test]
async fn keep_alive_does_not_starve_the_idle_close() {
    let ((accepted, address), seen) =
        h2_server_with(&["h2"], false, Arc::new(Mutex::new(Vec::new()))).await;
    let tls = OutboundTLSOptions {
        certificate: Listable(vec![text(CA)]),
        ..Default::default()
    };
    let http2 = ours_config::options::HTTP2Options {
        idle_timeout: ours_codec::types::Duration(50_000_000),
        keep_alive_period: ours_codec::types::Duration(10_000_000),
        ..Default::default()
    };
    let options = Options {
        version: Version::Http2,
        tls,
        http2,
        ..Default::default()
    };
    let client = Client::with_dialer(options, &store(), Arc::new(Direct)).unwrap();
    let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    for round in 0..20 {
        client
            .send(&request)
            .await
            .unwrap()
            .read_all()
            .await
            .unwrap();
        let used = accepted.load(std::sync::atomic::Ordering::SeqCst);
        // Past the idle time — while the keep-alive task is between pings — the idle close must
        // still fire, so the next request opens another connection.
        connections_end(&seen).await;
        client
            .send(&request)
            .await
            .unwrap()
            .read_all()
            .await
            .unwrap();
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            used + 1,
            "round {round}: the connection was reused past its idle time"
        );
    }
}

/// A connection whose server stops answering — the path died without a FIN — is found out by a
/// PING once nothing is read, even while requests keep going out on it, and the next request
/// opens another.
#[tokio::test]
async fn a_silent_connection_is_replaced() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tls_acceptor(&["h2"]);
    let accepted = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepted);
    ours_api::task::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let first = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            let acceptor = Arc::clone(&acceptor);
            ours_api::task::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut connection) = server::Builder::new().handshake::<_, Bytes>(tls).await
                else {
                    return;
                };
                if let Some(Ok((request, send))) = connection.accept().await {
                    ours_api::task::spawn(answer(send, request.into_body(), false));
                }
                if first {
                    // Long enough to send the answer, then never polled again: no pong.
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(100),
                        connection.accept(),
                    )
                    .await;
                    std::future::pending::<()>().await;
                }
                while let Some(Ok((request, send))) = connection.accept().await {
                    ours_api::task::spawn(answer(send, request.into_body(), false));
                }
            });
        }
    });
    let tls = OutboundTLSOptions {
        certificate: Listable(vec![text(CA)]),
        ..Default::default()
    };
    let http2 = ours_config::options::HTTP2Options {
        idle_timeout: ours_codec::types::Duration(100_000_000),
        keep_alive_period: ours_codec::types::Duration(200_000_000),
        ..Default::default()
    };
    let options = Options {
        version: Version::Http2,
        tls,
        http2,
        ..Default::default()
    };
    let client = Client::with_dialer(options, &store(), Arc::new(Direct)).unwrap();
    let request = RequestHead::get(&format!("https://127.0.0.1:{port}/a")).unwrap();
    client
        .send(&request)
        .await
        .unwrap()
        .read_all()
        .await
        .unwrap();
    // Requests more often than the keep-alive period, each given up on, as a resolver does.
    for _ in 0..30 {
        let mut exchange = std::pin::pin!(async { client.send(&request).await?.read_all().await });
        let quick = tokio::time::timeout(std::time::Duration::from_millis(50), &mut exchange).await;
        // The new connection may take longer than that on a busy machine.
        if accepted.load(std::sync::atomic::Ordering::SeqCst) > 1 {
            let answered = match quick {
                Ok(answered) => answered,
                Err(_) => tokio::time::timeout(std::time::Duration::from_secs(10), exchange)
                    .await
                    .expect("the new connection answers"),
            };
            answered.unwrap();
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    panic!("every request went to the silent connection");
}

#[tokio::test]
async fn http2_replaces_a_connection_the_server_closed() {
    let (accepted, address) = h2_server_counting(&["h2"]).await;
    let client = client(Version::Http2, false);
    let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    client
        .send(&request)
        .await
        .unwrap()
        .read_all()
        .await
        .unwrap();
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    client.close_idle();
    // The old connection is closed outright, and the next request opens one of its own.
    client
        .send(&request)
        .await
        .unwrap()
        .read_all()
        .await
        .unwrap();
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn http2_reuses_its_connection() {
    let (accepted, address) = h2_server_counting(&["h2"]).await;
    let client = client(Version::Http2, false);
    for _ in 0..3 {
        let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
        assert_eq!(
            client
                .send(&request)
                .await
                .unwrap()
                .read_all()
                .await
                .unwrap()
                .body,
            b"hello over h2"
        );
    }
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    client.close_idle();
}

/// `max_concurrent_streams` holds every request on a connection, not only the one that
/// opened it.
#[tokio::test]
async fn max_concurrent_streams_holds_requests_on_an_open_connection() {
    let address = h2_server(&["h2"]).await;
    let mut options = Options {
        version: Version::Http2,
        tls: OutboundTLSOptions {
            certificate: Listable(vec![text(CA)]),
            ..Default::default()
        },
        ..Default::default()
    };
    options.http2.max_concurrent_streams = 1;
    let client = Client::with_dialer(options, &store(), Arc::new(Direct)).unwrap();
    let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    let first = client.send(&request).await.unwrap();
    let second =
        tokio::time::timeout(std::time::Duration::from_millis(300), client.send(&request)).await;
    assert!(
        second.is_err(),
        "a request went past max_concurrent_streams"
    );
    drop(first);
    let third = client.send(&request).await.unwrap();
    assert_eq!(third.read_all().await.unwrap().body, b"hello over h2");
    client.close_idle();
}

#[tokio::test]
async fn http2_carries_a_request_and_its_body() {
    let address = h2_server(&["h2"]).await;
    let client = client(Version::Http2, false);
    let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    let response = client.send(&request).await.unwrap();
    assert_eq!(
        (response.status, response.header("x-version")),
        (200, Some("h2"))
    );
    let response = response.read_all().await.unwrap();
    assert_eq!(response.body, b"hello over h2");
}

#[tokio::test]
async fn http2_carries_a_request_body() {
    let address = h2_server(&["h2"]).await;
    let client = client(Version::Http2, false);
    let request = RequestHead::post(
        &format!("https://127.0.0.1:{}/dns-query", address.port()),
        b"\x00\x01query".to_vec(),
    )
    .unwrap();
    let response = client
        .send(&request)
        .await
        .unwrap()
        .read_all()
        .await
        .unwrap();
    assert_eq!(response.body, b"\x00\x01query");
}

/// A TLS server that answers every request as HTTP/1.1 does, and offers only `http/1.1`.
async fn http1_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = tls_acceptor(&["http/1.1"]);
    ours_api::task::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = Arc::clone(&acceptor);
            ours_api::task::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match tls.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => head.push(byte[0]),
                    }
                }
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nx-version: 1.1\r\n\r\nhttp",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    address
}

#[tokio::test]
async fn an_explicit_http2_never_falls_back_silently() {
    let address = http1_server().await;
    let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    let error = match client(Version::Http2, true).send(&request).await {
        Ok(_) => panic!("HTTP/2 was answered by a server that offers only HTTP/1.1"),
        Err(error) => error,
    };
    assert!(!error.message().is_empty());
}

#[tokio::test]
async fn http2_falls_back_to_http1_when_allowed() {
    let address = http1_server().await;
    let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    let response = client(Version::Http2, false).send(&request).await.unwrap();
    assert_eq!(
        (response.status, response.header("x-version")),
        (200, Some("1.1"))
    );
    assert_eq!(response.read_all().await.unwrap().body, b"http");
}

#[tokio::test]
async fn http1_is_never_upgraded_silently() {
    let address = h2_server(&["h2"]).await;
    let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    // The server speaks `h2` alone; a client that asks for HTTP/1.1 offers only that and the
    // handshake finds no protocol both sides accept.
    assert!(client(Version::Http1, false).send(&request).await.is_err());
}

/// A client with the client-level `headers` and `Host` override of an `http_client`, so the
/// versioned writers can be checked against them.
fn configured_client(
    version: Version,
    fallback: bool,
    headers: Vec<(String, Vec<String>)>,
    host: Option<&str>,
) -> Client {
    let tls = OutboundTLSOptions {
        certificate: Listable(vec![text(CA)]),
        ..Default::default()
    };
    let mut map = ours_codec::types::HttpHeader::default();
    for (name, values) in headers {
        map.insert(name, Listable(values));
    }
    if let Some(host) = host {
        map.insert("Host".to_string(), Listable(vec![host.to_string()]));
    }
    let options = Options {
        version,
        disable_version_fallback: fallback,
        tls,
        headers: map,
        ..Default::default()
    };
    Client::with_dialer(options, &store(), Arc::new(Direct)).unwrap()
}

#[tokio::test]
async fn http2_carries_the_client_headers_and_the_host_override() {
    let ((_, address), seen) =
        h2_server_with(&["h2"], false, Arc::new(Mutex::new(Vec::new()))).await;
    let client = configured_client(
        Version::Http2,
        false,
        vec![("Authorization".to_string(), vec!["Bearer t".to_string()])],
        Some("virtual.example"),
    );
    let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    client
        .send(&request)
        .await
        .unwrap()
        .read_all()
        .await
        .unwrap();
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].contains("authorization: Bearer t"), "{seen:?}");
    assert!(seen[0].contains("https://virtual.example/a"), "{seen:?}");
}

/// A body goes out with its length, as servers such as Cloudflare's DoH require of a POST.
#[tokio::test]
async fn http2_post_carries_its_content_length() {
    let ((_, address), seen) =
        h2_server_with(&["h2"], false, Arc::new(Mutex::new(Vec::new()))).await;
    let request = RequestHead::post(
        &format!("https://127.0.0.1:{}/dns-query", address.port()),
        b"query".to_vec(),
    )
    .unwrap();
    let response = client(Version::Http2, true)
        .send(&request)
        .await
        .unwrap()
        .read_all()
        .await
        .unwrap();
    assert_eq!(response.body, b"query");
    let seen = seen.lock().unwrap().clone();
    assert!(seen[0].contains("content-length: 5"), "{seen:?}");
}

/// Repeated request headers keep every value, and a `TE` value h2 refuses is dropped rather than
/// failing the request: both were regressions of the round before.
#[tokio::test]
async fn http2_keeps_repeated_headers_and_drops_a_foreign_te() {
    let ((_, address), seen) =
        h2_server_with(&["h2"], false, Arc::new(Mutex::new(Vec::new()))).await;
    let client = client(Version::Http2, false);
    let mut request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    request.headers = vec![
        ("X-Dup".to_string(), "a".to_string()),
        ("X-Dup".to_string(), "b".to_string()),
        ("TE".to_string(), "gzip".to_string()),
    ];
    client
        .send(&request)
        .await
        .unwrap()
        .read_all()
        .await
        .unwrap();
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].contains("x-dup: a"), "{seen:?}");
    assert!(seen[0].contains("x-dup: b"), "{seen:?}");
    assert!(!seen[0].contains("te:"), "{seen:?}");
}

#[tokio::test]
async fn http2_send_refuses_connect() {
    let address = h2_server(&["h2"]).await;
    let client = client(Version::Http2, false);
    let request = RequestHead::new(
        http::Method::CONNECT,
        ours_http::Url::parse(&format!("https://127.0.0.1:{}/", address.port())).unwrap(),
    );
    let error = match client.send(&request).await {
        Ok(_) => panic!("send accepted a CONNECT"),
        Err(error) => error,
    };
    assert!(error.message().contains("CONNECT"), "{error}");
}

/// A plain TCP server answering HTTP/1.1, for requests that must not be offered TLS.
async fn plain_http1_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            ours_api::task::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => head.push(byte[0]),
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nhttp")
                    .await;
            });
        }
    });
    address
}

#[tokio::test]
async fn send_refuses_connect_over_http1_too() {
    let address = plain_http1_server().await;
    let client = client(Version::Http1, false);
    let request = RequestHead::new(
        http::Method::CONNECT,
        ours_http::Url::parse(&format!("http://127.0.0.1:{}/", address.port())).unwrap(),
    );
    let error = match client.send(&request).await {
        Ok(_) => panic!("send accepted a CONNECT"),
        Err(error) => error,
    };
    assert!(error.message().contains("CONNECT"), "{error}");
}

#[tokio::test]
async fn a_plain_http_url_is_http1_even_for_a_fixed_http2_client() {
    let address = plain_http1_server().await;
    let request = RequestHead::get(&format!("http://127.0.0.1:{}/a", address.port())).unwrap();
    let response = client(Version::Http2, true).send(&request).await.unwrap();
    assert_eq!(response.read_all().await.unwrap().body, b"http");
}

#[tokio::test]
async fn a_response_is_read_up_to_the_limit_of_its_client() {
    let address = h2_server(&["h2"]).await;
    let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    for (max_body_size, taken) in [(13, true), (12, false)] {
        let options = Options {
            version: Version::Http2,
            max_body_size,
            tls: OutboundTLSOptions {
                certificate: Listable(vec![text(CA)]),
                ..Default::default()
            },
            ..Default::default()
        };
        let client = Client::with_dialer(options, &store(), Arc::new(Direct)).unwrap();
        let read = client.send(&request).await.unwrap().read_all().await;
        match taken {
            true => assert_eq!(read.unwrap().body, b"hello over h2"),
            false => assert_eq!(
                read.err().unwrap().to_string(),
                "response body exceeds the 12-byte limit"
            ),
        }
    }
}

#[tokio::test]
async fn a_body_taken_as_a_stream_keeps_its_connection_past_the_idle_time() {
    let (_, address) = h2_server_counting(&["h2"]).await;
    let tls = OutboundTLSOptions {
        certificate: Listable(vec![text(CA)]),
        ..Default::default()
    };
    let http2 = ours_config::options::HTTP2Options {
        idle_timeout: ours_codec::types::Duration(50_000_000),
        ..Default::default()
    };
    let options = Options {
        version: Version::Http2,
        tls,
        http2,
        ..Default::default()
    };
    let client = Client::with_dialer(options, &store(), Arc::new(Direct)).unwrap();
    let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    let response = client.send(&request).await.unwrap();
    let mut body = response.into_body();
    // Held past the idle time with the stream guard in the body, then read.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let mut body_bytes = Vec::new();
    body.read_to_end(&mut body_bytes).await.unwrap();
    assert_eq!(body_bytes, b"hello over h2");
}

#[tokio::test]
async fn concurrent_first_requests_share_one_connection() {
    let (accepted, address) = h2_server_counting(&["h2"]).await;
    let client = Arc::new(client(Version::Http2, false));
    let url = format!("https://127.0.0.1:{}/a", address.port());
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let client = Arc::clone(&client);
        let url = url.clone();
        tasks.push(ours_api::task::spawn(async move {
            let request = RequestHead::get(&url).unwrap();
            client
                .send(&request)
                .await
                .unwrap()
                .read_all()
                .await
                .unwrap()
                .body
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), b"hello over h2");
    }
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http2_carries_a_body_larger_than_the_window() {
    let address = h2_server(&["h2"]).await;
    let client = client(Version::Http2, false);
    // More than the 65535-byte initial stream window: the writer must wait for capacity.
    let body = vec![7u8; 1 << 20];
    let request = RequestHead::post(
        &format!("https://127.0.0.1:{}/dns-query", address.port()),
        body.clone(),
    )
    .unwrap();
    let response = client
        .send(&request)
        .await
        .unwrap()
        .read_all()
        .await
        .unwrap();
    assert_eq!(response.body.len(), body.len());
    assert!(response.body.iter().all(|&byte| byte == 7));
}

#[tokio::test]
async fn close_idle_lets_a_streaming_body_finish() {
    let (_, address) = h2_server_counting(&["h2"]).await;
    let client = client(Version::Http2, false);
    let request = RequestHead::get(&format!("https://127.0.0.1:{}/a", address.port())).unwrap();
    let response = client.send(&request).await.unwrap();
    let mut body = response.into_body();
    // A reload retires the connection: the stream already open still reads to its end.
    client.close_idle();
    let mut bytes = Vec::new();
    body.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, b"hello over h2");
}
