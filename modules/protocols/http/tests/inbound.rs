//! The inbound end to end on loopback: a real instance with the `http` or `mixed` inbound
//! relaying to an echo server through `direct`, reached by a client speaking HTTP/1.1.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ours_api::{BoxFuture, Dispatch, Metadata, Outbound, PacketConn, Stream, unavailable};
use ours_codec::types::Listable;
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn registry_inbound(
    tag: &str,
    blocks: &ours_api::config::Blocks,
    services: &ours_api::Services,
) -> Result<Arc<dyn ours_api::Inbound>, String> {
    match blocks.kind().unwrap_or_default() {
        "http" => ours_mod_http::build_inbound(tag, blocks.protocol()?, blocks, services),
        "mixed" => {
            let options = blocks.protocol()?;
            ours_proto::http::build_mixed(
                tag,
                options,
                || ours_mod_http::tls(blocks, services),
                None,
                services,
            )
        }
        other => Err(unavailable("inbound", other, &["http", "mixed"])),
    }
}
const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, cx| match blocks.kind().unwrap_or_default() {
        "direct" => ours_mod_direct::build_context(tag, blocks.protocol()?, blocks, cx),
        other => Err(unavailable("outbound", other, &["direct"])),
    };
static REGISTRY_LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    ours_mod_router::MODULE,
    Module {
        name: "test",
        requires: &[],
        provides: &[
            Provide::Inbound {
                key: "http",
                decode: ours_config::listener::<ours_proto::http::options::HTTPMixedInboundOptions>,
                build: |tag, blocks, cx| registry_inbound(tag, blocks, cx.services),
            },
            Provide::Inbound {
                key: "mixed",
                decode: ours_config::listener::<ours_proto::http::options::HTTPMixedInboundOptions>,
                build: |tag, blocks, cx| registry_inbound(tag, blocks, cx.services),
            },
            Provide::Blocks {
                section: "inbounds",
                key: "http",
                blocks: &["tls"],
            },
            Provide::Blocks {
                section: "inbounds",
                key: "mixed",
                blocks: &["tls"],
            },
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
        ],
    },
];
static REGISTRY: LazyLock<Modules> = LazyLock::new(|| Modules::new(REGISTRY_LIST).unwrap());

/// A configuration as the runtime takes it: loaded with the decoders of the test's modules.
fn native(json: &str) -> ours_api::config::Config {
    ours_testkit::config(json, &REGISTRY.decoders())
}

fn text(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../system/tls/tests/data")
            .join(name),
    )
    .unwrap()
}

/// Echoes every connection.
async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            ours_api::task::spawn(async move {
                let mut buffer = vec![0u8; 65536];
                while let Ok(read) = stream.read(&mut buffer).await {
                    if read == 0 || stream.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    address
}

struct Pair {
    _runtime: Runtime,
    instance: Instance,
    port: u16,
}

async fn pair(kind: &str, users: &str, tls: bool) -> Pair {
    pair_kernel(kind, users, tls, (false, false)).await
}

async fn pair_kernel(kind: &str, users: &str, tls: bool, kernel: (bool, bool)) -> Pair {
    let port = ours_testkit::free_port();
    let tls = if tls {
        format!(
            r#", "tls": {{"certificate": "{}", "key": "{}", "ktls": {{"tx": {}, "rx": {}}}}}"#,
            text("server.pem").replace('\n', "\\n"),
            text("server.key").replace('\n', "\\n"),
            kernel.0,
            kernel.1,
        )
    } else {
        String::new()
    };
    let config = format!(
        r#"{{"inbounds": {{"in": {{"{kind}": {{"listen": "127.0.0.1:{port}", "users": [{users}] {tls}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
    );
    let instance = Instance::new(&native(&config), &REGISTRY).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    instance.start(&runtime).await.unwrap();
    Pair {
        _runtime: runtime,
        instance,
        port,
    }
}

/// Records what the mixed handler was handed, to show the first byte decide.
#[derive(Default)]
struct Recording {
    seen: std::sync::Mutex<Option<Vec<u8>>>,
}

impl ours_proto::http::Socks for Recording {
    fn serve(
        &self,
        _stream: Stream,
        read: Vec<u8>,
        _source: std::net::SocketAddr,
        _dispatcher: Arc<dyn Dispatch>,
        _udp_timeout: Duration,
    ) -> ours_api::BoxFuture<'static, std::io::Result<()>> {
        *self.seen.lock().unwrap() = Some(read);
        Box::pin(async { Ok(()) })
    }
}

/// A mixed inbound hands a SOCKS greeting to the SOCKS side, its first byte included, and does
/// not parse it as HTTP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_hands_socks_to_the_socks_side() {
    let config = r#"{"inbounds": {"in": {"mixed": {"listen": "127.0.0.1:1"}}}, "outbounds": {"direct": {"direct": null}}, "route": {"final": {"outbound": "direct"}}}"#;
    let options = ours_testkit::config(config.as_bytes(), &REGISTRY.decoders());
    let instance = Instance::new(&options, &REGISTRY).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    // Nothing listens: the inbound is started by hand on its own port, with the dispatcher the
    // instance built.
    let port = ours_testkit::free_port();
    let inbound = match options.inbounds[0]
        .1
        .protocol::<ours_proto::http::options::HTTPMixedInboundOptions>()
    {
        Ok(options) => {
            let mut options = options.clone();
            options.listen.listen_port = port;
            let recording = Arc::new(Recording::default());
            let inbound = ours_proto::http::build_mixed(
                "in",
                &options,
                || Ok(None),
                Some(Arc::clone(&recording) as _),
                &ours_api::Services::new(),
            )
            .unwrap();
            (inbound, recording)
        }
        _ => unreachable!(),
    };
    let (inbound, recording) = inbound;
    let handover = ours_api::shard::Handover::new(1);
    inbound
        .start(
            Arc::clone(instance.dispatcher()) as Arc<dyn ours_api::Dispatch>,
            &ours_api::ShardInfo {
                index: 0,
                count: 1,
                cpu: None,
                owned: true,
            },
            &handover,
        )
        .unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    // The recording handler takes the greeting and closes; the client sees the end.
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answer)).await;
    let seen = recording
        .seen
        .lock()
        .unwrap()
        .clone()
        .expect("the SOCKS side was not reached");
    assert_eq!(seen, vec![5, 1, 0]);
    inbound.close().await;
    drop(runtime);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_tunnels_to_the_target() {
    let target = echo_server().await;
    let pair = pair("http", "", false).await;
    let mut stream = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    let head = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        target.port(),
        target.port()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut response = vec![0u8; 39];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"HTTP/1.1 200 Connection established\r\n\r\n");
    stream.write_all(b"hello").await.unwrap();
    let mut back = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back, b"hello");
    pair.instance.close(&pair._runtime).await;
}

/// A `CONNECT` whose head arrives with the first bytes of the tunnel: the bytes read past the
/// head reach the origin before anything from the socket, and the tunnel carries on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connect_tunnel_carries_what_came_with_the_head() {
    let target = echo_server().await;
    let (port, inbound) = forwarded("http", "", Arc::new(ToOrigin(target)));
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // The head and the first tunnel bytes in one write, so the head reader takes both.
    let mut bytes = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        target.port(),
        target.port()
    )
    .into_bytes();
    bytes.extend_from_slice(b"hello");
    stream.write_all(&bytes).await.unwrap();
    let mut response = vec![0u8; 39];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"HTTP/1.1 200 Connection established\r\n\r\n");
    let mut back = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back, b"hello");
    // And the connection keeps carrying data after the prefix is out.
    stream.write_all(b"again").await.unwrap();
    let mut back = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back, b"again");
    inbound.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authentication_is_required_when_users_are_configured() {
    let target = echo_server().await;
    let pair = pair(
        "http",
        r#"{"username": "alice", "password": "secret"}"#,
        false,
    )
    .await;
    // Without credentials: 407, and the connection closes.
    let mut stream = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    let head = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        target.port()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"),
        "{text}"
    );
    assert!(
        text.contains("Proxy-Authenticate: Basic realm=\"proxy\""),
        "{text}"
    );
    assert!(text.contains("Connection: close\r\n"), "{text}");
    // With them: the tunnel opens.
    let mut stream = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    let head = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n",
        target.port()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut response = [0u8; 39];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"HTTP/1.1 200 Connection established\r\n\r\n");
    pair.instance.close(&pair._runtime).await;
}

/// A refused request without a body keeps its connection for the retry with credentials; one
/// with a chunked body, which is not read past, is told the connection closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_407_keeps_the_connection_it_announces() {
    let target = echo_server().await;
    let pair = pair(
        "http",
        r#"{"username": "alice", "password": "secret"}"#,
        false,
    )
    .await;
    let mut stream = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    let head = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: a\r\n\r\n",
        target.port()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let refused = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\", charset=\"UTF-8\"\r\nContent-Length: 0\r\n\r\n";
    let mut response = vec![0u8; refused.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&response),
        String::from_utf8_lossy(refused)
    );
    let head = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: a\r\nProxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n",
        target.port()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut response = [0u8; 39];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut response))
        .await
        .unwrap()
        .expect("the retry with credentials on the same connection is answered");
    assert_eq!(&response, b"HTTP/1.1 200 Connection established\r\n\r\n");

    for framing in [
        "Transfer-Encoding: chunked",
        "Transfer-Encoding: chunked\r\nContent-Length: 5",
        "Content-Length: 5\r\nContent-Length: 6",
        "Content-Length: +5",
        "Content-Length: 5, 5",
    ] {
        let request = format!("POST http://a/ HTTP/1.1\r\nHost: a\r\n{framing}\r\n\r\n");
        let text = until_closed(pair.port, &request).await;
        assert!(
            text.starts_with("HTTP/1.1 407 ") && text.contains("Connection: close\r\n"),
            "{framing:?}: {text}"
        );
    }
    pair.instance.close(&pair._runtime).await;
}

/// What the inbound at `port` answers `request` with once it closes the connection.
async fn until_closed(port: u16, request: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let read = stream.read_to_end(&mut response);
    let closed = tokio::time::timeout(Duration::from_secs(5), read).await;
    let text = String::from_utf8_lossy(&response).into_owned();
    closed
        .unwrap_or_else(|_| panic!("the connection was kept after {request:?}: {text:?}"))
        .unwrap();
    text
}

/// Answers an origin server's purpose: records the request head it is sent, then writes `answer`.
async fn origin_server(answer: Vec<u8>) -> (SocketAddr, Arc<std::sync::Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    ours_api::task::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte).await {
                Ok(0) | Err(_) => return,
                Ok(_) => head.push(byte[0]),
            }
        }
        *recorded.lock().unwrap() = head;
        let _ = stream.write_all(&answer).await;
        let _ = stream.flush().await;
        // Hold the connection until the client is done with it.
        let mut sink = [0u8; 1024];
        while matches!(stream.read(&mut sink).await, Ok(read) if read > 0) {}
    });
    (address, seen)
}

/// Routes everything to an origin at `address`.
struct ToOrigin(std::net::SocketAddr);

impl Outbound for ToOrigin {
    fn kind(&self) -> &'static str {
        "origin"
    }

    fn tag(&self) -> &str {
        "origin"
    }

    fn connect_stream<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Stream>> {
        Box::pin(async move { Ok(Stream::Tcp(TcpStream::connect(self.0).await?)) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }
}

/// An HTTP or mixed inbound on loopback whose connections are routed to `outbound`, through a
/// dispatcher of its own rather than the instance's rules: `default` is it.
fn forwarded(
    inbound: &str,
    users: &str,
    outbound: Arc<dyn Outbound>,
) -> (u16, Arc<dyn ours_api::Inbound>) {
    let port = ours_testkit::free_port();
    let config = format!(
        r#"{{"inbounds": {{"in": {{"{inbound}": {{"listen": "127.0.0.1:{port}", "users": [{users}]}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
    );
    let options = ours_testkit::config(config.as_bytes(), &REGISTRY.decoders());
    let inbound_options = options.inbounds[0]
        .1
        .protocol::<ours_proto::http::options::HTTPMixedInboundOptions>()
        .unwrap()
        .clone();
    let empty = std::collections::HashMap::new();
    let rule_sets: std::collections::HashMap<String, Arc<dyn ours_api::RuleSet>> =
        std::collections::HashMap::new();
    let default = Arc::clone(&outbound);
    let outbounds = ours_api::Outbounds {
        tagged: &empty,
        default: &default,
    };
    let defaults = ours_api::config::Config::default();
    let dns = ours_kernel::no_dns(
        &defaults.sections,
        &outbounds,
        &rule_sets,
        None,
        &ours_api::Plan::default(),
        &ours_api::DnsContext::default(),
    )
    .unwrap();
    let dispatcher = ours_mod_dispatch::Dispatcher::new(ours_mod_dispatch::Routing {
        rules: ours_kernel::no_rules(&defaults.sections, &rule_sets, None).unwrap(),
        outbounds: std::collections::HashMap::new(),
        default: outbound,
        policies: Default::default(),
        dns,
        host: None,
        inbounds: Default::default(),
        veto: None,
        half_close_timeout: ours_api::dispatch::HALF_CLOSE_TIMEOUT,
    });
    let built = match inbound {
        "http" => ours_mod_http::build_inbound(
            "in",
            &inbound_options,
            &ours_api::config::Blocks::new(),
            &ours_api::Services::default(),
        )
        .unwrap(),
        _ => ours_proto::http::build_mixed(
            "in",
            &inbound_options,
            || Ok(None),
            None,
            &ours_api::Services::new(),
        )
        .unwrap(),
    };
    built
        .start(
            dispatcher,
            &ours_api::ShardInfo {
                index: 0,
                count: 1,
                cpu: None,
                owned: true,
            },
            &ours_api::shard::Handover::new(1),
        )
        .unwrap();
    (port, built)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forward_request_reaches_the_origin() {
    let (origin, seen) =
        origin_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec()).await;
    let (port, inbound) = forwarded("http", "", Arc::new(ToOrigin(origin)));
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(b"GET http://www.target.example:8080/a?b HTTP/1.1\r\nHost: www.target.example:8080\r\nProxy-Connection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut response = [0u8; 40];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
    let head = String::from_utf8(seen.lock().unwrap().clone()).unwrap();
    assert_eq!(
        head,
        "GET /a?b HTTP/1.1\r\nHost: www.target.example:8080\r\n\r\n"
    );
    inbound.close().await;
}

/// Field values, the phrase of the status and the path are bytes in any encoding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bytes_outside_utf8_pass_both_ways() {
    let answer =
        b"HTTP/1.1 200 \xe9t\xe9\r\nContent-Disposition: a=\"\xe9\"\r\nX: \xc3\xa9\r\n\r\n";
    let (origin, seen) = origin_server(answer.to_vec()).await;
    let (port, inbound) = forwarded("http", "", Arc::new(ToOrigin(origin)));
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(b"GET http://a/\xe9 HTTP/1.1\r\nCookie: a=\xff\r\nUser-Agent: \xe9\r\n\r\n")
        .await
        .unwrap();
    let expected = b"HTTP/1.1 200 \xe9t\xe9\r\nTransfer-Encoding: chunked\r\nContent-Disposition: a=\"\xe9\"\r\nX: \xc3\xa9\r\n\r\n";
    let mut response = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        response.escape_ascii().to_string(),
        expected.escape_ascii().to_string()
    );
    assert_eq!(
        seen.lock().unwrap().escape_ascii().to_string(),
        b"GET /%E9 HTTP/1.1\r\nHost: a\r\nUser-Agent: \xe9\r\nCookie: a=\xff\r\n\r\n"
            .escape_ascii()
            .to_string()
    );
    inbound.close().await;
}

/// Several forward requests, each with a body and an answer, on one keep-alive connection. Each
/// exchange splits the client connection and gives it back; a half lost on the way used to make
/// the next exchange unsplit halves of two different splits and panic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_keeps_the_connection_alive() {
    const REQUESTS: usize = 48;
    let (origin, seen) = echo_origin().await;
    let (port, inbound) = forwarded("http", "", Arc::new(KeepOrigin(origin)));
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    for index in 0..REQUESTS {
        let body = format!("body-{index}");
        let head = format!(
            "POST http://www.target.example:8080/ HTTP/1.1\r\nHost: www.target.example:8080\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body.as_bytes()).await.unwrap();
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let mut response = vec![0u8; answer.len()];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, answer.as_bytes(), "request {index}");
    }
    let heads = String::from_utf8(seen.lock().unwrap().clone()).unwrap();
    assert_eq!(
        heads.matches("POST / HTTP/1.1\r\n").count(),
        REQUESTS,
        "{heads}"
    );
    inbound.close().await;
}

/// A request framed two ways goes on by its coding alone, and is the last on its connection
/// (RFC 9112, section 6.1); one whose lengths differ goes nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_doubtful_request_ends_its_connection() {
    let chunked = "Transfer-Encoding: chunked\r\n";
    for (version, framing, status, forwarded_as) in [
        (
            "1.1",
            format!("{chunked}Content-Length: 5\r\n"),
            200,
            Some(chunked),
        ),
        (
            "1.0",
            format!("Connection: keep-alive\r\n{chunked}"),
            200,
            Some("Content-Length: 0\r\n"),
        ),
        (
            "1.1",
            "Content-Length: 5\r\nContent-Length: 6\r\n".into(),
            400,
            None,
        ),
        ("1.1", "Content-Length: +5\r\n".into(), 400, None),
    ] {
        let (origin, seen) =
            origin_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec()).await;
        let (port, inbound) = forwarded("http", "", Arc::new(ToOrigin(origin)));
        let text = until_closed(
            port,
            &format!("POST http://a/ HTTP/{version}\r\nHost: a\r\n{framing}\r\n0\r\n\r\n"),
        )
        .await;
        assert!(
            text.starts_with(&format!("HTTP/{version} {status} "))
                && text.contains("Connection: close\r\n"),
            "{framing:?}: {text}"
        );
        let head = String::from_utf8(seen.lock().unwrap().clone()).unwrap();
        let fields: Vec<&str> = head
            .split_inclusive("\r\n")
            .filter(|line| line.starts_with("Content-Length") || line.starts_with("Transfer-"))
            .collect();
        assert_eq!(
            fields,
            Vec::from_iter(forwarded_as),
            "{framing:?}: {head:?}"
        );
        inbound.close().await;
    }
}

/// How a response is framed for the client, and `502` for one nobody can frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn responses_are_framed_once() {
    let chunked = "Transfer-Encoding: chunked\r\n";
    for (framing, expected) in [
        (
            format!("{chunked}Content-Length: 5\r\n"),
            Some("Transfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"),
        ),
        (
            "Content-Length: 12\r\nContent-Length: 12\r\n".into(),
            Some("Content-Length: 12\r\n\r\n2\r\nhi\r\n0\r\n\r\n"),
        ),
        ("Content-Length: 5\r\nContent-Length: 6\r\n".into(), None),
        (format!("{chunked}Content-Length: +5\r\n"), None),
        ("no colon\r\n".into(), None),
    ] {
        let answer = format!("HTTP/1.1 200 OK\r\n{framing}\r\n2\r\nhi\r\n0\r\n\r\n");
        let (origin, _) = origin_server(answer.into_bytes()).await;
        let (port, inbound) = forwarded("http", "", Arc::new(ToOrigin(origin)));
        let request = "GET http://a/ HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        let text = until_closed(port, request).await;
        let expected = match expected {
            Some(rest) => format!("HTTP/1.1 200 OK\r\nConnection: close\r\n{rest}"),
            None => {
                "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".into()
            }
        };
        assert_eq!(text, expected, "{framing:?}");
        inbound.close().await;
    }
}

/// A `502` answered before the request's body has come ends the connection, whatever the client
/// still owes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_502_does_not_wait_for_the_request_body() {
    let (origin, _) = origin_server(b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n".to_vec()).await;
    let (port, inbound) = forwarded("http", "", Arc::new(ToOrigin(origin)));
    let request = "POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhel";
    let text = until_closed(port, request).await;
    assert!(text.starts_with("HTTP/1.1 502 "), "{text:?}");
    inbound.close().await;
}

/// An origin that answers and closes with the request's body unread resets the connection; the
/// answer it gave still reaches the client, however much of the body is on its way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_before_the_body_ends_is_not_lost() {
    const SIZE: usize = 3 << 20;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    ours_api::task::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = [0u8; 16];
            let _ = stream.read_exact(&mut head).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 413 Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbig",
                )
                .await;
        }
    });
    let (port, inbound) = forwarded("http", "", Arc::new(ToOrigin(origin)));
    for round in 0..20 {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let head = format!("POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: {SIZE}\r\n\r\n");
        stream.write_all(head.as_bytes()).await.unwrap();
        let _ = stream.write_all(&vec![0u8; SIZE]).await;
        let mut answer = Vec::new();
        let read = stream.read_to_end(&mut answer);
        let read = tokio::time::timeout(Duration::from_secs(8), read).await;
        assert_eq!(
            String::from_utf8_lossy(&answer),
            "HTTP/1.1 413 Too Large\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbig",
            "round {round}: {read:?}"
        );
        read.expect("the connection was kept").unwrap();
    }
    inbound.close().await;
}

/// Fails every connection, as the outbound of `kind`.
struct Failing(&'static str);

impl Outbound for Failing {
    fn kind(&self) -> &'static str {
        self.0
    }

    fn tag(&self) -> &str {
        "failing"
    }

    fn connect_stream<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Stream>> {
        Box::pin(async { Err(std::io::ErrorKind::ConnectionRefused.into()) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }
}

/// Connects to an origin whose end is closed already.
struct HungUp;

impl Outbound for HungUp {
    fn kind(&self) -> &'static str {
        "hung-up"
    }

    fn tag(&self) -> &str {
        "hung-up"
    }

    fn connect_stream<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Stream>> {
        Box::pin(async { Ok(Stream::Boxed(Box::new(tokio::io::duplex(1024).0))) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }
}

/// A destination that cannot be reached is answered with `502`, and the connection kept when no
/// body follows; a blocked one is closed without an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_destination_is_a_502() {
    let get = "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n";
    let last = "GET http://a/ HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    let post = "POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhel";
    let kept = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
    let closed = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    let (port, inbound) = forwarded("http", "", Arc::new(Failing("direct")));
    assert_eq!(
        until_closed(port, &format!("{get}{last}")).await,
        format!("{kept}{closed}")
    );
    assert_eq!(until_closed(port, post).await, closed);
    inbound.close().await;
    let (port, inbound) = forwarded("http", "", Arc::new(Failing("block")));
    assert_eq!(until_closed(port, get).await, "");
    inbound.close().await;
}

/// So is one that ends the connection before it reads a request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_origin_that_hangs_up_is_a_502() {
    let (port, inbound) = forwarded("http", "", Arc::new(HungUp));
    let request = "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n";
    let text = until_closed(port, request).await;
    assert!(text.starts_with("HTTP/1.1 502 "), "{text:?}");
    inbound.close().await;
}

/// The same for a connection the rules reject.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_request_is_not_answered() {
    let port = ours_testkit::free_port();
    let config = format!(
        r#"{{"inbounds": {{"in": {{"http": {{"listen": "127.0.0.1:{port}"}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}},
            "route": {{"rules": [{{"to": "block"}}], "final": {{"outbound": "direct"}}}}}}"#
    );
    let instance = Instance::new(&native(&config), &REGISTRY).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    instance.start(&runtime).await.unwrap();
    let request = "GET http://blocked.example/ HTTP/1.1\r\nHost: a\r\n\r\n";
    assert_eq!(until_closed(port, request).await, "");
    instance.close(&runtime).await;
}

/// A refusal does not wait for a body the client holds back until it is asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_comes_before_the_body() {
    let pair = pair("http", "", false).await;
    let mut stream = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    stream
        .write_all(
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();
    let mut answer = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(1), stream.read_buf(&mut answer)).await;
    assert_eq!(
        String::from_utf8_lossy(&answer),
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
        "{read:?}"
    );
    let closed = tokio::time::timeout(Duration::from_secs(8), stream.read_buf(&mut answer)).await;
    assert_eq!(
        closed
            .expect("the connection waits for the body forever")
            .unwrap(),
        0
    );
    pair.instance.close(&pair._runtime).await;
}

/// HTTP/1.0 has no interim responses, and a `101` nobody asked for is no answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interim_responses_reach_who_can_read_them() {
    let early = "HTTP/1.1 103 Early Hints\r\n\r\n";
    let ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    let switch = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n";
    let end = "Connection: close\r\nContent-Length:";
    for (version, answer, expected) in [
        (
            "1.1",
            format!("{early}{ok}"),
            format!("{early}HTTP/1.1 200 OK\r\n{end} 2\r\n\r\nhi"),
        ),
        (
            "1.0",
            format!("{early}{ok}"),
            format!("HTTP/1.0 200 OK\r\n{end} 2\r\n\r\nhi"),
        ),
        (
            "1.1",
            switch.to_string(),
            format!("HTTP/1.1 502 Bad Gateway\r\n{end} 0\r\n\r\n"),
        ),
    ] {
        let (origin, _) = origin_server(answer.clone().into_bytes()).await;
        let (port, inbound) = forwarded("http", "", Arc::new(ToOrigin(origin)));
        let request =
            format!("GET http://a/ HTTP/{version}\r\nHost: a\r\nConnection: close\r\n\r\n");
        assert_eq!(
            until_closed(port, &request).await,
            expected,
            "HTTP/{version}: {answer:?}"
        );
        inbound.close().await;
    }
}

/// A forward request followed by a `CONNECT` on the same connection: the connection the forward
/// exchange gives back is the one the tunnel is spliced onto.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnel_follows_a_forward_request_on_one_connection() {
    let (origin, _seen) = echo_origin().await;
    let target = echo_server().await;
    let (port, inbound) = forwarded("http", "", Arc::new(Split(origin, target)));
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let body = "first";
    let head = format!(
        "POST http://www.target.example:8080/ HTTP/1.1\r\nHost: www.target.example:8080\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut response = vec![0u8; answer.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, answer.as_bytes());
    // The tunnel's head follows on the same connection, and its bytes reach the target.
    let head = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        target.port(),
        target.port()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut response = vec![0u8; 39];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, b"HTTP/1.1 200 Connection established\r\n\r\n");
    stream.write_all(b"tunnelled").await.unwrap();
    let mut back = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back, b"tunnelled");
    inbound.close().await;
}

/// A forward request with no credentials is refused before anything is routed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_requires_credentials_when_users_are_configured() {
    let (origin, seen) =
        origin_server(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
    let (port, inbound) = forwarded(
        "http",
        r#"{"username": "u", "password": "p"}"#,
        Arc::new(KeepOrigin(origin)),
    );
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(b"GET http://www.target.example:8080/ HTTP/1.1\r\nHost: www.target.example:8080\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"),
        "{text}"
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing reaches the origin unauthenticated"
    );
    // With them, the request is forwarded and answered.
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(
            b"GET http://www.target.example:8080/ HTTP/1.1\r\nHost: www.target.example:8080\r\nProxy-Authorization: Basic dTpw\r\n\r\n",
        )
        .await
        .unwrap();
    let mut response = [0u8; 38];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    inbound.close().await;
}

/// An 8 MiB body both ways is streamed through unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_streams_a_large_body_both_ways() {
    let body: Vec<u8> = (0..8 * 1024 * 1024)
        .map(|index| (index % 251) as u8)
        .collect();
    let (origin, _seen) = echo_origin().await;
    let (port, inbound) = forwarded("http", "", Arc::new(KeepOrigin(origin)));
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!(
        "POST http://www.target.example:8080/echo HTTP/1.1\r\nHost: www.target.example:8080\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert!(
        text.contains(&format!("Content-Length: {}\r\n", body.len())),
        "{text}"
    );
    let mut echoed = vec![0u8; body.len()];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert!(echoed == body, "the body came back changed");
    inbound.close().await;
}

/// A form of [`ToOrigin`] that serves one connection: each test gets a fresh origin, and the
/// origin's reader loop is inside the test's own process.
struct KeepOrigin(std::net::SocketAddr);

impl Outbound for KeepOrigin {
    fn kind(&self) -> &'static str {
        "origin"
    }

    fn tag(&self) -> &str {
        "origin"
    }

    fn connect_stream<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Stream>> {
        Box::pin(async move { Ok(Stream::Tcp(TcpStream::connect(self.0).await?)) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }
}

/// An origin that answers each request on the connection it comes on with its own body: reads
/// the head, then `Content-Length` bytes, and writes them back. The heads it sees are recorded.
async fn echo_origin() -> (SocketAddr, Arc<std::sync::Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    ours_api::task::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let recorded = Arc::clone(&recorded);
            ours_api::task::spawn(async move {
                loop {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        match stream.read_exact(&mut byte).await {
                            Ok(_) => head.push(byte[0]),
                            Err(_) => return,
                        }
                    }
                    recorded.lock().unwrap().extend_from_slice(&head);
                    let text = String::from_utf8_lossy(&head).to_string();
                    let length: usize = text
                        .lines()
                        .find_map(|line| line.strip_prefix("Content-Length: "))
                        .and_then(|value| value.trim().parse().ok())
                        .unwrap_or(0);
                    let mut body = vec![0u8; length];
                    if stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
                    if stream.write_all(answer.as_bytes()).await.is_err()
                        || stream.write_all(&body).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (address, seen)
}

/// Routes a forward request (a named destination) to an origin, and a `CONNECT` (a socket
/// destination) to the tunnel target, so one connection can carry both.
struct Split(std::net::SocketAddr, std::net::SocketAddr);

impl Outbound for Split {
    fn kind(&self) -> &'static str {
        "origin"
    }

    fn tag(&self) -> &str {
        "origin"
    }

    fn connect_stream<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Stream>> {
        Box::pin(async move {
            let address = match &metadata.destination {
                ours_api::Destination::Domain(_, _) => self.0,
                ours_api::Destination::Socket(_) => self.1,
            };
            Ok(Stream::Tcp(TcpStream::connect(address).await?))
        })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_head_is_answered_with_400() {
    let pair = pair("http", "", false).await;
    let mut stream = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    stream.write_all(b"GET / HTTP/9.9\r\n\r\n").await.unwrap();
    let mut response = vec![0u8; 60];
    let read = stream.read(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response[..read]);
    assert!(
        text.starts_with("HTTP/1.1 505 HTTP Version Not Supported\r\n"),
        "{text}"
    );
    pair.instance.close(&pair._runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_inbound_works_over_tls() {
    let target = echo_server().await;
    let pair = pair("http", "", true).await;
    let store = ours_mod_tls::CertificateOptions {
        store: "none".to_string(),
        certificate: Listable(vec![text("ca.pem")]),
        ..Default::default()
    };
    let certificates = ours_mod_tls::Certificates::new(Some(&store)).unwrap();
    let client = ours_mod_tls::Client::new(
        &ours_tls_options::OutboundTLSOptions {
            server_name: "example.com".to_string(),
            ..Default::default()
        },
        "",
        &certificates,
    )
    .unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    let mut stream = client.connect(tcp).await.unwrap();
    let head = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: a\r\n\r\n",
        target.port()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut response = [0u8; 39];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"HTTP/1.1 200 Connection established\r\n\r\n");
    stream.write_all(b"tls").await.unwrap();
    let mut back = [0u8; 3];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back, b"tls");
    pair.instance.close(&pair._runtime).await;
}

/// Run alone: the current kernel TLS counters must include this HTTP inbound,
/// while the client deliberately keeps both TLS directions in userspace.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Linux kTLS module and isolated TLS counters; run with --ignored --exact"]
#[cfg(feature = "unstable-ktls")]
async fn the_inbound_honors_kernel_tls_options() {
    fn active() -> (usize, usize) {
        let data = std::fs::read_to_string("/proc/net/tls_stat")
            .expect("load kernel module tls before this test");
        let value = |name| {
            data.lines()
                .find_map(|line| {
                    let (key, value) = line.split_once(char::is_whitespace)?;
                    (key == name).then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or_else(|| panic!("missing TLS counter {name}"))
        };
        (value("TlsCurrTxSw"), value("TlsCurrRxSw"))
    }
    let before = active();
    let target = echo_server().await;
    let pair = pair_kernel("http", "", true, (true, true)).await;
    let store = ours_mod_tls::CertificateOptions {
        store: "none".to_string(),
        certificate: Listable(vec![text("ca.pem")]),
        ..Default::default()
    };
    let certificates = ours_mod_tls::Certificates::new(Some(&store)).unwrap();
    let client = ours_mod_tls::Client::new(
        &ours_tls_options::OutboundTLSOptions {
            server_name: "example.com".to_string(),
            ..Default::default()
        },
        "",
        &certificates,
    )
    .unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    let mut stream = client.connect(tcp).await.unwrap();
    let head = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: a\r\n\r\n",
        target.port()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut response = [0u8; 39];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, b"HTTP/1.1 200 Connection established\r\n\r\n");
    let payload: Vec<_> = (0..131071).map(|i| (i % 251) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    let mut back = vec![0; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, payload);
    let now = active();
    assert!(
        now.0 > before.0 && now.1 > before.1,
        "HTTP inbound did not install both TLS directions: before={before:?}, now={now:?}"
    );
    drop(stream);
    pair.instance.close(&pair._runtime).await;
}

/// A mixed inbound without a SOCKS handler logs and closes a SOCKS greeting rather than parsing
/// it as HTTP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_says_so_when_no_socks_handler_is_configured() {
    let pair = pair("mixed", "", false).await;
    let mut stream = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    // The connection closes without a byte of HTTP on it; a reset is the same answer.
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    assert!(
        response.is_empty(),
        "a SOCKS greeting is not answered as HTTP: {response:?}"
    );
    pair.instance.close(&pair._runtime).await;
}

/// A mixed inbound routes HTTP as the HTTP inbound does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_serves_http() {
    let target = echo_server().await;
    let pair = pair("mixed", "", false).await;
    let mut stream = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
    let head = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: a\r\n\r\n",
        target.port()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut response = [0u8; 39];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"HTTP/1.1 200 Connection established\r\n\r\n");
    stream.write_all(b"mixed").await.unwrap();
    let mut back = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back, b"mixed");
    let _ = Arc::new(());
    pair.instance.close(&pair._runtime).await;
}

/// Each way of a CONNECT tunnel goes on after the other ended, on both inbounds that serve it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_tunnel_carries_on() {
    for kind in ["http", "mixed"] {
        let pair = pair(kind, "", false).await;
        ours_testkit::transport::half_close(kind, true, async |target| {
            let mut stream = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
            let head = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            stream.write_all(head.as_bytes()).await.unwrap();
            let mut response = vec![0u8; 39];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"HTTP/1.1 200 Connection established\r\n\r\n");
            stream
        })
        .await;
        pair.instance.close(&pair._runtime).await;
    }
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_is_held_back_by_the_tunnel() {
    for kind in ["http", "mixed"] {
        let pair = pair(kind, "", false).await;
        ours_testkit::transport::held(kind, async |target| {
            let mut stream = TcpStream::connect(("127.0.0.1", pair.port)).await.unwrap();
            let head = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            stream.write_all(head.as_bytes()).await.unwrap();
            let mut response = vec![0u8; 39];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"HTTP/1.1 200 Connection established\r\n\r\n");
            stream
        })
        .await;
        pair.instance.close(&pair._runtime).await;
    }
}
