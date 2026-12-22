//! The outbound end to end on loopback: an `http` outbound through a test HTTP proxy that the
//! test itself runs, over plain TCP and over TLS, with and without authentication.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ours_api::{Metadata, Network, Outbound, unavailable};
use ours_codec::types::Listable;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, cx| match blocks.kind().unwrap_or_default() {
        "http" => ours_mod_http::build_outbound(tag, blocks.protocol()?, blocks, cx),
        other => Err(unavailable("outbound", other, &["http"])),
    };
fn text(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../system/tls/tests/data")
            .join(name),
    )
    .unwrap()
}

/// What the test proxy saw and answered.
#[derive(Default)]
struct Seen {
    requests: AtomicUsize,
    head: std::sync::Mutex<String>,
    /// Answer the `CONNECT` with the first tunnel bytes right after the head.
    early: bool,
}

/// An HTTP proxy that accepts one `CONNECT`, records the head and relays to the target.
///
/// `status` is what it answers a `CONNECT` with; `expected_auth` is the `Proxy-Authorization`
/// value it wants, when it wants one.
async fn test_proxy(
    status: u16,
    expected_auth: Option<String>,
    tls: Option<Arc<ours_mod_tls::Server>>,
) -> (SocketAddr, Arc<Seen>) {
    test_proxy_with(status, expected_auth, tls, false).await
}

/// As [`test_proxy`], with `early`: the answer carries the tunnel's first bytes.
async fn test_proxy_with(
    status: u16,
    expected_auth: Option<String>,
    tls: Option<Arc<ours_mod_tls::Server>>,
    early: bool,
) -> (SocketAddr, Arc<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Seen {
        early,
        ..Seen::default()
    });
    let recorded = Arc::clone(&seen);
    ours_api::task::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let seen = Arc::clone(&recorded);
            let expected_auth = expected_auth.clone();
            let tls = tls.clone();
            ours_api::task::spawn(async move {
                let mut stream: Box<dyn Streamish> = match tls {
                    Some(tls) => match tls.accept(tcp).await {
                        Ok(stream) => Box::new(stream),
                        Err(_) => return,
                    },
                    None => Box::new(tcp),
                };
                let mut buffer = vec![0u8; 8192];
                let read = match stream.read(&mut buffer).await {
                    Ok(read) => read,
                    Err(_) => return,
                };
                let head = String::from_utf8_lossy(&buffer[..read]).into_owned();
                *seen.head.lock().unwrap() = head.clone();
                seen.requests.fetch_add(1, Ordering::SeqCst);
                if let Some(expected) = &expected_auth {
                    let presented = head
                        .lines()
                        .find_map(|line| line.strip_prefix("Proxy-Authorization: "))
                        .unwrap_or_default()
                        .trim();
                    if presented != expected {
                        let _ = stream.write_all(&reject(407, true)).await;
                        return;
                    }
                }
                if status != 200 {
                    let _ = stream.write_all(&reject(status, false)).await;
                    return;
                }
                // Where the `CONNECT` goes. A `path` replaces the target, so the proxy names
                // the destination from `Host`, as a real one would.
                let host = head
                    .lines()
                    .find_map(|line| line.strip_prefix("Host: "))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let target = head
                    .split(' ')
                    .nth(1)
                    .unwrap_or_default()
                    .trim_end()
                    .to_string();
                let destination = if target.starts_with('/') {
                    host
                } else {
                    target
                };
                let Ok(mut upstream) = TcpStream::connect(destination.as_str()).await else {
                    let _ = stream.write_all(&reject(502, false)).await;
                    return;
                };
                stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
                if seen.early {
                    // The first tunnel bytes ride in the proxy's answer, as a busy proxy sends them.
                    let _ = stream.write_all(b"early").await;
                }
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    (address, seen)
}

/// A JSON string literal, for the PEM a configuration carries.
fn serde_json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", character as u32))
            }
            character => out.push(character),
        }
    }
    out.push('"');
    out
}

fn reject(status: u16, challenge: bool) -> Vec<u8> {
    let mut text = format!("HTTP/1.1 {status} Error\r\n");
    if challenge {
        text.push_str("Proxy-Authenticate: Basic realm=\"test\"\r\n");
    }
    text.push_str("Content-Length: 0\r\n\r\n");
    text.into_bytes()
}

trait Streamish: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Streamish for T {}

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

/// A configuration as the runtime takes it: loaded with the TLS block's decoder.
fn native(text: &str) -> ours_api::config::Config {
    static LIST: &[ours_api::Module] = &[
        ours_mod_dispatch::MODULE,
        ours_mod_tls::MODULE,
        ours_api::Module {
            name: "test",
            requires: &[],
            provides: &[
                ours_api::Provide::Outbound {
                    key: "http",
                    decode: ours_config::dialer::<ours_mod_http::options::HTTPOutboundOptions>,
                    build: REGISTRY_OUTBOUND,
                },
                ours_api::Provide::Blocks {
                    section: "outbounds",
                    key: "http",
                    blocks: &["tls"],
                },
            ],
        },
    ];
    let decoders = ours_kernel::Modules::new(LIST).unwrap().decoders();
    ours_native_config::load(text, &decoders)
        .unwrap_or_else(|error| panic!("{}", error.located(text.as_bytes())))
}

/// The outbound of a configuration, without starting anything: the outbound itself is what
/// these tests exercise.
fn outbound(proxy: SocketAddr, members: &str) -> Arc<dyn Outbound> {
    outbound_with(proxy, members, "")
}

/// `members` continues the protocol's own members, `blocks` the outbound's blocks.
fn outbound_with(proxy: SocketAddr, members: &str, blocks: &str) -> Arc<dyn Outbound> {
    let config = format!(
        r#"{{"outbounds": {{"proxy": {{"http": {{"server": "127.0.0.1:{}" {members} {blocks}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#,
        proxy.port()
    );
    let options = native(&config);
    #[cfg(feature = "tls")]
    let certificates = ours_mod_tls::Certificates::new(Some(&ours_mod_tls::CertificateOptions {
        store: "none".to_string(),
        certificate: Listable(vec![text("ca.pem")]),
        ..Default::default()
    }))
    .unwrap();
    #[cfg(not(feature = "tls"))]
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let dns = Arc::new(ours_api::DnsCell::new());
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &dns,
        services: &services_for(&certificates),
        host: None,
    };
    REGISTRY_OUTBOUND("proxy", &options.outbounds[0].1, &cx).unwrap()
}

fn metadata(destination: SocketAddr) -> Metadata {
    Metadata::new(
        "test".into(),
        "test",
        Network::Tcp,
        "127.0.0.1:1".parse().unwrap(),
        destination.into(),
    )
}

async fn round_trip(outbound: &dyn Outbound, target: SocketAddr, data: &[u8]) {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        outbound.connect_stream(&metadata(target)),
    )
    .await
    .unwrap()
    .unwrap();
    stream.write_all(data).await.unwrap();
    let mut back = vec![0u8; data.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, data);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_reaches_the_target_through_the_proxy() {
    let target = echo_server().await;
    let (proxy, seen) = test_proxy(200, None, None).await;
    let outbound = outbound(proxy, "");
    round_trip(outbound.as_ref(), target, b"hello proxy").await;
    assert_eq!(seen.requests.load(Ordering::SeqCst), 1);
    let head = seen.head.lock().unwrap().clone();
    assert!(
        head.starts_with(&format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n", target.port())),
        "{head}"
    );
    assert!(head.contains("Host: 127.0.0.1:"), "{head}");
    assert!(head.contains("Proxy-Connection: Keep-Alive\r\n"), "{head}");
    assert!(!head.contains("Proxy-Authorization"), "{head}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authentication_goes_out_as_basic() {
    let target = echo_server().await;
    let (proxy, seen) = test_proxy(200, Some("Basic YWxpY2U6c2VjcmV0".to_string()), None).await;
    let outbound = outbound(proxy, r#", "username": "alice", "password": "secret""#);
    round_trip(outbound.as_ref(), target, b"authenticated").await;
    let head = seen.head.lock().unwrap().clone();
    assert!(
        head.contains("Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n"),
        "{head}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_connect_fails_the_dial() {
    let (proxy, _seen) = test_proxy(407, Some("Basic YWxpY2U6c2VjcmV0".to_string()), None).await;
    let outbound = outbound(proxy, "");
    let error = outbound
        .connect_stream(&metadata("127.0.0.1:9".parse().unwrap()))
        .await
        .err()
        .expect("a 407 must fail the dial");
    assert!(
        error.to_string().contains("authentication required"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_and_headers_reach_the_proxy() {
    let target = echo_server().await;
    let (proxy, seen) = test_proxy(200, None, None).await;
    let outbound = outbound(
        proxy,
        r#", "path": "/tunnel", "headers": {"X-Test": ["a", "b"]}"#,
    );
    round_trip(outbound.as_ref(), target, b"headed").await;
    let head = seen.head.lock().unwrap().clone();
    assert!(head.starts_with("CONNECT /tunnel HTTP/1.1\r\n"), "{head}");
    assert!(head.contains("X-Test: a\r\nX-Test: b\r\n"), "{head}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(feature = "tls")]
async fn tls_between_the_outbound_and_the_proxy() {
    let target = echo_server().await;
    let server = ours_mod_tls::Server::new(&ours_tls_options::InboundTLSOptions {
        certificate: Listable(vec![text("server.pem")]),
        key: Listable(vec![text("server.key")]),
        ..Default::default()
    })
    .unwrap();
    let (proxy, _seen) = test_proxy(200, None, Some(server)).await;
    let certificate = serde_json_string(&text("ca.pem"));
    let tls = format!(r#", "tls": {{"sni": "example.com", "certificate": {certificate}}}"#);
    let outbound = outbound_with(proxy, "", &tls);
    round_trip(outbound.as_ref(), target, b"tls to the proxy").await;
}

/// A tunnel whose first bytes came in the proxy's answer is carried on as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bytes_in_the_answer_come_before_the_tunnel() {
    let target = echo_server().await;
    let (proxy, _seen) = test_proxy_with(200, None, None, true).await;
    let outbound = outbound(proxy, "");
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        outbound.connect_stream(&metadata(target)),
    )
    .await
    .unwrap()
    .unwrap();
    let mut early = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut early))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&early, b"early");
    // The tunnel is still the echo's.
    stream.write_all(b"after").await.unwrap();
    let mut back = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back, b"after");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_header_and_a_path_are_refused_together() {
    let config = r#"{"outbounds": {"proxy": {"http": {"server": "127.0.0.1:1", "path": "/x", "headers": {"Host": "front.example"}}}}, "route": {"final": {"outbound": "proxy"}}}"#;
    let options = native(config);
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let dns = Arc::new(ours_api::DnsCell::new());
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &dns,
        services: &services_for(&certificates),
        host: None,
    };
    let error = REGISTRY_OUTBOUND("proxy", &options.outbounds[0].1, &cx)
        .err()
        .unwrap();
    assert!(
        error.contains("Host header and path are not allowed at the same time"),
        "{error}"
    );
}

/// The services an outbound is built with: the certificate store and the dialers.
fn services_for(certificates: &std::sync::Arc<ours_mod_tls::Certificates>) -> ours_api::Services {
    let mut services = ours_api::Services::of(std::sync::Arc::clone(certificates));
    ours_tls_options::Tls::new(std::sync::Arc::clone(certificates) as _).publish(&mut services);
    ours_config::dial::publish(&mut services, std::sync::Arc::new(ours_mod_dial::Factory));
    services
}

/// Once the bytes past the head are out, the tunnel reads and writes as the TLS under it does, so
/// the relay opens and seals records in place instead of copying them through.
#[test]
fn a_drained_tunnel_keeps_the_forms_under_it() {
    use ours_api::Stream;
    use ours_api::stream::{ReadForm, WriteForm};
    use ours_testkit::forms::{Reads, Writes, stream};

    let (inner, _peer, _calls) = stream(Reads::Ranges, Writes::Records { fill: true }, 1024);
    let mut tunnel = Stream::Spliced(Box::new(ours_proto::http::Buffered::new(
        b"x".to_vec(),
        inner,
    )));
    assert!(matches!(tunnel.read_form(), ReadForm::Copy));
    assert_eq!(tunnel.take_read_pending(), b"x");
    assert!(matches!(tunnel.read_form(), ReadForm::Ranges(_)));
    assert!(matches!(tunnel.write_form(), WriteForm::Records(_)));
}
