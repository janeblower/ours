//! Hysteria2 end to end on loopback: a server instance whose inbound relays through `direct`, and a
//! client instance whose outbound reaches it over QUIC, for TCP and UDP, with obfuscation, an
//! agreed rate and a wrong password refused.

use ours_testkit::transport::{echo_server, round_trip};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use std::sync::LazyLock;

use ours_api::{Metadata, Network, Stream, unavailable};
use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn registry_inbound(
    tag: &str,
    blocks: &ours_api::config::Blocks,
    services: &ours_api::Services,
) -> Result<Arc<dyn ours_api::Inbound>, String> {
    match blocks.kind().unwrap_or_default() {
        "hysteria2" => ours_mod_hysteria2::build_inbound(tag, blocks.protocol()?, blocks, services),
        other => Err(unavailable("inbound", other, &["hysteria2"])),
    }
}
const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, cx| match blocks.kind().unwrap_or_default() {
        "direct" => ours_mod_direct::build(
            tag,
            blocks.protocol()?,
            cx.default_mark,
            cx.dns,
            &ours_mod_dial::Factory,
        ),
        "hysteria2" => ours_mod_hysteria2::build_outbound(tag, blocks.protocol()?, blocks, cx),
        other => Err(unavailable("outbound", other, &["direct", "hysteria2"])),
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
                key: "hysteria2",
                decode: ours_mod_hysteria2::decode_inbound,
                build: |tag, blocks, cx| registry_inbound(tag, blocks, cx.services),
            },
            Provide::Blocks {
                section: "inbounds",
                key: "hysteria2",
                blocks: &["tls"],
            },
            Provide::Blocks {
                section: "outbounds",
                key: "hysteria2",
                blocks: &["tls"],
            },
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Outbound {
                key: "hysteria2",
                decode: ours_mod_hysteria2::decode_outbound,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Dns(dns),
            ours_api::Provide::Section {
                key: "dns",
                kind: None,
                decode: ours_mod_dns::syntax::section,
            },
            ours_api::Provide::Source {
                section: "dns",
                expand: ours_mod_dns::syntax::listeners,
            },
        ],
    },
];
static REGISTRY: LazyLock<Modules> = LazyLock::new(|| Modules::new(REGISTRY_LIST).unwrap());

/// A sing-box configuration as the runtime takes it: converted to the native one and loaded
/// with the decoders of the test's modules.
fn native(json: &str) -> ours_api::config::Config {
    ours_testkit::config(json, &REGISTRY.decoders())
}

fn dns(
    sections: &ours_api::config::Blocks,
    outbounds: &ours_api::Outbounds<'_>,
    rule_sets: &std::collections::HashMap<String, Arc<dyn ours_api::RuleSet>>,
    previous: Option<&Arc<dyn ours_api::Dns>>,
    plan: &ours_api::Plan,
    context: &ours_api::DnsContext,
) -> Result<Arc<dyn ours_api::Dns>, String> {
    ours_mod_dns::module::build_with_sections(
        sections,
        outbounds,
        rule_sets,
        previous,
        plan,
        ours_mod_router::compile_dns,
        context,
    )
}

fn text(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../system/tls/tests/data")
            .join(name),
    )
    .unwrap()
}

struct Pair {
    runtime: Runtime,
    server: Instance,
    client: Instance,
    port: u16,
}

async fn pair(password: &str, scheme: &str) -> Pair {
    pair_with(
        password,
        scheme,
        r#""tls": {"sni": "example.com", "insecure": true}"#,
    )
    .await
}

/// [`pair`], with the client's `tls` and anything else of its own in `client_extra`.
async fn pair_with(password: &str, scheme: &str, client_extra: &str) -> Pair {
    let port = ours_testkit::free_port();
    let server = format!(
        r#"{{"inbounds": {{"in": {{"hysteria2": {{"listen": "127.0.0.1:{port}", {scheme}
            "users": [{{"name": "alice", "password": "password"}}], "up_mbps": 200, "down_mbps": 200,
            "tls": {{"certificate": {cert:?}, "key": {key:?}}}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        cert = text("server.pem"),
        key = text("server.key"),
    );
    let client = format!(
        r#"{{"outbounds": {{"proxy": {{"hysteria2": {{"server": "127.0.0.1:{port}", {scheme}
            "password": {password:?}, "up_mbps": 100, "down_mbps": 100, {client_extra}}}}}}},
            "route": {{"final": {{"outbound": "proxy"}}}}}}"#
    );
    let server = Instance::new(&native(&server), &REGISTRY).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    server.start(&runtime).await.unwrap();
    let client = Instance::new(&native(&client), &REGISTRY).unwrap();
    Pair {
        runtime,
        server,
        client,
        port,
    }
}

impl Pair {
    async fn connect(&self, destination: SocketAddr) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (user, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let (accepted, source) = accepted.unwrap();
        let metadata = Metadata::new(
            "test".into(),
            "test",
            Network::Tcp,
            source,
            destination.into(),
        );
        self.client
            .dispatcher()
            .route_stream(Stream::Tcp(accepted), metadata);
        user.unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_gets_through_on_one_connection() {
    let target = echo_server().await;
    let pair = pair("password", "").await;
    for size in [5, 3_000_000, 70_000, 1] {
        let mut stream = pair.connect(target).await;
        round_trip(&mut stream, size).await;
    }
    let (first, second) = tokio::join!(pair.connect(target), pair.connect(target));
    let (mut first, mut second) = (first, second);
    tokio::join!(
        round_trip(&mut first, 200_000),
        round_trip(&mut second, 200_000)
    );
    pair.server.close(&pair.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn salamander_hides_the_connection_and_still_carries_it() {
    let target = echo_server().await;
    let pair = pair(
        "password",
        r#""obfs": {"salamander": {"password": "mask"}},"#,
    )
    .await;
    for size in [9, 100_000] {
        let mut stream = pair.connect(target).await;
        round_trip(&mut stream, size).await;
    }
    pair.server.close(&pair.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gecko_cuts_the_handshake_and_still_carries_the_connection() {
    let target = echo_server().await;
    let pair = pair("password", r#""obfs": {"gecko": {"password": "mask", "min_packet_size": 600, "max_packet_size": 1000}},"#).await;
    for size in [9, 100_000] {
        let mut stream = pair.connect(target).await;
        round_trip(&mut stream, size).await;
    }
    pair.server.close(&pair.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bbr_profile_and_brutal_reports_leave_the_connection_working() {
    let target = echo_server().await;
    for profile in ["conservative", "aggressive"] {
        let pair = pair(
            "password",
            &format!(r#""bbr_profile": "{profile}", "brutal_debug": true,"#),
        )
        .await;
        let mut stream = pair.connect(target).await;
        round_trip(&mut stream, 1_000_000).await;
        pair.server.close(&pair.runtime).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rustls_carries_the_connection_with_chrome_parrot_disabled() {
    let target = echo_server().await;
    let pair = pair_with(
        "password",
        "",
        r#""disable_chrome_parrot": true, "tls": {"sni": "example.com", "insecure": true}"#,
    )
    .await;
    let mut stream = pair.connect(target).await;
    round_trip(&mut stream, 100_000).await;
    pair.server.close(&pair.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chromes_hello_checks_the_servers_certificate() {
    let target = echo_server().await;
    let tls = |name: &str| {
        format!(
            r#""tls": {{"sni": "{name}", "certificate": {:?}}}"#,
            text("ca.pem")
        )
    };
    let pair = pair_with("password", "", &tls("example.com")).await;
    let mut stream = pair.connect(target).await;
    round_trip(&mut stream, 100_000).await;
    pair.server.close(&pair.runtime).await;

    let pair = pair_with("password", "", &tls("example.org")).await;
    let mut stream = pair.connect(target).await;
    let _ = stream.write_all(b"hello").await;
    let mut buf = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("the refused connection did not end")
    {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("{n} bytes came back over a certificate for another name"),
    }
    pair.server.close(&pair.runtime).await;
}

#[test]
fn the_client_takes_disable_chrome_parrot_and_refuses_an_unknown_bbr_profile() {
    let client = |extra: &str| {
        let options = native(&format!(
            r#"{{"outbounds": {{"proxy": {{"hysteria2": {{"server": "127.0.0.1:443", "password": "p", {extra} "tls": {{"sni": "example.com"}}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
        ));
        Instance::new(&options, &REGISTRY).map(|_| ())
    };
    client(r#""disable_chrome_parrot": true,"#).unwrap();
    let error = client(r#""bbr_profile": "fast","#).unwrap_err();
    assert!(error.contains("unsupported BBR profile: fast"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_password_gets_nothing() {
    let target = echo_server().await;
    let pair = pair("guess", "").await;
    let mut stream = pair.connect(target).await;
    let _ = stream.write_all(b"hello").await;
    let mut buf = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("the refused connection did not end")
    {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("{n} bytes came back from a refused connection"),
    }
    pair.server.close(&pair.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_gets_through() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            let (read, from) = target.recv_from(&mut buf).await.unwrap();
            target.send_to(&buf[..read], from).await.unwrap();
        }
    });
    let pair = pair("password", "").await;
    let options = native(&format!(
        r#"{{"outbounds": {{"proxy": {{"hysteria2": {{"server": "127.0.0.1:{}", "password": "password", "tls": {{"sni": "example.com", "insecure": true}}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#,
        pair.port
    ));
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &ours_api::DnsCell::new(),
        services: &services_for(&certificates),
        host: None,
    };
    let outbound = REGISTRY_OUTBOUND("proxy", &options.outbounds[0].1, &cx).unwrap();
    let metadata = Metadata::new(
        "test".into(),
        "test",
        Network::Udp,
        "127.0.0.1:1".parse().unwrap(),
        address.into(),
    );
    let mut conn = outbound.connect_packet(&metadata).await.unwrap();
    for size in [1usize, 1200, 4000] {
        let mut packet = ours_bufpool::packet_buf(size);
        packet.extend_from_slice(&vec![size as u8; size]).unwrap();
        conn.send(packet, &address.into()).unwrap();
        std::future::poll_fn(|cx| conn.poll_flush(cx))
            .await
            .unwrap();
        let (back, from) = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| conn.poll_recv(cx)),
        )
        .await
        .expect("no answer")
        .unwrap();
        assert_eq!(
            (back.len(), from),
            (size, address.into()),
            "packet of {size} bytes"
        );
        assert!(
            back.iter().all(|&byte| byte == size as u8),
            "packet of {size} bytes differs"
        );
    }
    pair.server.close(&pair.runtime).await;
}

/// A server alone, with `extra` in its inbound, and its port.
async fn server(extra: &str) -> (Runtime, Instance, u16) {
    let port = ours_testkit::free_port();
    let server = format!(
        r#"{{"inbounds": {{"in": {{"hysteria2": {{"listen": "127.0.0.1:{port}", {extra}
            "users": [{{"name": "alice", "password": "password"}}],
            "tls": {{"certificate": {cert:?}, "key": {key:?}}}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        cert = text("server.pem"),
        key = text("server.key"),
    );
    let server = Instance::new(&native(&server), &REGISTRY).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    server.start(&runtime).await.unwrap();
    (runtime, server, port)
}

/// What a browser gets: the status, the headers and the body of a GET of `path` from `port`.
async fn browse(
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
) -> (String, ours_quinn_ext::h3::Fields, Vec<u8>) {
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let options = ours_tls_options::OutboundTLSOptions {
        server_name: "example.com".to_string(),
        insecure: true,
        ..Default::default()
    };
    let config = ours_quic::tls::Factory::new(certificates)
        .client(&options, "example.com", &["h3"])
        .unwrap()
        .config(Arc::new(ours_quic::TransportConfig::default()))
        .unwrap();
    let mut endpoint = ours_quic::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    let connection = endpoint
        .connect(([127, 0, 0, 1], port).into(), "example.com")
        .unwrap()
        .await
        .unwrap();
    let _control = ours_quinn_ext::h3::open_control(&connection).await.unwrap();
    let (mut send, mut receive) = connection.open_bi().await.unwrap();
    let mut fields = vec![
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "site.example"),
        (":path", path),
    ];
    fields.extend_from_slice(headers);
    let block = ours_quinn_ext::h3::encode(&fields);
    let mut frame = Vec::new();
    ours_wire::varint::quic::put(&mut frame, ours_quinn_ext::h3::FRAME_HEADERS);
    ours_wire::varint::quic::put(&mut frame, block.len() as u64);
    frame.extend_from_slice(&block);
    send.write_all(&frame).await.unwrap();
    send.finish().unwrap();
    let response = ours_quinn_ext::h3::read_headers(&mut receive, None)
        .await
        .unwrap();
    let body = ours_quinn_ext::h3::read_body(&mut receive, 1 << 20)
        .await
        .unwrap();
    let status = ours_quinn_ext::h3::field(&response, ":status")
        .unwrap_or_default()
        .to_string();
    connection.close(0u32.into(), b"");
    (status, response, body)
}

fn header<'a>(fields: &'a ours_quinn_ext::h3::Fields, name: &str) -> &'a str {
    ours_quinn_ext::h3::field(fields, name).unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_masquerade_serves_files_as_a_file_server_does() {
    let root = std::env::temp_dir().join(format!("ours-hy2-masquerade-{}", std::process::id()));
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("index.html"), "<html>hello</html>").unwrap();
    std::fs::write(root.join("sub/a.txt"), "0123456789abcdefghij").unwrap();
    let (runtime, instance, port) = server(&format!(
        r#""masquerade": {{"type": "file", "directory": {:?}}},"#,
        root.to_str().unwrap()
    ))
    .await;

    let (status, fields, body) = browse(port, "/", &[]).await;
    assert_eq!(
        (
            status.as_str(),
            header(&fields, "content-type"),
            body.as_slice()
        ),
        (
            "200",
            "text/html; charset=utf-8",
            &b"<html>hello</html>"[..]
        )
    );
    let (status, fields, _) = browse(port, "/index.html", &[]).await;
    assert_eq!(
        (status.as_str(), header(&fields, "location")),
        ("301", "./")
    );
    let (status, fields, _) = browse(port, "/sub?x=1", &[]).await;
    assert_eq!(
        (status.as_str(), header(&fields, "location")),
        ("301", "sub/?x=1")
    );
    let (status, _, body) = browse(port, "/sub/", &[]).await;
    assert_eq!(status, "200");
    assert!(
        String::from_utf8_lossy(&body).contains("<a href=\"a.txt\">a.txt</a>\n"),
        "{}",
        String::from_utf8_lossy(&body)
    );
    let (status, fields, body) = browse(port, "/sub/a.txt", &[("range", "bytes=10-13")]).await;
    assert_eq!(
        (
            status.as_str(),
            header(&fields, "content-range"),
            body.as_slice()
        ),
        ("206", "bytes 10-13/20", &b"abcd"[..])
    );
    let (status, fields, _) = browse(port, "/sub/a.txt", &[]).await;
    assert_eq!(
        (status.as_str(), header(&fields, "content-type")),
        ("200", "text/plain; charset=utf-8")
    );
    let modified = header(&fields, "last-modified").to_string();
    let (status, _, body) = browse(port, "/sub/a.txt", &[("if-modified-since", &modified)]).await;
    assert_eq!(
        (status.as_str(), body.len()),
        ("304", 0),
        "since {modified}"
    );
    for path in [
        "/missing",
        "/../../../etc/passwd",
        "/sub/%2e%2e/%2e%2e/etc/passwd",
    ] {
        let (status, _, body) = browse(port, path, &[]).await;
        assert_eq!(
            (status.as_str(), body.as_slice()),
            ("404", &b"404 page not found\n"[..]),
            "{path}"
        );
    }
    instance.close(&runtime).await;
    std::fs::remove_dir_all(root).unwrap();
}

/// A connection that asks for a file again and again and reads none of the answers holds only a
/// few of the files open: the other requests wait their turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_reads_no_answers_holds_few_files() {
    const REQUESTS: usize = 64;
    let root = std::env::temp_dir().join(format!("ours-hy2-unread-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let file = root.join("big.bin");
    std::fs::write(&file, vec![7u8; 1 << 20]).unwrap();
    let (runtime, instance, port) = server(&format!(
        r#""masquerade": {{"type": "file", "directory": {:?}}},"#,
        root.to_str().unwrap()
    ))
    .await;

    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let options = ours_tls_options::OutboundTLSOptions {
        server_name: "example.com".to_string(),
        insecure: true,
        ..Default::default()
    };
    let mut transport = ours_quic::TransportConfig::default();
    transport.stream_receive_window(4096u32.into());
    let config = ours_quic::tls::Factory::new(certificates)
        .client(&options, "example.com", &["h3"])
        .unwrap()
        .config(Arc::new(transport))
        .unwrap();
    let mut endpoint = ours_quic::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    let connection = endpoint
        .connect(([127, 0, 0, 1], port).into(), "example.com")
        .unwrap()
        .await
        .unwrap();
    let _control = ours_quinn_ext::h3::open_control(&connection).await.unwrap();
    let block = ours_quinn_ext::h3::encode(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "site.example"),
        (":path", "/big.bin"),
    ]);
    let frame = ours_quinn_ext::h3::frame(ours_quinn_ext::h3::FRAME_HEADERS, &block);
    let mut heads = tokio::task::JoinSet::new();
    let mut streams = Vec::new();
    for _ in 0..REQUESTS {
        let (mut send, mut receive) = connection.open_bi().await.unwrap();
        send.write_all(&frame).await.unwrap();
        send.finish().unwrap();
        streams.push(send);
        heads.spawn(async move {
            let head = ours_quinn_ext::h3::read_headers(&mut receive, None).await;
            (head.is_ok(), receive)
        });
    }
    let mut answered = 0;
    let mut receivers = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(Ok((ok, receive))) = heads.join_next().await {
            answered += usize::from(ok);
            receivers.push(receive);
        }
    })
    .await;
    let open = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter(|target| *target == file)
        .count();
    assert!(
        answered <= 16 && open <= 16,
        "{REQUESTS} unread requests: {answered} answered, {open} files open, expected at most 16"
    );
    assert!(answered > 0, "no request was answered");

    connection.close(0u32.into(), b"");
    instance.close(&runtime).await;
    std::fs::remove_dir_all(root).unwrap();
}

/// A site that answers every request with what it was asked, in chunks.
async fn site() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    ours_api::task::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            ours_api::task::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let read = stream.read(&mut buf).await.unwrap();
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&buf[..read]);
                }
                let head = String::from_utf8_lossy(&request).to_lowercase();
                let echo = head
                    .lines()
                    .filter(|line| {
                        line.starts_with("get ")
                            || line.starts_with("host:")
                            || line.starts_with("x-forwarded-for:")
                            || line.starts_with("x-probe:")
                    })
                    .collect::<Vec<_>>()
                    .join("|");
                let response = format!(
                    "HTTP/1.1 203 Non-Authoritative Information\r\nTransfer-Encoding: chunked\r\nX-Site: yes\r\nConnection: close\r\n\r\n{:x}\r\n{echo}\r\n0\r\n\r\n",
                    echo.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            });
        }
    });
    address
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proxy_masquerade_passes_the_request_to_the_site() {
    let site = site().await;
    for (rewrite_host, host) in [
        (false, "site.example".to_string()),
        (true, site.to_string()),
    ] {
        let (runtime, instance, port) =
            server(&format!(r#""masquerade": {{"type": "proxy", "url": "http://{site}/base?k=v", "rewrite_host": {rewrite_host}}},"#)).await;
        let (status, fields, body) = browse(
            port,
            "/page?q=1",
            &[("x-probe", "1"), ("x-forwarded-for", "192.0.2.1")],
        )
        .await;
        assert_eq!(
            (
                status.as_str(),
                header(&fields, "x-site"),
                header(&fields, "transfer-encoding")
            ),
            ("203", "yes", ""),
            "rewrite_host {rewrite_host}"
        );
        assert_eq!(
            String::from_utf8_lossy(&body),
            format!("get /base/page?k=v&q=1 http/1.1|host: {host}|x-probe: 1"),
            "rewrite_host {rewrite_host}"
        );
        instance.close(&runtime).await;
    }
    let (runtime, instance, port) = server(r#""masquerade": "http://127.0.0.1:1/","#).await;
    let (status, _, _) = browse(port, "/", &[]).await;
    assert_eq!(status, "502", "a site that cannot be reached");
    instance.close(&runtime).await;
}

/// What a prober sees of a server: the settings on its control stream, and the head and body
/// of its answer to `method /` on another connection.
async fn probe(port: u16, method: &str) -> (Vec<u8>, ours_quinn_ext::h3::Fields, Vec<u8>) {
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let options = ours_tls_options::OutboundTLSOptions {
        server_name: "example.com".to_string(),
        insecure: true,
        ..Default::default()
    };
    let config = ours_quic::tls::Factory::new(certificates)
        .client(&options, "example.com", &["h3"])
        .unwrap()
        .config(Arc::new(ours_quic::TransportConfig::default()))
        .unwrap();
    let mut endpoint = ours_quic::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    let connection = endpoint
        .connect(([127, 0, 0, 1], port).into(), "example.com")
        .unwrap()
        .await
        .unwrap();
    let _control = ours_quinn_ext::h3::open_control(&connection).await.unwrap();
    let mut control = connection.accept_uni().await.unwrap();
    let mut settings = vec![0u8; 64];
    let read = tokio::time::timeout(Duration::from_millis(500), control.read(&mut settings))
        .await
        .unwrap()
        .unwrap()
        .unwrap_or(0);
    settings.truncate(read);
    let (mut send, mut receive) = connection.open_bi().await.unwrap();
    let block = ours_quinn_ext::h3::encode(&[
        (":method", method),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
    ]);
    send.write_all(&ours_quinn_ext::h3::frame(
        ours_quinn_ext::h3::FRAME_HEADERS,
        &block,
    ))
    .await
    .unwrap();
    send.finish().unwrap();
    let head = ours_quinn_ext::h3::read_headers(&mut receive, None)
        .await
        .unwrap();
    let body = ours_quinn_ext::h3::read_body(&mut receive, 1 << 20)
        .await
        .unwrap();
    connection.close(0u32.into(), b"");
    (settings, head, body)
}

// quic-go's server, under sing-box and Hysteria alike, opens its control stream with these
// settings and adds `date` and, for a small body, `content-length` to what its handler wrote.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_masquerade_answers_as_quic_go_does() {
    const SETTINGS: [u8; 10] = [0x00, 0x04, 0x07, 0x06, 0x80, 0x10, 0x00, 0x00, 0x08, 0x01];
    let fields = |head: &ours_quinn_ext::h3::Fields| {
        let date = header(head, "date");
        assert!(date.len() == 29 && date.ends_with(" GMT"), "date {date:?}");
        let mut names: Vec<String> = head
            .iter()
            .map(|(name, value)| {
                if name == "date" {
                    "date".into()
                } else {
                    format!("{name}: {value}")
                }
            })
            .collect();
        names.sort();
        names
    };
    let (runtime, instance, port) = server("").await;
    for method in ["GET", "HEAD"] {
        let (settings, head, body) = probe(port, method).await;
        assert_eq!(settings, SETTINGS);
        assert_eq!(
            fields(&head),
            [
                ":status: 404",
                "content-length: 19",
                "content-type: text/plain; charset=utf-8",
                "date",
                "x-content-type-options: nosniff"
            ],
            "{method}"
        );
        assert_eq!(
            body,
            if method == "GET" {
                &b"404 page not found\n"[..]
            } else {
                b""
            },
            "{method}"
        );
    }
    instance.close(&runtime).await;
    let (runtime, instance, port) = server(r#""masquerade": {"type": "string", "status_code": 200, "headers": {"X-Test": "yes"}, "content": "hello"},"#).await;
    let (_, head, body) = probe(port, "GET").await;
    assert_eq!(
        fields(&head),
        [
            ":status: 200",
            "content-length: 5",
            "content-type: text/plain; charset=utf-8",
            "date",
            "x-test: yes"
        ]
    );
    assert_eq!(body, b"hello");
    let (_, head, body) = probe(port, "HEAD").await;
    assert_eq!(
        fields(&head),
        [":status: 200", "content-length: 5", "date", "x-test: yes"]
    );
    assert!(body.is_empty());
    instance.close(&runtime).await;
}

/// The services an outbound is built with: QUIC TLS over the certificate store and the dialers.
fn services_for(certificates: &std::sync::Arc<ours_mod_tls::Certificates>) -> ours_api::Services {
    let mut services = ours_api::Services::new();
    ours_quic::tls::Factory::new(std::sync::Arc::clone(certificates) as _).publish(&mut services);
    ours_config::dial::publish(&mut services, std::sync::Arc::new(ours_mod_dial::Factory));
    services
}

#[test]
fn an_if_modified_since_with_an_out_of_range_field_is_not_a_date() {
    use ours_mod_hysteria2::masquerade::parse_http_date;
    assert_eq!(
        parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
        Some(784_111_777)
    );
    assert_eq!(
        parse_http_date("Sun, 2233720368547758086 Nov 1994 08:49:38 GMT"),
        None
    );
    assert_eq!(
        parse_http_date("Sun, 06 Nov 39999999999999998 08:49:37 GMT"),
        None
    );
    assert_eq!(parse_http_date("Sun, 32 Nov 1994 08:49:37 GMT"), None);
    assert_eq!(
        parse_http_date("Sun, 06 Nov 1994 99999999999999999:49:37 GMT"),
        None
    );
}

/// A stream that sends nothing holds only itself: quinn hands streams over in order, and the
/// ones opened after it are still answered, as an HTTP/3 server answers them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_stream_does_not_hold_the_next_ones() {
    let (runtime, instance, port) = server("").await;
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let options = ours_tls_options::OutboundTLSOptions {
        server_name: "example.com".to_string(),
        insecure: true,
        ..Default::default()
    };
    let config = ours_quic::tls::Factory::new(certificates)
        .client(&options, "example.com", &["h3"])
        .unwrap()
        .config(Arc::new(ours_quic::TransportConfig::default()))
        .unwrap();
    let mut endpoint = ours_quic::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    let connection = endpoint
        .connect(([127, 0, 0, 1], port).into(), "example.com")
        .unwrap()
        .await
        .unwrap();
    let _control = ours_quinn_ext::h3::open_control(&connection).await.unwrap();
    // Never written to: it is opened on the server once a stream after it arrives.
    let _silent = connection.open_bi().await.unwrap();
    let (mut send, mut receive) = connection.open_bi().await.unwrap();
    let block = ours_quinn_ext::h3::encode(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
    ]);
    send.write_all(&ours_quinn_ext::h3::frame(
        ours_quinn_ext::h3::FRAME_HEADERS,
        &block,
    ))
    .await
    .unwrap();
    send.finish().unwrap();
    let head = tokio::time::timeout(
        Duration::from_secs(5),
        ours_quinn_ext::h3::read_headers(&mut receive, None),
    )
    .await
    .expect("the request after a silent stream is answered")
    .unwrap();
    assert!(!header(&head, ":status").is_empty(), "head {head:?}");
    connection.close(0u32.into(), b"");
    instance.close(&runtime).await;
}

/// A server that completes QUIC but answers the authentication with something that is not
/// HTTP/3 gets its connection closed, not kept alive by the client's tasks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_authentication_closes_the_connection() {
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    #[allow(deprecated, reason = "a test needs no post-quantum group")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(text("server.pem").as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(text("server.key").as_bytes()).unwrap(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = server.local_addr().unwrap().port();
    let closed = ours_api::task::spawn(async move {
        let connection = server.accept().await.unwrap().await.unwrap();
        let (mut send, _receive) = connection.accept_bi().await.unwrap();
        send.write_all(b"\xff\xff\xff\xff not http/3")
            .await
            .unwrap();
        send.finish().unwrap();
        tokio::time::timeout(Duration::from_secs(5), connection.closed()).await
    });
    let client = format!(
        r#"{{"outbounds": {{"proxy": {{"hysteria2": {{"server": "127.0.0.1:{port}",
            "password": "password", "up_mbps": 100, "down_mbps": 100,
            "disable_chrome_parrot": true, "tls": {{"sni": "example.com", "insecure": true}}}}}}}},
            "route": {{"final": {{"outbound": "proxy"}}}}}}"#
    );
    let client = Instance::new(&native(&client), &REGISTRY).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (user, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let (accepted, source) = accepted.unwrap();
    let metadata = Metadata::new(
        "test".into(),
        "test",
        Network::Tcp,
        source,
        "127.0.0.1:9".parse::<SocketAddr>().unwrap().into(),
    );
    client
        .dispatcher()
        .route_stream(Stream::Tcp(accepted), metadata);
    let _user = user.unwrap();
    assert!(
        closed.await.unwrap().is_ok(),
        "the client kept the connection open after its authentication failed"
    );
}

#[test]
fn options_out_of_range_are_refused() {
    for (extra, wanted) in [
        (
            r#""masquerade": {"type": "string", "status_code": 99999, "content": "hi"},"#,
            "status_code 99999",
        ),
        (r#""up_mbps": 9223372036854775807,"#, "up_mbps"),
        (r#""down_mbps": -5,"#, "down_mbps"),
    ] {
        let server = format!(
            r#"{{"inbounds": {{"in": {{"hysteria2": {{"listen": "127.0.0.1:1", {extra}
                "users": [{{"name": "alice", "password": "password"}}],
                "tls": {{"certificate": {cert:?}, "key": {key:?}}}}}}}}},
                "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
            cert = text("server.pem"),
            key = text("server.key"),
        );
        let error = Instance::new(&native(&server), &REGISTRY)
            .err()
            .unwrap_or_else(|| panic!("{extra} was accepted"));
        assert!(error.contains(wanted), "{extra}: {error}");
    }
}

/// Each way of a stream goes on after the other ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_connection_carries_on() {
    let pair = pair("password", "").await;
    ours_testkit::transport::half_close("hysteria2", true, async |target| {
        pair.connect(target).await
    })
    .await;
    pair.server.close(&pair.runtime).await;
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_is_held_back() {
    let pair = pair("password", "").await;
    ours_testkit::transport::held("hysteria2", async |target| pair.connect(target).await).await;
    pair.server.close(&pair.runtime).await;
}
