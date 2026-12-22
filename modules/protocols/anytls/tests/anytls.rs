//! AnyTLS end to end on loopback: a server instance whose inbound relays through `direct`, and a
//! client instance whose outbound reaches it over TLS, for TCP and UDP, with session reuse and a
//! wrong password refused.

use ours_testkit::transport::{echo_server, round_trip};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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
        "anytls" => ours_mod_anytls::build_inbound(tag, blocks.protocol()?, blocks, services),
        other => Err(unavailable("inbound", other, &["anytls"])),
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
        "anytls" => ours_mod_anytls::build_outbound(tag, blocks.protocol()?, blocks, cx),
        other => Err(unavailable("outbound", other, &["direct", "anytls"])),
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
                key: "anytls",
                decode: ours_config::listener::<ours_mod_anytls::options::AnyTLSInboundOptions>,
                build: |tag, blocks, cx| registry_inbound(tag, blocks, cx.services),
            },
            Provide::Blocks {
                section: "inbounds",
                key: "anytls",
                blocks: &["tls"],
            },
            Provide::Blocks {
                section: "outbounds",
                key: "anytls",
                blocks: &["tls"],
            },
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Outbound {
                key: "anytls",
                decode: ours_mod_anytls::decode_outbound,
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
    /// Connections the client opened to the server, each one session
    sessions: Arc<AtomicUsize>,
}

/// A relay to `port` on loopback that counts the connections it takes.
async fn counting_relay(port: u16) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let counting = Arc::clone(&count);
    ours_api::task::spawn(async move {
        while let Ok((mut accepted, _)) = listener.accept().await {
            counting.fetch_add(1, Ordering::Relaxed);
            ours_api::task::spawn(async move {
                let mut server = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut accepted, &mut server).await;
            });
        }
    });
    (relay, count)
}

async fn pair(password: &str, scheme: &str) -> Pair {
    let port = ours_testkit::free_port();
    let server = format!(
        r#"{{"inbounds": {{"in": {{"anytls": {{"listen": "127.0.0.1:{port}",
            "users": [{{"name": "alice", "password": "password"}}], "padding_scheme": {scheme},
            "tls": {{"certificate": {cert:?}, "key": {key:?}}}}}}}}},
            "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        cert = text("server.pem"),
        key = text("server.key"),
    );
    let (relay, sessions) = counting_relay(port).await;
    let client = format!(
        r#"{{"outbounds": {{"proxy": {{"anytls": {{"server": "127.0.0.1:{relay}", "password": {password:?}, "tls": {{"sni": "example.com", "insecure": true}}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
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
        sessions,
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
async fn tcp_gets_through_and_the_session_is_used_again() {
    let target = echo_server().await;
    let pair = pair("password", "[]").await;
    // Each connection ends before the next starts, so the fourth runs on a session that carried
    // three streams: past the padded packets and acknowledged by the server each time.
    for size in [5, 3_000_000, 70_000, 1] {
        let mut stream = pair.connect(target).await;
        round_trip(&mut stream, size).await;
        drop(stream);
        // No signal tells the test when the session is back in the pool.
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(
        pair.sessions.load(Ordering::Relaxed),
        1,
        "four connections in turn, one session"
    );
    let (first, second) = tokio::join!(pair.connect(target), pair.connect(target));
    let (mut first, mut second) = (first, second);
    tokio::join!(
        round_trip(&mut first, 200_000),
        round_trip(&mut second, 200_000)
    );
    pair.server.close(&pair.runtime).await;
}

/// Each way goes on after the other ended between two ours ends, though the protocol itself
/// has no half-close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_connection_carries_on() {
    let pair = pair("password", "[]").await;
    ours_testkit::transport::half_close("anytls", true, async |target| pair.connect(target).await)
        .await;
    pair.server.close(&pair.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_scheme_replaces_the_clients() {
    let target = echo_server().await;
    let pair = pair(
        "password",
        r#"["stop=3", "0=10-20", "1=50-60,c,700-800", "2=40-41"]"#,
    )
    .await;
    for size in [9, 100_000, 3] {
        let mut stream = pair.connect(target).await;
        round_trip(&mut stream, size).await;
    }
    pair.server.close(&pair.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_password_gets_nothing() {
    let target = echo_server().await;
    let pair = pair("guess", "[]").await;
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
    let pair = pair("password", "[]").await;
    let options = native(&format!(
        r#"{{"outbounds": {{"proxy": {{"anytls": {{"server": "127.0.0.1:{}", "password": "password", "tls": {{"sni": "example.com", "insecure": true}}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#,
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
    for size in [1usize, 1200, 9000] {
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

/// The services an outbound is built with: the certificate store and the dialers.
fn services_for(certificates: &std::sync::Arc<ours_mod_tls::Certificates>) -> ours_api::Services {
    let mut services = ours_api::Services::of(std::sync::Arc::clone(certificates));
    ours_tls_options::Tls::new(std::sync::Arc::clone(certificates) as _).publish(&mut services);
    ours_config::dial::publish(&mut services, std::sync::Arc::new(ours_mod_dial::Factory));
    services
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_is_held_back() {
    let pair = pair("password", "[]").await;
    ours_testkit::transport::held("anytls", async |target| pair.connect(target).await).await;
    pair.server.close(&pair.runtime).await;
}
