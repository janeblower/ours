//! TUIC end to end on loopback: a server instance whose inbound relays through `direct`, and a
//! client instance whose outbound reaches it over QUIC, for TCP and for UDP in every relay
//! mode, with a wrong password refused.

use ours_testkit::transport::{echo_server, round_trip, udp_echo};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use std::sync::{Arc, LazyLock};

use ours_api::Module;
use ours_api::{Metadata, Network, Stream};
use ours_kernel::{Instance, Modules, Runtime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static REGISTRY_LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    ours_mod_router::MODULE,
    ours_mod_dns::MODULE,
    ours_mod_direct::OUTBOUND,
    ours_mod_tuic::INBOUND,
    ours_mod_tuic::OUTBOUND,
];
static REGISTRY: LazyLock<Modules> = LazyLock::new(|| Modules::new(REGISTRY_LIST).unwrap());

/// A sing-box configuration as the runtime takes it: converted to the native one and loaded
/// with the decoders of the test's modules.
fn native(json: &str) -> ours_api::config::Config {
    ours_testkit::config(json, &REGISTRY.decoders())
}

fn text(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../system/tls/tests/data")
            .join(name),
    )
    .unwrap()
}

const UUID: &str = "a3482e88-686a-4a58-8126-99c9df64b7bf";

struct Pair {
    runtime: Runtime,
    server: Instance,
    client: Instance,
    port: u16,
}

fn client_options(port: u16, password: &str, extra: &str) -> ours_api::config::Config {
    let client = format!(
        r#"{{"outbounds": {{"proxy": {{"tuic": {{"server": "127.0.0.1:{port}", {extra} "uuid": "{UUID}", "password": {password:?},
            "tls": {{"sni": "example.com", "insecure": true}}}}}}}}, "route": {{"final": {{"outbound": "proxy"}}}}}}"#
    );
    native(&client)
}

async fn pair(password: &str, extra: &str) -> Pair {
    let port = ours_testkit::free_port();
    let server = format!(
        r#"{{"inbounds": {{"in": {{"tuic": {{"listen": "127.0.0.1:{port}", "users": [{{"name": "alice", "uuid": "{UUID}", "password": "password"}}], "congestion_control": "bbr", "tls": {{"certificate": {cert:?}, "key": {key:?}}}}}}}}}, "outbounds": {{"direct": {{"direct": null}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#,
        cert = text("server.pem"),
        key = text("server.key"),
    );
    let server = Instance::new(&native(&server), &REGISTRY).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    server.start(&runtime).await.unwrap();
    let client = Instance::new(&client_options(port, password, extra), &REGISTRY).unwrap();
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
async fn tcp_gets_through() {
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
async fn a_wrong_password_gets_nothing() {
    let target = echo_server().await;
    let pair = pair("guess", "").await;
    let mut stream = pair.connect(target).await;
    let _ = stream.write_all(b"hello").await;
    let mut buf = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
        .await
        .expect("the refused connection did not end")
    {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("{n} bytes came back from a refused connection"),
    }
    pair.server.close(&pair.runtime).await;
}

/// A stream asked for ahead of the authentication waits for it: it is served once the token is
/// right, and never when it is wrong, repeated or does not come in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_is_served_to_an_authenticated_client_only() {
    use ours_mod_tuic::protocol;
    let target = echo_server().await;
    let pair = pair("password", "").await;
    let certificates = ours_mod_tls::Certificates::new(None).unwrap();
    let options = ours_tls_options::OutboundTLSOptions {
        server_name: "example.com".to_string(),
        insecure: true,
        ..Default::default()
    };
    let config = ours_quic::tls::Factory::new(certificates)
        .client(&options, "example.com", &[])
        .unwrap()
        .config(Arc::new(ours_quic::TransportConfig::default()))
        .unwrap();
    let mut endpoint = ours_quic::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    let known = protocol::parse_uuid(UUID).unwrap();
    for (case, uuid, passwords, served) in [
        ("authenticated", known, &["password"][..], true),
        ("no authentication", known, &[], false),
        ("another password", known, &["guess"], false),
        ("another user", [7; 16], &["password"], false),
        (
            "authenticated twice",
            known,
            &["password", "password"],
            false,
        ),
    ] {
        let connection = endpoint
            .connect(([127, 0, 0, 1], pair.port).into(), "example.com")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut receive) = connection.open_bi().await.unwrap();
        let request = protocol::connect(&target.into()).unwrap();
        send.write_all(&request).await.unwrap();
        for password in passwords {
            let token = protocol::token(&connection, &uuid, password).unwrap();
            let mut auth = connection.open_uni().await.unwrap();
            auth.write_all(&protocol::authenticate(&uuid, &token))
                .await
                .unwrap();
            auth.finish().unwrap();
        }
        if served {
            send.write_all(b"hello").await.unwrap();
            let mut back = [0; 5];
            let echo = ours_quic::RecvStream::read_exact(&mut receive, &mut back);
            tokio::time::timeout(Duration::from_secs(5), echo)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&back, b"hello");
        } else {
            tokio::time::timeout(Duration::from_secs(10), connection.closed())
                .await
                .unwrap_or_else(|_| panic!("{case}: the connection is kept"));
        }
        connection.close(0u32.into(), b"");
    }
    pair.server.close(&pair.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_gets_through_in_every_relay_mode() {
    let address = udp_echo().await;
    let pair = pair("password", "").await;
    for mode in [
        r#""relay": "native","#,
        r#""relay": "quic","#,
        r#""relay": "stream","#,
    ] {
        let options = client_options(pair.port, "password", mode);
        let certificates = ours_mod_tls::Certificates::new(None).unwrap();
        let cx = ours_api::Context {
            default_mark: 0,
            dns: &ours_api::DnsCell::new(),
            services: &services_for(&certificates),
            host: None,
        };
        let blocks = &options.outbounds[0].1;
        let outbound =
            ours_mod_tuic::build_outbound("proxy", blocks.protocol().unwrap(), blocks, &cx)
                .unwrap();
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
            .unwrap_or_else(|_| panic!("{mode} {size}: no answer"))
            .unwrap();
            assert_eq!(
                (back.len(), from),
                (size, address.into()),
                "{mode} packet of {size} bytes"
            );
            assert!(
                back.iter().all(|&byte| byte == size as u8),
                "{mode} packet of {size} bytes differs"
            );
        }
    }
    pair.server.close(&pair.runtime).await;
}

/// The services an outbound is built with: QUIC TLS over the certificate store and the dialers.
fn services_for(certificates: &std::sync::Arc<ours_mod_tls::Certificates>) -> ours_api::Services {
    let mut services = ours_api::Services::new();
    ours_quic::tls::Factory::new(std::sync::Arc::clone(certificates) as _).publish(&mut services);
    ours_config::dial::publish(&mut services, std::sync::Arc::new(ours_mod_dial::Factory));
    services
}

/// Each way of a stream goes on after the other ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_half_closed_connection_carries_on() {
    let pair = pair("password", "").await;
    ours_testkit::transport::half_close("tuic", true, async |target| pair.connect(target).await)
        .await;
    pair.server.close(&pair.runtime).await;
}

/// Neither way queues more than a bound when its reader stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_is_held_back() {
    let pair = pair("password", "").await;
    ours_testkit::transport::held("tuic", async |target| pair.connect(target).await).await;
    pair.server.close(&pair.runtime).await;
}
