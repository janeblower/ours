//! Two instances in one process keep what each holds apart: the mark their sockets carry, the
//! time their certificates are checked at and the budget their QUIC windows grow from.

use std::path::Path;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use ours_api::{Destination, Metadata, Module, Network, Stream};
use ours_codec::types::Listable;
use ours_kernel::{Instance, Modules};
use ours_ntp_wire::ClockOffset;
use ours_runtime::quic_budget::QuicWindowBudget;
use ours_tls_options::{InboundTLSOptions, OutboundTLSOptions, Tls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    ours_mod_direct::MODULE,
];

static MODULES: LazyLock<Modules> = LazyLock::new(|| Modules::new(LIST).unwrap());

const CONFIG: &str =
    r#"{"outbounds": {"out": {"direct": null}}, "route": {"final": {"outbound": "out"}}}"#;

fn instance() -> Instance {
    Instance::new(
        &ours_testkit::config(CONFIG.as_bytes(), &MODULES.decoders()),
        &MODULES,
    )
    .unwrap()
}

/// The mark a connection of `instance` to `to` carries, or the error that names it where the
/// process may not set marks.
async fn mark(instance: &Instance, to: std::net::SocketAddr) -> Result<u32, String> {
    let metadata = Metadata::new(
        "test".into(),
        "test",
        Network::Tcp,
        "127.0.0.1:0".parse().unwrap(),
        Destination::from(to),
    );
    match instance.outbounds()["out"].connect_stream(&metadata).await {
        Ok(Stream::Tcp(tcp)) => {
            Ok(nix::sys::socket::getsockopt(&tcp, nix::sys::socket::sockopt::Mark).unwrap())
        }
        Ok(_) => Err("not a TCP stream".to_string()),
        Err(error) => Err(error.to_string()),
    }
}

fn text(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../modules/system/tls/tests/data")
            .join(name),
    )
    .unwrap()
}

/// A TLS handshake of a client of `instance` with a server whose certificate is valid from
/// 2026-11-02.
async fn handshake(instance: &Instance) -> std::io::Result<()> {
    let server = ours_mod_tls::Server::new(&InboundTLSOptions {
        enabled: true,
        certificate: Listable(vec![text("server.pem")]),
        key: Listable(vec![text("server.key")]),
        ..Default::default()
    })
    .unwrap();
    let client = instance
        .service::<Tls>()
        .unwrap()
        .client(
            &OutboundTLSOptions {
                enabled: true,
                server_name: "example.com".to_string(),
                certificate: Listable(vec![text("ca.pem")]),
                ..Default::default()
            },
            "",
        )
        .unwrap();
    let (near, far) = tokio::io::duplex(64 * 1024);
    let serving = async {
        let mut stream = server.accept(far).await?;
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await?;
        stream.write_all(&buf).await?;
        stream.flush().await
    };
    let connecting = async {
        let mut stream = client.connect(Stream::Boxed(Box::new(near))).await?;
        stream.write_all(b"hi").await?;
        stream.flush().await?;
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.map(drop)
    };
    let (served, connected) = tokio::join!(serving, connecting);
    connected.and(served)
}

#[tokio::test]
async fn two_instances_keep_their_marks_clocks_and_budgets() {
    let (one, other) = (instance(), instance());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = listener.local_addr().unwrap();
    tokio::spawn(async move { while listener.accept().await.is_ok() {} });
    one.own_mark().set(0x40);
    other.own_mark().set(0x80);
    match (mark(&one, to).await, mark(&other, to).await) {
        (Ok(one), Ok(other)) => assert_eq!((one, other), (0x40, 0x80)),
        (Err(one), Err(other)) => {
            assert!(one.contains("set fwmark 64:"), "{one}");
            assert!(other.contains("set fwmark 128:"), "{other}");
        }
        (one, other) => panic!("one {one:?}, other {other:?}"),
    }

    let behind = Duration::from_secs(10 * 365 * 86400);
    one.clock()
        .set_offset(ClockOffset::from_nanos(-(behind.as_nanos() as i128)));
    let error = handshake(&one)
        .await
        .expect_err("a certificate not valid yet at the instance's time was accepted");
    assert!(error.to_string().contains("not valid before"), "{error}");
    handshake(&other)
        .await
        .unwrap_or_else(|error| panic!("the other instance's clock moved: {error}"));

    let budget = |instance: &Instance| instance.service::<QuicWindowBudget>().unwrap();
    assert!(!Arc::ptr_eq(&budget(&one), &budget(&other)));
    let seen = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let watcher = Arc::clone(&seen);
    budget(&one).watch(Box::new(move |bytes| {
        watcher.store(bytes, std::sync::atomic::Ordering::Relaxed)
    }));
    budget(&other).set(Some(1 << 20));
    assert_ne!(seen.load(std::sync::atomic::Ordering::Relaxed), 1 << 20);
    budget(&one).set(Some(2 << 20));
    assert_eq!(seen.load(std::sync::atomic::Ordering::Relaxed), 2 << 20);
}
