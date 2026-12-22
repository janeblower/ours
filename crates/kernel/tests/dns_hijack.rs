//! Connections answered by the DNS hijack path are connections: the tracker counts them, a
//! statistics reader sees them and a reload policy closes them.

use crate::common;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ours_api::{
    BoxFuture, Destination, Dns, Lookup, Metadata, Network, Outbound, Outbounds, PacketConn, Plan,
    RuleSet, Stream, unavailable,
};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Answers every query with an empty NOERROR, and counts the queries it answered.
struct Answers;

static ANSWERED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl Dns for Answers {
    fn as_any(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }

    fn lookup<'a>(
        &'a self,
        _domain: &'a str,
        _lookup_: Lookup<'a>,
    ) -> BoxFuture<'a, Result<Vec<std::net::IpAddr>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn exchange<'a>(
        &'a self,
        query: &'a [u8],
        _metadata: &'a Metadata,
        _udp: bool,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        // The header's ID and the question count back, as an empty answer.
        let response = [
            &query[0..2],
            &[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0],
            &query[12..],
        ]
        .concat();
        ANSWERED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { Ok(response) })
    }
}

fn dns(
    _sections: &ours_api::config::Blocks,
    _outbounds: &Outbounds<'_>,
    _rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
    _previous: Option<&Arc<dyn Dns>>,
    _plan: &Plan,
    _context: &ours_api::DnsContext,
) -> Result<Arc<dyn Dns>, String> {
    Ok(Arc::new(Answers))
}

/// Never relays, but to a loopback address: a connection routed to it would stay open forever.
struct Unused;

impl Outbound for Unused {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn tag(&self) -> &str {
        "unused"
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            match &metadata.destination {
                Destination::Socket(address) if address.ip().is_loopback() => {
                    tokio::net::TcpStream::connect(address)
                        .await
                        .map(Stream::Tcp)
                }
                _ => std::future::pending().await,
            }
        })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(std::future::pending())
    }
}

/// One rule, `port: 53` with `hijack-dns`, when the configuration says so.
struct Hijack(bool);

impl ours_api::route::Rules for Hijack {
    fn len(&self) -> usize {
        usize::from(self.0)
    }

    fn matches(&self, _index: usize, metadata: &Metadata, _why: Option<&mut String>) -> bool {
        metadata.destination.port() == 53
    }

    fn action(&self, _index: usize) -> &ours_api::route::Action {
        static ACTION: ours_api::route::Action = ours_api::route::Action::HijackDns;
        &ACTION
    }

    fn describe(&self, _index: usize) -> &str {
        ""
    }
}

fn rules(
    sections: &ours_api::config::Blocks,
    _rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
    _host: Option<&Arc<dyn ours_api::host::Host>>,
) -> Result<Arc<dyn ours_api::route::Rules>, String> {
    Ok(Arc::new(Hijack(
        sections.canonical_of("route.rules").is_some(),
    )))
}

const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |_tag, blocks, _cx| match blocks.kind().unwrap_or_default() {
        "direct" => Ok(Arc::new(Unused)),
        other => Err(unavailable("outbound", other, &[])),
    };
static REGISTRY_LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    Module {
        name: "test",
        requires: &[],
        provides: &[
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Rules(rules),
            Provide::Dns(dns),
        ],
    },
];
static REGISTRY: LazyLock<Modules> = LazyLock::new(|| Modules::new(REGISTRY_LIST).unwrap());

fn options(hijack: bool, reload: &str) -> ours_api::config::Config {
    let rule = if hijack {
        r#""rules": [{"port": 53, "action": "hijack-dns"}],"#
    } else {
        ""
    };
    let text = format!(
        r#"{{"outbounds": [{{"type": "direct", "tag": "out"}}],
            "route": {{{rule} "final": "out"}}{reload}}}"#
    );
    common::options(text)
}

fn query(name: &str, id: u16) -> Vec<u8> {
    let mut message = vec![
        id.to_be_bytes()[0],
        id.to_be_bytes()[1],
        0x01,
        0x00,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    for label in name.split('.') {
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.extend_from_slice(&[0, 0, 1, 0, 1]);
    message
}

struct Test {
    runtime: Runtime,
    instance: Instance,
    /// The client side of the last opened connection, kept alive until the test ends it.
    client: Option<tokio::io::DuplexStream>,
}

impl Test {
    async fn start(options: &ours_api::config::Config) -> Test {
        let runtime = Runtime::new(&[]).unwrap();
        let instance = Instance::new(options, &REGISTRY).unwrap();
        instance.start(&runtime).await.unwrap();
        Test {
            runtime,
            instance,
            client: None,
        }
    }

    /// Opens a connection to port 53, sends one framed query and reads the answer; keeps the
    /// client side. Returns the connection's id.
    async fn query(&mut self, name: &str, query_id: u16) -> usize {
        let (mut client, server) = tokio::io::duplex(256);
        let source: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let destination: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let metadata = Metadata::new(
            "in".into(),
            "test",
            Network::Tcp,
            source,
            Destination::Socket(destination),
        );
        let id = metadata.id;
        self.instance
            .dispatcher()
            .route_stream(Stream::Boxed(Box::new(server)), metadata);
        let query = query(name, query_id);
        let framed = [&(query.len() as u16).to_be_bytes()[..], &query].concat();
        client.write_all(&framed).await.unwrap();
        let mut length = [0; 2];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut length))
            .await
            .expect("the hijacked connection answered")
            .unwrap();
        let mut answer = vec![0; usize::from(u16::from_be_bytes(length))];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(
            &answer[..2],
            &query_id.to_be_bytes(),
            "the answer carries the query's id"
        );
        self.client = Some(client);
        id
    }

    /// Waits until the tracker shows the connection with `id`.
    async fn visible(&self, id: usize) -> bool {
        for _ in 0..500 {
            if self.trackered(id) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        false
    }

    fn trackered(&self, id: usize) -> bool {
        let mut found = false;
        self.instance
            .service::<ours_tracker::Tracker>()
            .unwrap()
            .for_each(|connection| {
                found |= connection.metadata.id == id;
            });
        found
    }

    async fn count_until(&self, count: usize) -> usize {
        for _ in 0..500 {
            if self
                .instance
                .service::<ours_tracker::Tracker>()
                .unwrap()
                .len()
                == count
            {
                return count;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        self.instance
            .service::<ours_tracker::Tracker>()
            .unwrap()
            .len()
    }
}

#[tokio::test]
async fn a_hijacked_connection_is_visible_in_the_tracker() {
    let mut test = Test::start(&options(true, "")).await;
    let id = test.query("example.com", 7).await;
    assert!(
        test.visible(id).await,
        "a hijacked connection is visible while it is live"
    );
    assert_eq!(
        test.instance
            .service::<ours_tracker::Tracker>()
            .unwrap()
            .len(),
        1
    );
    let mut outbound = None;
    test.instance
        .service::<ours_tracker::Tracker>()
        .unwrap()
        .for_each(|connection| {
            if connection.metadata.id == id {
                outbound = Some(connection.outbound.tag().to_string());
            }
        });
    assert_eq!(
        outbound.as_deref(),
        Some("dns-out"),
        "the DNS path answered it, not an outbound"
    );
}

#[tokio::test]
async fn a_reload_policy_closes_a_hijacked_connection() {
    let mut test = Test::start(&options(true, "")).await;
    let id = test.query("example.com", 11).await;
    assert!(test.visible(id).await);

    // `close` closes every live connection a reload concerns, the hijacked one among them.
    let reloaded = test
        .instance
        .reload(
            &options(true, r#", "reload": {"connections": "close"}"#),
            &REGISTRY,
            &test.runtime,
        )
        .await
        .unwrap();
    assert_eq!(
        (reloaded.closed, reloaded.kept),
        (1, 0),
        "the hijacked connection was closed"
    );
    let mut buffer = [0; 1];
    let mut client = test.client.take().unwrap();
    let closed = tokio::time::timeout(Duration::from_millis(500), client.read(&mut buffer)).await;
    assert!(
        matches!(closed, Ok(Ok(0))),
        "the client sees the connection gone"
    );
    assert_eq!(test.count_until(0).await, 0);
}

#[tokio::test]
async fn a_connection_that_is_not_hijacked_is_not_counted_as_dns() {
    let test = Test::start(&options(false, "")).await;
    let (mut client, server) = tokio::io::duplex(64);
    let metadata = Metadata::new(
        "in".into(),
        "test",
        Network::Tcp,
        "192.0.2.1:1000".parse().unwrap(),
        Destination::Socket("192.0.2.53:53".parse().unwrap()),
    );
    let id = metadata.id;
    test.instance
        .dispatcher()
        .route_stream(Stream::Boxed(Box::new(server)), metadata);
    assert!(test.visible(id).await);
    let mut tag = None;
    test.instance
        .service::<ours_tracker::Tracker>()
        .unwrap()
        .for_each(|connection| {
            if connection.metadata.id == id {
                tag = Some(connection.outbound.tag().to_string());
            }
        });
    assert_eq!(
        tag.as_deref(),
        Some("unused"),
        "it went to the configured outbound"
    );
    let _ = client.write_all(b"x").await;
}

#[tokio::test]
async fn a_query_never_finished_is_let_go() {
    let test = Test::start(&options(true, "")).await;
    let (mut client, server) = tokio::io::duplex(256);
    let metadata = Metadata::new(
        "in".into(),
        "test",
        Network::Tcp,
        "192.0.2.1:1000".parse().unwrap(),
        Destination::Socket("192.0.2.53:53".parse().unwrap()),
    );
    let id = metadata.id;
    test.instance
        .dispatcher()
        .route_stream(Stream::Boxed(Box::new(server)), metadata);
    client.write_all(&[0, 100, 1, 2]).await.unwrap();
    assert!(test.visible(id).await, "the connection is tracked");
    let started = std::time::Instant::now();
    while test.trackered(id) && started.elapsed() < Duration::from_secs(15) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !test.trackered(id),
        "a query announced and not sent still holds the connection after {:?}",
        started.elapsed()
    );
    drop(client);
}

#[tokio::test]
async fn a_reload_policy_closes_a_connection_an_inbound_relays_itself() {
    let mut test = Test::start(&options(false, "")).await;
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metadata = Metadata::new(
        "in".into(),
        "test",
        Network::Tcp,
        "192.0.2.1:1000".parse().unwrap(),
        Destination::Socket(origin.local_addr().unwrap()),
    );
    let mut connected = tokio::time::timeout(
        Duration::from_secs(5),
        test.instance.dispatcher().connect(metadata),
    )
    .await
    .expect("connect")
    .unwrap_or_else(|_| panic!("connect was rejected"));
    let _accepted = tokio::time::timeout(Duration::from_secs(5), origin.accept())
        .await
        .expect("accept")
        .unwrap();
    let reloaded = tokio::time::timeout(
        Duration::from_secs(5),
        test.instance.reload(
            &options(false, r#", "reload": {"connections": "close"}"#),
            &REGISTRY,
            &test.runtime,
        ),
    )
    .await
    .expect("reload")
    .unwrap();
    assert_eq!((reloaded.closed, reloaded.kept), (1, 0));
    let read = tokio::time::timeout(
        Duration::from_millis(500),
        connected.stream.read(&mut [0; 1]),
    )
    .await;
    assert!(
        matches!(read, Ok(Err(_))),
        "the closed connection still reads: {read:?}"
    );
}
