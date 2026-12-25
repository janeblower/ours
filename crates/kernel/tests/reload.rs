//! Reloading a running instance: what is rebuilt, what keeps running, and which live connections
//! the reload policies close.

use crate::common;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ours_api::dispatch::Why;
use ours_api::{
    BoxFuture, Dispatch, Inbound, Metadata, Network, Outbound, PacketConn, ShardInfo,
    SocketIdentity, Stream, unavailable,
};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use tokio::io::{AsyncReadExt, DuplexStream};

/// Never connects, so a connection routed to it stays live until something closes it.
struct Pending(String, Arc<ours_api::host::HostCell>);

impl Pending {
    fn new(tag: &str) -> Self {
        let host = Arc::new(ours_api::host::HostCell::default());
        HOSTS
            .lock()
            .unwrap()
            .insert(tag.to_string(), Arc::downgrade(&host));
        Self(tag.to_string(), host)
    }
}

impl Outbound for Pending {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn tag(&self) -> &str {
        &self.0
    }

    fn connect_stream<'a>(&'a self, _metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(std::future::pending())
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(std::future::pending())
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        Some(&self.1)
    }
}

/// The host settings each test outbound reads, by tag.
static HOSTS: LazyLock<Mutex<HashMap<String, std::sync::Weak<ours_api::host::HostCell>>>> =
    LazyLock::new(Default::default);

fn host_of(tag: &str) -> Option<String> {
    HOSTS
        .lock()
        .unwrap()
        .get(tag)
        .and_then(std::sync::Weak::upgrade)
        .and_then(|cell| cell.get())
        .unwrap_or_else(|| panic!("outbound `{tag}` was never handed a host"))
        .options()
        .default_interface
        .clone()
}

/// Events of every test; each test's inbound tags start with its own prefix.
static EVENTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Fails to start when its tag contains `broken`, carries its connections when it contains
/// `carrier`.
struct Recorded(String, Option<bool>, Option<SocketIdentity>);

impl Inbound for Recorded {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.2.clone()
    }

    fn udp_listener_fragmentation(&self) -> Option<bool> {
        self.1
    }

    fn start(
        &self,
        _dispatcher: Arc<dyn Dispatch>,
        _shard: &ShardInfo,
        _sockets: &ours_api::shard::Handover,
    ) -> io::Result<()> {
        if self.0.contains("broken") {
            return Err(io::Error::other("address in use"));
        }
        EVENTS.lock().unwrap().push(format!("start {}", self.0));
        Ok(())
    }

    fn carries_connections(&self) -> bool {
        self.0.contains("carrier")
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        EVENTS.lock().unwrap().push(format!("close {}", self.0));
        Box::pin(async {})
    }
}

fn events(prefix: &str) -> Vec<String> {
    let mut events = EVENTS.lock().unwrap();
    let (mine, others) = events
        .drain(..)
        .partition(|event: &String| event.split(' ').nth(1).unwrap().starts_with(prefix));
    *events = others;
    mine
}

/// The socket a test inbound listens on, as a listening module reports it.
fn identity(blocks: &ours_api::config::Blocks) -> Option<SocketIdentity> {
    let Some(ours_json::Value::Object(members)) = blocks.canonical_of("direct") else {
        return None;
    };
    let member = |key: &str| {
        members
            .iter()
            .find(|member| member.key == key)
            .map(|member| &member.value.value)
    };
    let address = match member("listen") {
        Some(ours_json::Value::String(address)) => address.clone(),
        _ => String::new(),
    };
    let port = match member("listen_port") {
        Some(ours_json::Value::Number(port)) => port.as_str().parse().unwrap_or(0),
        _ => 0,
    };
    (!address.is_empty() || port != 0).then(|| SocketIdentity {
        address,
        port,
        ..SocketIdentity::default()
    })
}

fn registry_inbound(
    tag: &str,
    blocks: &ours_api::config::Blocks,
) -> Result<Arc<dyn ours_api::Inbound>, String> {
    match blocks.kind().unwrap_or_default() {
        "direct" => {
            let fragmentation =
                match blocks.canonical_of("direct") {
                    Some(ours_json::Value::Object(members)) => members.iter().find_map(|member| {
                        match (&*member.key, &member.value.value) {
                            ("udp_fragment", ours_json::Value::Bool(fragment)) => Some(*fragment),
                            _ => None,
                        }
                    }),
                    _ => None,
                };
            Ok(Arc::new(Recorded(
                tag.to_string(),
                fragmentation,
                identity(blocks),
            )))
        }
        other => Err(unavailable("inbound", other, &["direct"])),
    }
}
const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, _cx| match blocks.kind().unwrap_or_default() {
        "direct" => Ok(Arc::new(Pending::new(tag))),
        other => Err(unavailable("outbound", other, &["direct"])),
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
            Provide::Inbound {
                key: "direct",
                decode: ours_config::listener::<ours_config::options::DirectInboundOptions>,
                build: |tag, blocks, _| registry_inbound(tag, blocks),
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

struct Test {
    runtime: Runtime,
    instance: Instance,
}

impl Test {
    async fn start(config: &str) -> Test {
        let runtime = Runtime::new(&[]).unwrap();
        let instance = Instance::new(&options(config), &REGISTRY).unwrap();
        instance.start(&runtime).await.unwrap();
        Test { runtime, instance }
    }

    async fn reload(&mut self, config: &str) -> Result<ours_kernel::Reloaded, String> {
        let result = self
            .instance
            .reload(&options(config), &REGISTRY, &self.runtime)
            .await;
        // Let aborted connections' tasks be dropped.
        tokio::task::yield_now().await;
        result
    }

    /// Opens a connection from the inbound `inbound` and waits until it is routed; returns the
    /// client side.
    async fn connect(&self, inbound: &str) -> Client {
        self.connect_as(inbound, None).await
    }

    /// As `connect`, of the user the inbound authenticated.
    async fn connect_as(&self, inbound: &str, user: Option<&str>) -> Client {
        let (client, server) = tokio::io::duplex(64);
        let source: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let destination: SocketAddr = "198.51.100.1:80".parse().unwrap();
        let mut metadata = Metadata::new(
            inbound.into(),
            "test",
            Network::Tcp,
            source,
            destination.into(),
        );
        if let Some(user) = user {
            metadata.set_user(Some(user.into()), Default::default());
        }
        let id = metadata.id;
        self.instance
            .dispatcher()
            .route_stream(Stream::Boxed(Box::new(server)), metadata);
        let client = Client { id, side: client };
        for _ in 0..1000 {
            if self.outbound_of(&client).is_some() {
                return client;
            }
            tokio::task::yield_now().await;
        }
        panic!("connection {} was not routed", client.id)
    }

    /// The outbound a live connection goes through.
    fn outbound_of(&self, client: &Client) -> Option<String> {
        let mut found = None;
        self.instance
            .service::<ours_tracker::Tracker>()
            .unwrap()
            .for_each(|connection| {
                if connection.metadata.id == client.id {
                    found = Some(connection.outbound.tag().to_string());
                }
            });
        found
    }
}

struct Client {
    id: usize,
    side: DuplexStream,
}

impl Client {
    /// Whether the proxy side of the connection is gone.
    async fn closed(&mut self) -> bool {
        let mut buf = [0; 1];
        matches!(
            tokio::time::timeout(Duration::from_millis(50), self.side.read(&mut buf)).await,
            Ok(Ok(0))
        )
    }
}

fn options(text: &str) -> ours_api::config::Config {
    common::options(text)
}

/// A configuration with inbound `<prefix>-in`, outbounds `a` and `b` and `route.final` set to
/// `final`; `extra` goes at the top level, `a` and `b` into the outbounds.
fn config(prefix: &str, r#final: &str, extra: &str, a: &str, b: &str) -> String {
    format!(
        r#"{{
            "inbounds": [{{"type": "direct", "tag": "{prefix}-in"}}],
            "outbounds": [{{"type": "direct", "tag": "a"{a}}}, {{"type": "direct", "tag": "b"{b}}}],
            "route": {{"final": "{final}"}}
            {extra}
        }}"#
    )
}

#[tokio::test]
async fn connections_through_an_unchanged_outbound_stay() {
    let mut test = Test::start(&config("stay", "a", "", "", "")).await;
    let mut client = test.connect("stay-in").await;
    events("stay");
    let reloaded = test
        .reload(&config("stay", "a", "", "", r#", "connect_timeout": "1s""#))
        .await
        .unwrap();
    assert_eq!((reloaded.closed, reloaded.kept), (0, 1));
    assert!(!client.closed().await);
    assert_eq!(test.outbound_of(&client).as_deref(), Some("a"));
    assert!(
        events("stay").is_empty(),
        "the inbound did not change, so it keeps running"
    );
}

#[tokio::test]
async fn reroute_changed_closes_connections_whose_outbound_changed_or_was_rebuilt() {
    let mut test = Test::start(&config("reroute", "a", "", "", "")).await;
    let mut client = test.connect("reroute-in").await;
    let reloaded = test
        .reload(&config(
            "reroute",
            "a",
            "",
            r#", "connect_timeout": "1s""#,
            "",
        ))
        .await
        .unwrap();
    assert_eq!((reloaded.closed, reloaded.kept), (1, 0), "a was rebuilt");
    assert!(client.closed().await);

    let mut client = test.connect("reroute-in").await;
    test.reload(&config(
        "reroute",
        "b",
        "",
        r#", "connect_timeout": "1s""#,
        "",
    ))
    .await
    .unwrap();
    assert!(client.closed().await, "the route now goes to b");
    let client = test.connect("reroute-in").await;
    assert_eq!(test.outbound_of(&client).as_deref(), Some("b"));
}

#[tokio::test]
async fn keep_and_close_apply_whatever_changed() {
    let keep = r#", "reload": {"connections": "keep"}"#;
    let mut test = Test::start(&config("global", "a", "", "", "")).await;
    let mut client = test.connect("global-in").await;
    test.reload(&config("global", "b", keep, "", ""))
        .await
        .unwrap();
    assert!(!client.closed().await);
    assert_eq!(
        test.outbound_of(&client).as_deref(),
        Some("a"),
        "kept on the outbound it was opened through"
    );

    let close = r#", "reload": {"connections": "close"}"#;
    let reloaded = test
        .reload(&config("global", "b", close, "", ""))
        .await
        .unwrap();
    assert!(
        reloaded.plan.is_empty(),
        "the reload section is not a component"
    );
    assert!(client.closed().await);
}

#[tokio::test]
async fn the_policy_of_the_new_outbound_comes_before_the_inbound_and_the_default() {
    let close = r#", "reload": {"connections": "close"}"#;
    let keep = r#", "reload": "keep""#;
    let with_inbound = |policy: &str, r#final: &str, b: &str| {
        config("order", r#final, close, "", b).replace(
            r#""tag": "order-in""#,
            &format!(r#""tag": "order-in"{policy}"#),
        )
    };

    let mut test = Test::start(&with_inbound("", "a", "")).await;
    let mut client = test.connect("order-in").await;
    test.reload(&with_inbound(keep, "a", "")).await.unwrap();
    assert!(
        !client.closed().await,
        "the inbound's keep comes before the default close"
    );

    test.reload(&with_inbound(r#", "reload": "close""#, "b", keep))
        .await
        .unwrap();
    assert!(
        !client.closed().await,
        "b, where the connection would go now, keeps it"
    );

    test.reload(&with_inbound(keep, "b", r#", "reload": "close""#))
        .await
        .unwrap();
    assert!(
        client.closed().await,
        "b's close comes before the inbound's keep"
    );
}

/// The impact of `config` as `preview` sees it and as the reload then finds it.
async fn impact(test: &mut Test, config: &str) -> (usize, usize, [usize; Why::ALL.len()]) {
    let (_, impact) = test
        .instance
        .preview_reload(&options(config), &REGISTRY)
        .unwrap();
    let reloaded = test.reload(config).await.unwrap();
    assert_eq!(
        (impact.closed, impact.kept),
        (reloaded.closed, reloaded.kept),
        "the preview and the reload agree"
    );
    assert_eq!(impact.by.iter().sum::<usize>(), impact.closed);
    let closing = impact.examples.iter().take(impact.closed);
    assert!(
        closing
            .map(|example| example.action)
            .all(|action| action.starts_with("close")),
        "those closed come first"
    );
    (impact.closed, impact.kept, impact.by)
}

#[tokio::test]
async fn a_removed_or_changed_user_loses_the_connections_whatever_the_policy() {
    let config = |inbounds: &str| {
        format!(
            r#"{{"inbounds": [{inbounds}], "outbounds": [{{"type": "direct", "tag": "a"}}],
                "reload": {{"connections": "keep"}}}}"#
        )
    };
    let with = |users: &str| {
        config(&format!(
            r#"{{"type": "direct", "tag": "users-in", "users": [{users}]}}, {{"type": "direct", "tag": "users-other"}}"#
        ))
    };
    let (alice, bob, nameless) = (
        r#"{"name": "alice", "password": "1"}"#,
        r#"{"username": "bob", "password": "2"}"#,
        r#"{"password": "3"}"#,
    );
    let mut test = Test::start(&with(&format!("{alice}, {bob}, {nameless}"))).await;
    let mut of_alice = test.connect_as("users-in", Some("alice")).await;
    let mut of_bob = test.connect_as("users-in", Some("bob")).await;
    let mut of_nameless = test.connect("users-in").await;
    let mut namesake = test.connect_as("users-other", Some("alice")).await;

    let user = |count| [0, count, 0, 0, 0];
    let rekeyed = with(&format!(
        r#"{bob}, {{"name": "alice", "password": "new"}}, {nameless}"#
    ));
    assert_eq!(impact(&mut test, &rekeyed).await, (1, 3, user(1)));
    assert!(of_alice.closed().await, "alice's key is another");
    let mut of_alice = test.connect_as("users-in", Some("alice")).await;

    assert_eq!(
        impact(&mut test, &with(&format!("{bob}, {nameless}"))).await,
        (1, 3, user(1))
    );
    assert!(of_alice.closed().await, "alice is gone");
    assert!(!of_nameless.closed().await);

    assert_eq!(impact(&mut test, &with(bob)).await, (1, 2, user(1)));
    assert!(of_nameless.closed().await, "a user without a name is gone");
    assert!(!of_bob.closed().await);

    let without = config(r#"{"type": "direct", "tag": "users-new"}"#);
    assert_eq!(impact(&mut test, &without).await, (1, 1, user(1)));
    assert!(of_bob.closed().await, "bob went with the inbound");
    assert!(
        !namesake.closed().await,
        "an inbound without users revokes nothing by going away"
    );
}

#[tokio::test]
async fn an_inbound_that_carries_its_connections_takes_them_with_it() {
    let config = |port: u16| {
        format!(
            r#"{{"inbounds": [{{"type": "direct", "tag": "quic-carrier", "listen_port": {port}}}, {{"type": "direct", "tag": "quic-plain", "listen_port": 1{port}}}],
                "outbounds": [{{"type": "direct", "tag": "a"}}], "reload": {{"connections": "keep"}}}}"#
        )
    };
    let mut test = Test::start(&config(1)).await;
    let mut carried = test.connect("quic-carrier").await;
    let mut plain = test.connect("quic-plain").await;
    assert_eq!(impact(&mut test, &config(1)).await, (0, 2, [0; 5]));
    assert_eq!(impact(&mut test, &config(2)).await, (1, 1, [1, 0, 0, 0, 0]));
    assert!(carried.closed().await);
    assert!(!plain.closed().await);
}

#[tokio::test]
async fn a_configuration_that_fails_to_build_changes_nothing() {
    let mut test = Test::start(&config("bad", "a", "", "", "")).await;
    let mut client = test.connect("bad-in").await;
    events("bad");
    let broken = config("bad", "b", "", "", "").replace(
        r#""type": "direct", "tag": "b""#,
        r#""type": "socks", "tag": "b", "server": "x""#,
    );
    assert_eq!(
        test.reload(&broken).await.unwrap_err(),
        "outbound `b`: outbound type `socks` is not implemented yet; available: direct"
    );
    assert!(!client.closed().await);
    let client = test.connect("bad-in").await;
    assert_eq!(test.outbound_of(&client).as_deref(), Some("a"));
    assert!(events("bad").is_empty());
}

#[tokio::test]
async fn changed_inbounds_close_before_their_successors_open() {
    let two = r#"{"inbounds": [{"type": "direct", "tag": "swap-kept"}, {"type": "direct", "tag": "swap-changed"}, {"type": "direct", "tag": "swap-removed"}]}"#;
    let mut test = Test::start(two).await;
    events("swap");
    let next = r#"{"inbounds": [
        {"type": "direct", "tag": "swap-kept"},
        {"type": "direct", "tag": "swap-changed", "listen_port": 1},
        {"type": "direct", "tag": "swap-added"}
    ]}"#;
    let reloaded = test.reload(next).await.unwrap();
    assert_eq!(
        events("swap"),
        [
            "close swap-removed",
            "close swap-changed",
            "start swap-changed",
            "start swap-added"
        ]
    );
    assert_eq!(reloaded.plan.changes.len(), 3);
}

#[tokio::test]
async fn changing_the_udp_fragmentation_policy_reopens_the_listener() {
    let original = r#"{"inbounds": [
        {"type": "direct", "tag": "fragment-in", "listen": "127.0.0.1",
         "listen_port": 8080, "udp_fragment": false}
    ]}"#;
    let mut test = Test::start(original).await;
    assert_eq!(events("fragment"), ["start fragment-in"]);

    let changed = original.replace("false", "true");
    test.reload(&changed).await.unwrap();
    assert_eq!(
        events("fragment"),
        ["close fragment-in", "start fragment-in"]
    );
}

#[tokio::test]
async fn a_reload_and_its_revert_end_where_they_started() {
    let a = config("revert", "a", "", "", "");
    let b = config("revert", "b", "", r#", "connect_timeout": "1s""#, "").replace(
        r#""tag": "revert-in""#,
        r#""tag": "revert-in", "listen_port": 1"#,
    );
    let mut test = Test::start(&a).await;
    events("revert");
    test.reload(&b).await.unwrap();
    test.reload(&a).await.unwrap();
    assert_eq!(
        events("revert"),
        [
            "close revert-in",
            "start revert-in",
            "close revert-in",
            "start revert-in"
        ]
    );
    let mut client = test.connect("revert-in").await;
    assert_eq!(test.outbound_of(&client).as_deref(), Some("a"));
    let reloaded = test.reload(&a).await.unwrap();
    assert!(
        reloaded.plan.is_empty(),
        "what runs after the revert is A again"
    );
    assert!(!client.closed().await);
    assert!(events("revert").is_empty());
}

#[tokio::test]
async fn an_inbound_that_fails_to_open_brings_back_the_ones_it_replaced() {
    let mut test = Test::start(&config("restore", "a", "", "", "")).await;
    let mut client = test.connect("restore-in").await;
    events("restore");
    let next = config("restore", "b", "", "", "")
        .replace(r#""tag": "restore-in""#, r#""tag": "restore-in-broken""#);
    assert_eq!(
        test.reload(&next).await.unwrap_err(),
        "start inbound/direct[restore-in-broken]: address in use"
    );
    // The failing successor is closed, as it may have opened part of a shard before failing;
    // the address it would have taken over goes back to the inbound that had it.
    assert_eq!(
        events("restore"),
        [
            "close restore-in",
            "close restore-in-broken",
            "start restore-in"
        ]
    );
    assert!(!client.closed().await, "the routing did not change");
    let client = test.connect("restore-in").await;
    assert_eq!(test.outbound_of(&client).as_deref(), Some("a"));
}

#[tokio::test]
async fn a_preview_opens_no_cache_file() {
    let path = std::env::temp_dir().join(format!("ours-preview-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    let test = Test::start(&config("pcache", "a", "", "", "")).await;
    let cache = format!(r#", "cache": {{"path": "{}"}}"#, path.display());
    test.instance
        .preview_reload(&options(&config("pcache", "a", &cache, "", "")), &REGISTRY)
        .unwrap();
    assert!(!path.exists(), "the preview created {}", path.display());
}

#[tokio::test]
async fn a_failed_reload_leaves_no_cache_directory() {
    let path = std::env::temp_dir().join(format!("ours-failed-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    let mut test = Test::start(&config("fcache", "a", "", "", "")).await;
    let cache = format!(r#", "cache": {{"path": "{}"}}"#, path.display());
    let broken = config("fcache", "b", &cache, "", "").replace(
        r#""type": "direct", "tag": "b""#,
        r#""type": "socks", "tag": "b", "server": "x""#,
    );
    assert!(test.reload(&broken).await.is_err());
    assert!(!path.exists(), "the failed reload left {}", path.display());
}

#[tokio::test]
async fn the_cache_file_moves_with_its_options_and_keeps_its_lock() {
    let path = std::env::temp_dir().join(format!("ours-reload-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    let cache = |options: &str| format!(r#", "cache": {{"path": "{}"{options}}}"#, path.display());
    let mut test = Test::start(&config("cache", "a", &cache(""), "", "")).await;
    test.reload(&config(
        "cache",
        "a",
        &cache(r#", "cache_id": "x""#),
        "",
        "",
    ))
    .await
    .unwrap();
    test.reload(&config(
        "cache",
        "a",
        &cache(r#", "cache_id": "x""#),
        "",
        "",
    ))
    .await
    .unwrap();
    test.reload(&config("cache", "a", "", "", ""))
        .await
        .unwrap();
    let other = Instance::new(
        &options(&config("cache-other", "a", &cache(""), "", "")),
        &REGISTRY,
    );
    assert!(
        other.is_ok(),
        "the directory is free once no configuration names it"
    );
    drop(other);

    test.reload(&config("cache", "a", &cache(""), "", ""))
        .await
        .unwrap();
    let error = Instance::new(
        &options(&config("cache-other", "a", &cache(""), "", "")),
        &REGISTRY,
    )
    .err()
    .unwrap();
    assert!(error.ends_with("used by another process"), "{error}");
    std::fs::remove_dir_all(&path).unwrap();
}

/// A DNS module whose start fails: the last thing a reload does before it commits.
struct BrokenDns;

impl ours_api::Dns for BrokenDns {
    fn as_any(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }

    fn start(&self) -> Result<(), String> {
        Err("dns: address in use".to_string())
    }

    fn lookup<'a>(
        &'a self,
        domain: &'a str,
        _lookup: ours_api::Lookup<'a>,
    ) -> BoxFuture<'a, Result<Vec<std::net::IpAddr>, String>> {
        Box::pin(async move { Err(format!("lookup {domain}: not needed")) })
    }

    fn exchange<'a>(
        &'a self,
        _query: &'a [u8],
        _metadata: &'a Metadata,
        _udp: bool,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async { Err("not needed".to_string()) })
    }
}

fn failing_dns_inbound(
    tag: &str,
    blocks: &ours_api::config::Blocks,
) -> Result<Arc<dyn ours_api::Inbound>, String> {
    match blocks.kind().unwrap_or_default() {
        "direct" => Ok(Arc::new(Recorded(tag.to_string(), None, identity(blocks)))),
        other => Err(unavailable("inbound", other, &["direct"])),
    }
}
const FAILING_DNS_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, _cx| match blocks.kind().unwrap_or_default() {
        "direct" => Ok(Arc::new(Pending::new(tag))),
        other => Err(unavailable("outbound", other, &["direct"])),
    };
static FAILING_DNS_LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    Module {
        name: "test",
        requires: &[],
        provides: &[
            Provide::Inbound {
                key: "direct",
                decode: ours_config::listener::<ours_config::options::DirectInboundOptions>,
                build: |tag, options, _| failing_dns_inbound(tag, options),
            },
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: FAILING_DNS_OUTBOUND,
            },
            Provide::Dns(
                |options, _outbounds, _rule_sets, _previous, _plan, context| {
                    // A fresh module per configuration, so a reload always starts one; one with `final`
                    // fails to start.
                    if options
                        .get::<ours_dns_types::options::DNSOptions>("dns")
                        .is_some_and(|dns| !dns.raw.r#final.is_empty())
                    {
                        Ok(Arc::new(BrokenDns))
                    } else {
                        ours_kernel::no_dns(
                            options, _outbounds, _rule_sets, _previous, _plan, context,
                        )
                    }
                },
            ),
        ],
    },
];
static FAILING_DNS: LazyLock<Modules> = LazyLock::new(|| Modules::new(FAILING_DNS_LIST).unwrap());

#[tokio::test]
async fn a_reload_that_fails_to_start_dns_moves_no_detour() {
    // The DNS module is handed the configuration and fails only when `dns` names a `final` server,
    // which is what a reload into a broken DNS looks like. The detour table must still name the
    // outbound of the configuration that runs, not the one the failed reload built.
    let runtime = Runtime::new(&[]).unwrap();
    let options = common::options(r#"{"outbounds": [{"type": "direct", "tag": "a"}]}"#);
    let mut instance = Instance::new(&options, &FAILING_DNS).unwrap();
    instance.start(&runtime).await.unwrap();
    let failing = common::options(
        r#"{"dns": {"final": "local"}, "outbounds": [{"type": "direct", "tag": "b"}]}"#,
    );
    let error = instance
        .reload(&failing, &FAILING_DNS, &runtime)
        .await
        .unwrap_err();
    assert_eq!(error, "dns: address in use");
    assert!(
        instance.dial_table().get("a").is_some(),
        "the running outbound is still the one a detour resolves"
    );
    assert!(
        instance.dial_table().get("b").is_none(),
        "the failed reload's outbound never became the running one"
    );
}

fn host_config(tag: &str, route: &str) -> String {
    format!(
        r#"{{"inbounds": [{{"type": "direct", "tag": "{tag}-in"}}], "outbounds": [{{"type": "direct", "tag": "{tag}-out"}}], "route": {{{route}}}}}"#
    )
}

#[tokio::test]
async fn a_preview_leaves_the_running_outbounds_host_alone() {
    let test = Test::start(&host_config("preview", "")).await;
    assert_eq!(host_of("preview-out"), None);
    test.instance
        .preview_reload(
            &options(&host_config("preview", r#""dial": {"interface": "wg0"}"#)),
            &REGISTRY,
        )
        .unwrap();
    assert_eq!(
        host_of("preview-out"),
        None,
        "a preview must not move the running outbound to another interface"
    );
}

#[tokio::test]
async fn a_failed_reload_leaves_the_running_outbounds_host_alone() {
    let mut test = Test::start(&host_config("failhost", "")).await;
    let failing = host_config("failhost", r#""dial": {"interface": "wg0"}"#)
        .replace("failhost-in", "failhost-in-broken");
    assert!(test.reload(&failing).await.is_err());
    assert_eq!(
        host_of("failhost-out"),
        None,
        "a failed reload must not move the running outbound to another interface"
    );
    test.reload(&host_config("failhost", r#""dial": {"interface": "wg0"}"#))
        .await
        .unwrap();
    assert_eq!(
        host_of("failhost-out").as_deref(),
        Some("wg0"),
        "a reload that commits hands the kept outbound the new host"
    );
}
