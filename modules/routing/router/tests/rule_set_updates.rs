//! A local rule-set whose file changes: its rules are replaced in place, the live connections
//! whose rules looked at it are routed again under the reload policies, and the others are left
//! alone.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ours_api::{
    BoxFuture, Destination, Metadata, Network, Outbound, PacketConn, Stream, unavailable,
};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use tokio::io::{AsyncReadExt, DuplexStream};

/// Hands the far end of every connection it opens to the test, with its outbound's tag.
struct Capture(String);

static CAPTURED: Mutex<Vec<(usize, String, DuplexStream)>> = Mutex::new(Vec::new());

impl Outbound for Capture {
    fn kind(&self) -> &'static str {
        "capture"
    }

    fn tag(&self) -> &str {
        &self.0
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        let (near, far) = tokio::io::duplex(64);
        CAPTURED
            .lock()
            .unwrap()
            .push((metadata.id, self.0.clone(), far));
        Box::pin(async { Ok(Stream::Boxed(Box::new(near))) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
}

const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, _cx| match blocks.kind().unwrap_or_default() {
        "direct" => Ok(Arc::new(Capture(tag.to_string()))),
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
        provides: &[Provide::Outbound {
            key: "direct",
            decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
            build: REGISTRY_OUTBOUND,
        }],
    },
];
static REGISTRY: LazyLock<Modules> = LazyLock::new(|| Modules::new(REGISTRY_LIST).unwrap());

fn config(path: &Path, tag: &str) -> ours_api::config::Config {
    let text = format!(
        r#"{{"outbounds": {{"a": {{"direct": null}}, "b": {{"direct": null}}}},
            "rule_sets": {{"{tag}": {{"file": "{}"}}}},
            "route": {{
              "rules": [{{"match": {{"port": 25}}, "do": {{"options": {{"reload": "close"}}}}}},
                        {{"match": {{"port": 25}}, "to": {{"outbound": "a"}}}},
                        {{"match": {{"rule_set": "{tag}"}}, "to": {{"outbound": "a"}}}}],
              "final": {{"outbound": "b"}}
            }}}}"#,
        path.display()
    );
    ours_testkit::config(text.as_bytes(), &REGISTRY.decoders())
}

fn rules(suffix: &str) -> String {
    format!(r#"{{"version": 3, "rules": [{{"domain_suffix": "{suffix}"}}]}}"#)
}

struct Connection {
    client: DuplexStream,
    outbound: String,
}

async fn connect(instance: &Instance, host: &str, port: u16) -> Connection {
    let (client, server) = tokio::io::duplex(64);
    let source: SocketAddr = "192.0.2.1:1000".parse().unwrap();
    let metadata = Metadata::new(
        "in".into(),
        "test",
        Network::Tcp,
        source,
        Destination::Domain(host.into(), port),
    );
    let id = metadata.id;
    instance
        .dispatcher()
        .route_stream(Stream::Boxed(Box::new(server)), metadata);
    for _ in 0..1000 {
        let mut routed = false;
        instance
            .service::<ours_tracker::Tracker>()
            .unwrap()
            .for_each(|connection| routed |= connection.metadata.id == id);
        let found = {
            let mut captured = CAPTURED.lock().unwrap();
            let index = captured
                .iter()
                .position(|(captured, _, _)| *captured == id)
                .filter(|_| routed);
            index.map(|index| captured.remove(index))
        };
        if let Some((_, outbound, far)) = found {
            // The far end lives as long as the test, so only routing closes the client.
            std::mem::forget(far);
            return Connection { client, outbound };
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("{host}:{port} was not relayed");
}

/// Whether the connection is closed within `wait`.
async fn closed_within(connection: &mut Connection, wait: Duration) -> bool {
    let mut buf = [0; 1];
    matches!(
        tokio::time::timeout(wait, connection.client.read(&mut buf)).await,
        Ok(Ok(0))
    )
}

/// Rewrites the file and waits past the watcher's quiet time.
async fn rewrite(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
}

fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ours-router-rule-set-updates-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// One test, so the connections it captures are its own.
#[tokio::test]
async fn an_updated_rule_set_reroutes_the_connections_it_matched() {
    let dir = scratch();
    let path = dir.join("s.json");
    std::fs::write(&path, rules("a.example")).unwrap();
    let runtime = Runtime::new(&[]).unwrap();
    let mut instance = Instance::new(&config(&path, "s"), &REGISTRY).unwrap();
    instance.start(&runtime).await.unwrap();

    let mut by_set = connect(&instance, "www.a.example", 80).await;
    let mut by_port = connect(&instance, "www.a.example", 25).await;
    let mut by_default = connect(&instance, "other.example", 80).await;
    let mut stays = connect(&instance, "x.example", 80).await;
    assert_eq!(
        [
            &*by_set.outbound,
            &by_port.outbound,
            &by_default.outbound,
            &stays.outbound
        ],
        ["a", "a", "b", "b"]
    );

    rewrite(&path, &rules("other.example")).await;
    assert!(
        closed_within(&mut by_set, Duration::from_secs(1)).await,
        "no longer in the rule-set"
    );
    assert!(
        closed_within(&mut by_default, Duration::from_millis(100)).await,
        "now in the rule-set"
    );
    assert!(
        !closed_within(&mut by_port, Duration::from_millis(100)).await,
        "decided before the rule-set, which a reload would close"
    );
    assert!(
        !closed_within(&mut stays, Duration::from_millis(100)).await,
        "routed the same"
    );
    assert_eq!(
        connect(&instance, "www.other.example", 80).await.outbound,
        "a",
        "new connections take the new rules"
    );

    rewrite(&path, "{").await;
    assert_eq!(
        connect(&instance, "www.other.example", 80).await.outbound,
        "a",
        "broken rules leave the last ones"
    );

    // An unchanged rule-set survives a reload and keeps watching its file.
    instance
        .reload(&config(&path, "s"), &REGISTRY, &runtime)
        .await
        .unwrap();
    let mut by_set = connect(&instance, "www.other.example", 80).await;
    rewrite(&path, &rules("a.example")).await;
    assert!(
        closed_within(&mut by_set, Duration::from_secs(1)).await,
        "still watched after a reload"
    );

    // One replaced by a reload stops watching; its successor watches its own file.
    let other = dir.join("t.json");
    std::fs::write(&other, rules("a.example")).unwrap();
    instance
        .reload(&config(&other, "t"), &REGISTRY, &runtime)
        .await
        .unwrap();
    let mut by_set = connect(&instance, "www.a.example", 80).await;
    rewrite(&path, &rules("other.example")).await;
    assert!(
        !closed_within(&mut by_set, Duration::from_millis(100)).await,
        "the old file is no longer watched"
    );
    rewrite(&other, &rules("other.example")).await;
    assert!(
        closed_within(&mut by_set, Duration::from_secs(1)).await,
        "the new file is"
    );

    instance.close(&runtime).await;
    let mut by_default = connect(&instance, "www.a.example", 80).await;
    rewrite(&other, &rules("a.example")).await;
    assert!(
        !closed_within(&mut by_default, Duration::from_millis(100)).await,
        "closed rule-sets are not watched"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
