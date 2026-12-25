//! Rules on live connections: sniffing reads ahead and gives the data back, and a reload walks
//! the new rules over what each connection's routing found.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ours_api::dispatch::Why;
use ours_api::{
    Access, BoxFuture, Destination, Metadata, Network, Outbound, PacketConn, Stream, unavailable,
};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// Hands the far end of every connection it opens to the test, by tag.
struct Capture(String);

static CAPTURED: Mutex<Vec<(String, DuplexStream)>> = Mutex::new(Vec::new());

impl Outbound for Capture {
    fn kind(&self) -> &'static str {
        "capture"
    }

    fn tag(&self) -> &str {
        &self.0
    }

    fn connect_stream<'a>(&'a self, _metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        let (near, far) = tokio::io::duplex(4096);
        CAPTURED.lock().unwrap().push((self.0.clone(), far));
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

fn config(rules: &str) -> ours_api::config::Config {
    let text = format!(
        r#"{{"outbounds": {{"a": {{"direct": null}}, "b": {{"direct": null}}}},
            "route": {{"rules": {rules}, "final": {{"outbound": "b"}}}}}}"#
    );
    ours_testkit::config(text.as_bytes(), &REGISTRY.decoders())
}

/// Opens a connection to `destination`; the client side, once the proxy relays it.
async fn connect(
    instance: &Instance,
    destination: Destination,
    first: &[u8],
) -> (usize, DuplexStream) {
    let (mut client, server) = tokio::io::duplex(4096);
    client.write_all(first).await.unwrap();
    let source: SocketAddr = "192.0.2.1:1000".parse().unwrap();
    let metadata = Metadata::new("in".into(), "test", Network::Tcp, source, destination);
    let id = metadata.id;
    instance
        .dispatcher()
        .route_stream(Stream::Boxed(Box::new(server)), metadata);
    (id, client)
}

/// The far end the connection with this id reached, and its outbound.
async fn reached(instance: &Instance, id: usize) -> (String, DuplexStream) {
    for _ in 0..1000 {
        let mut routed = false;
        instance
            .service::<ours_tracker::Tracker>()
            .unwrap()
            .for_each(|connection| routed |= connection.metadata.id == id);
        if routed && let Some(captured) = CAPTURED.lock().unwrap().pop() {
            return captured;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("connection {id} was not relayed");
}

async fn closed(client: &mut DuplexStream) -> bool {
    let mut buf = [0; 1];
    matches!(
        tokio::time::timeout(Duration::from_millis(100), client.read(&mut buf)).await,
        Ok(Ok(0))
    )
}

// One test, so the connections it captures are its own.
#[tokio::test]
async fn sniffed_data_reaches_the_outbound_and_reloads_reroute_by_the_rules() {
    let runtime = Runtime::new(&[]).unwrap();
    let rules =
        r#"[{"do": "sniff"}, {"match": {"domain_suffix": "a.example"}, "to": {"outbound": "a"}}]"#;
    let mut instance = Instance::new(&config(rules), &REGISTRY).unwrap();
    instance.start(&runtime).await.unwrap();

    let request = b"GET / HTTP/1.1\r\nHost: www.a.example\r\n\r\n";
    let (id, mut client) = connect(
        &instance,
        "198.51.100.1:80".parse::<SocketAddr>().unwrap().into(),
        request,
    )
    .await;
    let (outbound, mut far) = reached(&instance, id).await;
    assert_eq!(outbound, "a", "routed by the sniffed host");
    let mut received = vec![0; request.len()];
    tokio::time::timeout(Duration::from_secs(1), far.read_exact(&mut received))
        .await
        .expect("the request arrives")
        .unwrap();
    assert_eq!(received, request, "what sniffing read comes first, whole");
    far.write_all(b"reply").await.unwrap();
    let mut reply = [0; 5];
    client.read_exact(&mut reply).await.unwrap();

    let keep =
        r#"[{"do": "sniff"}, {"match": {"port": 80}, "do": {"options": {"reload": "keep"}}}]"#;
    instance
        .reload(&config(keep), &REGISTRY, &runtime)
        .await
        .unwrap();
    assert!(
        !closed(&mut client).await,
        "rerouted to b, but the rule keeps it"
    );

    instance
        .reload(&config(r#"[{"do": "sniff"}]"#), &REGISTRY, &runtime)
        .await
        .unwrap();
    assert!(closed(&mut client).await, "rerouted to b by the new rules");

    let (id, mut client) = connect(
        &instance,
        Destination::Domain("www.a.example".into(), 80),
        b"",
    )
    .await;
    let (outbound, _far) = reached(&instance, id).await;
    assert_eq!(outbound, "b", "new connections take the new rules");
    drop(far);

    let block = |reload: &str| {
        config(&format!(
            r#"[{{"match": {{"domain_suffix": "a.example"}}, "do": {{"options": {{"reload": "{reload}"}}}}}},
                {{"match": {{"domain_suffix": ["a.example"]}}, "to": "block"}}]"#
        ))
    };
    let (_, impact) = instance.preview_reload(&block("keep"), &REGISTRY).unwrap();
    assert_eq!((impact.closed, impact.kept), (0, 1));
    let kept = instance
        .reload(&block("keep"), &REGISTRY, &runtime)
        .await
        .unwrap();
    assert_eq!((kept.closed, kept.kept), (0, 1));
    assert!(!closed(&mut client).await, "refused now, but kept");

    let blocked = block("reroute_changed");
    let (_, impact) = instance.preview_reload(&blocked, &REGISTRY).unwrap();
    assert_eq!(
        (impact.closed, impact.by[Why::Rule as usize]),
        (1, 1),
        "the rules refuse it now"
    );
    let reloaded = instance
        .reload(&blocked, &REGISTRY, &runtime)
        .await
        .unwrap();
    assert_eq!((reloaded.closed, reloaded.kept), (1, 0));
    assert!(closed(&mut client).await);

    // The user is removed while the connection still waits for something to sniff.
    instance
        .reload(&config(r#"[{"do": "sniff"}]"#), &REGISTRY, &runtime)
        .await
        .unwrap();
    let access = Access::default();
    let (mut client, server) = tokio::io::duplex(4096);
    let source: SocketAddr = "192.0.2.1:1000".parse().unwrap();
    let destination = Destination::Domain("b.example".into(), 80);
    let mut metadata = Metadata::new("in".into(), "test", Network::Tcp, source, destination);
    metadata.set_user(Some("alice".into()), access.clone());
    instance
        .dispatcher()
        .route_stream(Stream::Boxed(Box::new(server)), metadata);
    tokio::task::yield_now().await;
    access.revoke();
    client.write_all(request).await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut rest))
        .await
        .expect("a revoked user's connection is refused")
        .unwrap();
    assert!(
        CAPTURED.lock().unwrap().is_empty(),
        "it reached no outbound"
    );
}
