//! A packet flow under `reroute_changed`: the reload moves it to the outbound the new routing
//! picks instead of closing it, so the client's NAT entry and its session go on.

use crate::common;

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ours_api::{
    BoxFuture, Destination, Dispatch, Inbound, Metadata, Network, Outbound, PacketConn, ShardInfo,
    Stream, unavailable,
};
use ours_bufpool::Buf;
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};

/// The remote side of a flow: it has nothing to say, so the flow stays open until moved or
/// closed.
struct Quiet;

impl PacketConn for Quiet {
    fn poll_recv(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<(Buf, Destination)>> {
        std::task::Poll::Pending
    }

    fn poll_send_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn send(&mut self, _packet: Buf, _destination: &Destination) -> io::Result<()> {
        Ok(())
    }
}

/// Counts the flows it opens, by tag.
struct Counting(String);

impl Outbound for Counting {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn tag(&self) -> &str {
        &self.0
    }

    fn connect_stream<'a>(&'a self, _metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        record(&self.0);
        Box::pin(async { Ok(Box::new(Quiet) as Box<dyn PacketConn>) })
    }
}

/// The client side of a flow: nothing arrives and nothing needs sending.
struct Client;

impl PacketConn for Client {
    fn poll_recv(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<(Buf, Destination)>> {
        std::task::Poll::Pending
    }

    fn poll_send_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn send(&mut self, _packet: Buf, _destination: &Destination) -> io::Result<()> {
        Ok(())
    }
}

/// An inbound that only makes the configuration valid.
struct Idle;

impl Inbound for Idle {
    fn start(
        &self,
        _dispatcher: Arc<dyn Dispatch>,
        _shard: &ShardInfo,
        _sockets: &ours_api::shard::Handover,
    ) -> io::Result<()> {
        Ok(())
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }
}

fn options(text: &str) -> ours_api::config::Config {
    common::options(text)
}

/// Flows opened per outbound tag, for the factory that cannot hold state itself.
static OPENED: Mutex<Vec<(String, usize)>> = Mutex::new(Vec::new());

fn record(tag: &str) -> usize {
    let mut opened = OPENED.lock().unwrap();
    match opened.iter_mut().find(|(known, _)| known == tag) {
        Some((_, count)) => {
            *count += 1;
            *count
        }
        None => {
            opened.push((tag.to_string(), 1));
            1
        }
    }
}

fn opened(tag: &str) -> usize {
    OPENED
        .lock()
        .unwrap()
        .iter()
        .find(|(known, _)| known == tag)
        .map_or(0, |(_, count)| *count)
}

fn registry_inbound(
    _tag: &str,
    blocks: &ours_api::config::Blocks,
) -> Result<Arc<dyn ours_api::Inbound>, String> {
    match blocks.kind().unwrap_or_default() {
        "direct" => Ok(Arc::new(Idle)),
        other => Err(unavailable("inbound", other, &["direct"])),
    }
}
const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, _cx| match blocks.kind().unwrap_or_default() {
        "direct" => Ok(Arc::new(Counting(tag.to_string()))),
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

fn config(r#final: &str) -> String {
    format!(
        r#"{{"inbounds": [{{"type": "direct", "tag": "in"}}],
             "outbounds": [{{"type": "direct", "tag": "a"}}, {{"type": "direct", "tag": "b"}}],
             "route": {{"final": "{final}"}}}}"#
    )
}

#[tokio::test]
async fn a_packet_flow_follows_the_route_a_reload_sets_instead_of_closing() {
    let runtime = Runtime::new(&[]).unwrap();
    let mut instance = Instance::new(&options(&config("a")), &REGISTRY).unwrap();
    instance.start(&runtime).await.unwrap();

    let source: SocketAddr = "192.0.2.1:1000".parse().unwrap();
    let destination: SocketAddr = "198.51.100.1:53".parse().unwrap();
    let metadata = Metadata::new(
        "in".into(),
        "test",
        Network::Udp,
        source,
        destination.into(),
    );
    let id = metadata.id;
    instance
        .dispatcher()
        .route_packet(Box::new(Client), metadata, Duration::from_secs(60));
    for _ in 0..1000 {
        if opened("a") == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(opened("a"), 1, "the flow opened through a");

    let reloaded = instance
        .reload(&options(&config("b")), &REGISTRY, &runtime)
        .await
        .unwrap();
    assert_eq!(
        (reloaded.closed, reloaded.kept),
        (0, 1),
        "a packet flow is moved, not closed"
    );
    for _ in 0..1000 {
        if opened("b") == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(opened("b"), 1, "the flow opened again through b");
    assert_eq!(
        instance.service::<ours_tracker::Tracker>().unwrap().len(),
        1,
        "the flow is still live"
    );
    instance
        .service::<ours_tracker::Tracker>()
        .unwrap()
        .for_each(|connection| {
            assert_eq!(connection.metadata.id, id);
            assert_eq!(connection.outbound.tag(), "b");
        });
}
