//! Handing listening sockets from a replaced inbound to its successor: a reload must not stop
//! serving an address it keeps.

use crate::common;

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ours_api::component::ComponentId;
use ours_api::shard::{Handover, Sockets};
use ours_api::{
    BoxFuture, ComponentKind, Dispatch, Inbound, Metadata, Outbound, PacketConn, ShardInfo,
    SocketIdentity, Stream,
};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_config::options::CpuAffinity;
use ours_json::Value;
use ours_kernel::{Instance, Layout, Modules, Runtime};
use ours_net_sys::SocketOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Accepts connections on a real socket and answers `ok`; it routes nothing, so what is observed
/// is the address staying served. With `override_address` set to [`FAIL`] its start fails on the
/// second shard; set to [`HANG`] its first close never ends.
struct Listener {
    tag: String,
    listen: SocketAddr,
    fail: bool,
    hang: AtomicBool,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Inbound for Listener {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        Some(SocketIdentity {
            address: self.listen.ip().to_string(),
            port: self.listen.port(),
            ..SocketIdentity::default()
        })
    }

    fn start(
        &self,
        _dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        if self.fail && shard.index == 1 {
            return Err(io::Error::other("fails on the second shard"));
        }
        let plane = sockets.plane(shard.index);
        let id = ComponentId::new(ComponentKind::Inbound, self.tag.as_str());
        let (listener, held) = match shard.owned {
            true => {
                let (listener, fd) = ours_net_sys::tcp_listener_handed(
                    self.listen,
                    &SocketOptions {
                        reuse_port: shard.count > 1,
                        ..SocketOptions::default()
                    },
                )?;
                (
                    listener,
                    Sockets {
                        tcp: Some(fd),
                        udp: None,
                    },
                )
            }
            false => {
                let sockets = plane
                    .take(&id)
                    .ok_or_else(|| io::Error::other("no socket was handed over"))?;
                let tcp = sockets
                    .tcp
                    .as_ref()
                    .ok_or_else(|| io::Error::other("no TCP socket was handed over"))?;
                (ours_net_sys::inherited_tcp_listener(tcp)?, sockets)
            }
        };
        plane.keep(id, held);
        let task = ours_api::task::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((mut stream, _)) => {
                        let _ = stream.write_all(b"ok").await;
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        });
        self.tasks.lock().unwrap().push(task);
        Ok(())
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        let tasks: Vec<_> = self.tasks.lock().unwrap().drain(..).collect();
        tasks.iter().for_each(tokio::task::JoinHandle::abort);
        if self.hang.swap(false, Ordering::Relaxed) {
            return Box::pin(std::future::pending());
        }
        Box::pin(async move {
            for task in tasks {
                let _ = task.await;
            }
        })
    }
}

struct Refused;

impl Outbound for Refused {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn tag(&self) -> &str {
        "refused"
    }

    fn connect_stream<'a>(&'a self, _metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
}

const FAIL: &str = "0.0.0.1";
const HANG: &str = "0.0.0.2";

static LIST: &[Module] = &[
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
                build: |tag, blocks, _cx| {
                    let field = |key: &str| match blocks.canonical_of("direct") {
                        Some(Value::Object(members)) => members
                            .iter()
                            .find(|member| member.key == key)
                            .map(|member| &member.value.value),
                        _ => None,
                    };
                    let Some(Value::Number(port)) = field("listen_port") else {
                        return Err("no listen_port".into());
                    };
                    let port = port.as_str().parse().map_err(|_| "a bad listen_port")?;
                    Ok(Arc::new(Listener {
                        tag: tag.to_string(),
                        listen: SocketAddr::from(([127, 0, 0, 1], port)),
                        fail: matches!(field("override_address"), Some(Value::String(address)) if address == FAIL),
                        hang: AtomicBool::new(
                            matches!(field("override_address"), Some(Value::String(address)) if address == HANG),
                        ),
                        tasks: Mutex::new(Vec::new()),
                    }))
                },
            },
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: |_tag, _options, _cx| Ok(Arc::new(Refused)),
            },
        ],
    },
];

static MODULES: LazyLock<Modules> = LazyLock::new(|| Modules::new(LIST).unwrap());

fn config(tag: &str, port: u16) -> String {
    format!(
        r#"{{"inbounds": [{{"type": "direct", "tag": "{tag}", "listen_port": {port}}}], "outbounds": [{{"type": "direct", "tag": "direct"}}], "route": {{"final": "direct"}}}}"#
    )
}

async fn served(port: u16) -> bool {
    let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
        return false;
    };
    let mut answer = [0; 2];
    let read = tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut answer));
    matches!(read.await, Ok(Ok(_))) && &answer == b"ok"
}

/// A reload that changes the inbound keeps the address served: what accepted before and what
/// accepts afterwards both answer, and the successor never had to bind the port again.
#[tokio::test]
async fn a_replaced_inbound_starts_on_the_socket_of_the_one_it_replaces() {
    let port = ours_testkit::free_port();
    let runtime = Runtime::new(&[]).unwrap();

    let mut instance = Instance::new(&options(&config("one", port)), &MODULES).unwrap();
    instance.start(&runtime).await.unwrap();
    assert!(served(port).await, "the initial inbound accepts");

    // An option that is not about the socket changes: the inbound is rebuilt, and the successor
    // takes the socket instead of binding it again.
    let changed = config("one", port).replace(
        "\"tag\": \"one\"",
        "\"tag\": \"one\", \"override_address\": \"1.2.3.4\"",
    );
    instance
        .reload(&options(&changed), &MODULES, &runtime)
        .await
        .unwrap();
    assert!(served(port).await, "the successor serves the same address");

    // A removed inbound with nothing taking its address over closes it.
    instance
        .reload(&options(&config("two", port)), &MODULES, &runtime)
        .await
        .unwrap();
    instance.close(&runtime).await;
    drop(instance);
    assert!(
        !served(port).await,
        "no inbound serves the address once the instance closes"
    );
}

/// A successor that fails to start on a later shard closes on the shards it started on: once the
/// instance closes, nothing serves the address.
#[tokio::test]
async fn a_successor_failing_on_a_later_shard_is_closed_on_the_earlier_ones() {
    let port = ours_testkit::free_port();
    let runtime = Runtime::start(&Layout {
        cpus: Vec::new(),
        affinity: CpuAffinity::None,
        shards: 2,
        streams: Default::default(),
        zerocopy: Default::default(),
    })
    .unwrap();
    let mut instance = Instance::new(&options(&config("one", port)), &MODULES).unwrap();
    instance.start(&runtime).await.unwrap();

    let failing = config("one", port).replace(
        "\"tag\": \"one\"",
        &format!("\"tag\": \"one\", \"override_address\": \"{FAIL}\""),
    );
    let error = instance
        .reload(&options(&failing), &MODULES, &runtime)
        .await
        .unwrap_err();
    assert!(error.contains("fails on the second shard"), "{error}");
    assert!(served(port).await, "the running inbound keeps serving");

    instance.close(&runtime).await;
    drop(instance);
    assert!(
        !served(port).await,
        "no inbound serves the address once the instance closes"
    );
}

/// A failed reload lets go of the addresses it had opened: the next one can listen there.
#[tokio::test]
async fn a_failed_reload_keeps_no_address_of_a_new_inbound() {
    let [port, fresh] = [ours_testkit::free_port(), ours_testkit::free_port()];
    let taken = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let with = |more: &[(&str, u16)]| {
        let more: String = more
            .iter()
            .map(|(tag, port)| {
                format!(r#", {{"type": "direct", "tag": "{tag}", "listen_port": {port}}}"#)
            })
            .collect();
        options(&config("one", port).replacen("}]", &format!("}}{more}]"), 1))
    };
    let runtime = Runtime::new(&[]).unwrap();
    let mut instance = Instance::new(&with(&[]), &MODULES).unwrap();
    instance.start(&runtime).await.unwrap();

    let refused = with(&[("new", fresh), ("bad", taken.local_addr().unwrap().port())]);
    let error = instance
        .reload(&refused, &MODULES, &runtime)
        .await
        .unwrap_err();
    assert!(error.contains("[bad]"), "{error}");
    std::net::TcpListener::bind(("127.0.0.1", fresh)).expect("the address is free again");
    instance
        .reload(&with(&[("new", fresh)]), &MODULES, &runtime)
        .await
        .unwrap();
    assert!(served(port).await && served(fresh).await);
    instance.close(&runtime).await;
}

/// A reload dropped while a replaced inbound closes, as a signal stopping the process drops it,
/// leaves its successor to the instance's close.
#[tokio::test]
async fn a_reload_dropped_half_way_leaves_its_successors_to_close() {
    let port = ours_testkit::free_port();
    let runtime = Runtime::new(&[]).unwrap();
    let hanging = config("one", port).replace(
        "\"tag\": \"one\"",
        &format!("\"tag\": \"one\", \"override_address\": \"{HANG}\""),
    );
    let mut instance = Instance::new(&options(&hanging), &MODULES).unwrap();
    instance.start(&runtime).await.unwrap();

    let next = options(&config("one", port));
    let reload = instance.reload(&next, &MODULES, &runtime);
    assert!(
        tokio::time::timeout(Duration::from_millis(500), reload)
            .await
            .is_err(),
        "the replaced inbound's close hangs"
    );
    assert!(served(port).await, "the successor serves the address");

    instance.close(&runtime).await;
    drop(instance);
    assert!(
        !served(port).await,
        "no inbound serves the address once the instance closes"
    );
}

fn options(text: &str) -> ours_api::config::Config {
    common::options(text)
}
