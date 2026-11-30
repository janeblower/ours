//! Handing listening sockets from a replaced inbound to its successor: a reload must not stop
//! serving an address it keeps.

mod common;

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ours_api::component::ComponentId;
use ours_api::shard::{Handover, Sockets};
use ours_api::{
    BoxFuture, ComponentKind, Dispatch, Inbound, Metadata, Outbound, PacketConn, ShardInfo, Stream,
};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use ours_net_sys::SocketOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Accepts connections on a real socket and answers `ok`; it routes nothing, so what is observed
/// is the address staying served.
struct Listener {
    tag: String,
    listen: SocketAddr,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Inbound for Listener {
    fn start(
        &self,
        _dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        let plane = sockets.plane(shard.index);
        let id = ComponentId::new(ComponentKind::Inbound, self.tag.as_str());
        let (listener, held) = match shard.owned {
            true => {
                let (listener, fd) =
                    ours_net_sys::tcp_listener_handed(self.listen, &SocketOptions::default())?;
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
        let task = tokio::spawn(async move {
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

/// The address the test listens on, which the factory closure cannot hold itself.
static LISTEN: Mutex<Option<SocketAddr>> = Mutex::new(None);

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
                build: |tag, _options, _cx| {
                    let listen = LISTEN.lock().unwrap().expect("the test set the address");
                    Ok(Arc::new(Listener {
                        tag: tag.to_string(),
                        listen,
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

fn config(tag: &str) -> String {
    format!(
        r#"{{"inbounds": [{{"type": "direct", "tag": "{tag}"}}], "outbounds": [{{"type": "direct", "tag": "direct"}}], "route": {{"final": "direct"}}}}"#
    )
}

async fn served(port: u16) -> bool {
    let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
        return false;
    };
    let mut answer = [0; 2];
    stream.read_exact(&mut answer).await.is_ok() && &answer == b"ok"
}

/// A reload that changes the inbound keeps the address served: what accepted before and what
/// accepts afterwards both answer, and the successor never had to bind the port again.
#[tokio::test]
async fn a_replaced_inbound_starts_on_the_socket_of_the_one_it_replaces() {
    let port = ours_testkit::free_port();
    *LISTEN.lock().unwrap() = Some(SocketAddr::from(([127, 0, 0, 1], port)));
    let runtime = Runtime::new(&[]).unwrap();

    let mut instance = Instance::new(&options(&config("one")), &MODULES).unwrap();
    instance.start(&runtime).await.unwrap();
    assert!(served(port).await, "the initial inbound accepts");

    // An option that is not about the socket changes: the inbound is rebuilt, and the successor
    // takes the socket instead of binding it again.
    let changed = config("one").replace(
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
        .reload(&options(&config("two")), &MODULES, &runtime)
        .await
        .unwrap();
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
