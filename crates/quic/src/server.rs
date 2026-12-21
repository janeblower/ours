//! What a QUIC inbound shares: its listen options, the UDP socket of a shard, handed over
//! across reloads, and the endpoints accepting on them.

use ours_api::lock;
use std::future::Future;
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ours_api::component::ComponentId;
use ours_api::dispatch::UDP_TIMEOUT;
use ours_api::shard::{Handover, Sockets};
use ours_api::{BoxFuture, Dispatch, ShardInfo, SocketIdentity};
use ours_config::options::ListenOptions;
use ours_net_sys::SocketOptions;
use ours_quinn_ext::Obfs;
use ours_runtime::listen::Binding;
use quinn::{Connection, Endpoint};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::info;

/// Where an inbound listens and with what socket options.
pub struct Listen {
    pub address: SocketAddr,
    pub socket: SocketOptions,
    pub udp_timeout: Duration,
    /// The inbound the streams go to instead of routing.
    pub detour: String,
    pub identity: Option<SocketIdentity>,
}

impl Listen {
    pub fn new(listen: &ListenOptions, services: &ours_api::Services) -> Result<Listen, String> {
        let address = match &listen.listen {
            Some(addr) => addr.0.to_std().ok_or("listen: invalid address")?,
            None => Ipv6Addr::UNSPECIFIED.into(),
        };
        Ok(Listen {
            address: SocketAddr::new(address, listen.listen_port),
            socket: SocketOptions {
                bind_interface: Some(listen.listener.bind_interface.clone())
                    .filter(|name| !name.is_empty()),
                routing_mark: listen.listener.routing_mark.0,
                own_mark: ours_config::options::own_mark(services),
                reuse_addr: listen.listener.reuse_addr,
                udp_fragment: listen.listener.udp.fragment.unwrap_or(false),
                max_handshakes: (listen.listener.first_request.limit > 0)
                    .then_some(listen.listener.first_request.limit as usize),
                netns: ours_config::dial::namespaces(services)
                    .listen_path(&listen.listener.netns)?,
                ..SocketOptions::default()
            },
            udp_timeout: u64::try_from(listen.listener.udp.timeout.0.as_nanos())
                .ok()
                .filter(|&nanos| nanos > 0)
                .map_or(UDP_TIMEOUT, Duration::from_nanos),
            detour: listen.detour.clone(),
            identity: listen.socket_identity(),
        })
    }

    /// The shard's socket: bound by the shard that owns it, else taken over from the instance
    /// this one replaces.
    pub fn bind(
        &self,
        id: &ComponentId,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<UdpSocket> {
        if shard.owned {
            let mut binding = Binding::new(id, self.address, &self.socket, shard, sockets);
            let udp = binding.udp()?;
            binding.keep();
            return Ok(udp);
        }
        let plane = sockets.plane(shard.index);
        let handed = plane
            .take(id)
            .ok_or_else(|| io::Error::other("no socket was handed over"))?;
        let udp = ours_net_sys::inherited_udp_socket(
            handed
                .udp
                .as_ref()
                .ok_or_else(|| io::Error::other("no UDP socket was handed over"))?,
        )?;
        plane.keep(id.clone(), Sockets::default());
        Ok(udp)
    }
}

/// The endpoints an inbound runs, one a shard, with the task accepting on each.
#[derive(Default)]
pub struct Running(Mutex<Vec<(Endpoint, JoinHandle<()>)>>);

impl Running {
    pub fn push(&self, endpoint: Endpoint, task: JoinHandle<()>) {
        lock(&self.0).push((endpoint, task));
    }

    /// A QUIC connection lives on its endpoint's socket, which the inbound that replaces this
    /// one reads from now on: the connections end with the endpoint.
    pub fn close(&self) -> BoxFuture<'static, ()> {
        let running: Vec<_> = lock(&self.0).drain(..).collect();
        for (endpoint, task) in &running {
            task.abort();
            endpoint.close(0u32.into(), b"");
        }
        Box::pin(async move {
            for (endpoint, task) in running {
                let _ = task.await;
                endpoint.wait_idle().await;
            }
        })
    }
}

/// A QUIC inbound's endpoints: one a shard, each accepting connections for the inbound.
pub struct Server {
    id: ComponentId,
    /// `inbound/<type>[<tag>]`, which the inbound's log lines start with.
    name: String,
    pub listen: Listen,
    config: quinn::ServerConfig,
    obfs: Option<Arc<dyn Obfs>>,
    running: Running,
}

impl Server {
    pub fn new(
        id: ComponentId,
        name: String,
        listen: Listen,
        config: quinn::ServerConfig,
        obfs: Option<Arc<dyn Obfs>>,
    ) -> Server {
        Server {
            id,
            name,
            listen,
            config,
            obfs,
            running: Running::default(),
        }
    }

    pub fn socket_identity(&self) -> Option<SocketIdentity> {
        self.listen.identity.clone()
    }

    pub fn udp_listener_fragmentation(&self) -> Option<bool> {
        Some(self.listen.socket.udp_fragment)
    }

    /// Starts the shard's endpoint: each connection whose handshake ends within `timeout` goes
    /// to `serve` with the client's address and where its streams go.
    pub fn start<S, F>(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
        timeout: Duration,
        serve: S,
    ) -> io::Result<()>
    where
        S: Fn(Connection, SocketAddr, Arc<dyn Dispatch>) -> F + Clone + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let udp = self.listen.bind(&self.id, shard, sockets)?;
        if shard.index == 0 {
            info!("{}: udp server started at {}", self.name, udp.local_addr()?);
        }
        let endpoint = crate::listen(udp, self.config.clone(), self.obfs.clone())?;
        let dispatcher = ours_api::detour::detour(dispatcher, &self.listen.detour);
        let task = ours_api::task::spawn(crate::accept(
            endpoint.clone(),
            self.name.clone(),
            timeout,
            self.listen.socket.max_handshakes,
            move |connection, source| serve(connection, source, Arc::clone(&dispatcher)),
        ));
        self.running.push(endpoint, task);
        Ok(())
    }

    pub fn close(&self) -> BoxFuture<'static, ()> {
        self.running.close()
    }
}
