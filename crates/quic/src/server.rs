//! What a QUIC inbound shares: its listen options and the UDP socket of a shard, handed over
//! across reloads.

use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

use ours_api::component::ComponentId;
use ours_api::dispatch::UDP_TIMEOUT;
use ours_api::shard::{Handover, Sockets};
use ours_api::{BoxFuture, ShardInfo, SocketIdentity};
use ours_config::options::ListenOptions;
use ours_net_sys::SocketOptions;
use ours_runtime::listen::Binding;
use quinn::Endpoint;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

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
                bind_interface: Some(listen.bind_interface.clone()).filter(|name| !name.is_empty()),
                routing_mark: listen.routing_mark.0,
                own_mark: ours_config::options::own_mark(services),
                reuse_addr: listen.reuse_addr,
                udp_fragment: listen.udp_fragment.unwrap_or(false),
                max_handshakes: (listen.max_handshakes > 0)
                    .then_some(listen.max_handshakes as usize),
                netns: ours_config::dial::namespaces(services).listen_path(&listen.netns)?,
                ..SocketOptions::default()
            },
            udp_timeout: u64::try_from(listen.udp_timeout.0.as_nanos())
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
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((endpoint, task));
    }

    /// A QUIC connection lives on its endpoint's socket, which the inbound that replaces this
    /// one reads from now on: the connections end with the endpoint.
    pub fn close(&self) -> BoxFuture<'static, ()> {
        let running: Vec<_> = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .drain(..)
            .collect();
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
