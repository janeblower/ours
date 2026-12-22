//! The `tproxy` inbound: connections and packets that nftables `tproxy` redirects to it.

mod config;
pub mod options;

use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use options::TProxyInboundOptions;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::dispatch::UDP_TIMEOUT;
use ours_api::shard::Handover;
use ours_api::{BoxFuture, Dispatch, Inbound, ShardInfo, SocketIdentity};
use ours_net_sys::{SocketOptions, tproxy};
use ours_relay::tproxy::{accept, receive};
use ours_relay::udpnat::{UdpNat, UdpNatConfig};
use ours_runtime::listen::{Binding, Tasks};
use tracing::info;

const TYPE: &str = "tproxy";

pub struct TProxyInbound {
    id: ComponentId,
    tag: Arc<str>,
    listen: SocketAddr,
    tcp: bool,
    udp: bool,
    udp_timeout: Duration,
    socket: SocketOptions,
    identity: Option<SocketIdentity>,
    detour: String,
    /// Shared by the shards: a client's packets may reach the socket of any of them.
    nat: Arc<UdpNat>,
    tasks: Tasks,
}

pub fn build(
    tag: &str,
    options: &TProxyInboundOptions,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = &options.listen;
    if !listen.listener.netns.is_empty() && options.auto_nft.is_some() {
        return Err(
            "netns: auto_nft sets up the process's own namespace, not the listener's".to_string(),
        );
    }
    // sing-box listens on `::` when no address is given.
    let address = match &listen.listen {
        Some(addr) => addr.0.to_std().ok_or("listen: invalid address")?,
        None => Ipv6Addr::UNSPECIFIED.into(),
    };
    let networks = options.network.build();
    let udp_timeout = u64::try_from(listen.listener.udp.timeout.0.as_nanos())
        .ok()
        .filter(|&nanos| nanos > 0);
    Ok(Arc::new(TProxyInbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        tag: tag.into(),
        listen: SocketAddr::new(address, listen.listen_port),
        tcp: networks.contains(&"tcp"),
        udp: networks.contains(&"udp"),
        udp_timeout: udp_timeout.map_or(UDP_TIMEOUT, Duration::from_nanos),
        socket: listen.socket_options(services)?,
        identity: listen.socket_identity(),
        detour: listen.detour.clone(),
        nat: UdpNat::new(UdpNatConfig {
            mapping: options.udp_mapping,
            filtering: options.udp_filtering,
            max_flows: usize::try_from(options.udp_nat_max).unwrap_or(usize::MAX),
        }),
        tasks: Tasks::default(),
    }))
}

impl Inbound for TProxyInbound {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.identity.clone()
    }

    fn networks(&self) -> ours_api::Networks {
        ours_api::Networks {
            tcp: self.tcp,
            udp: self.udp,
        }
    }

    fn udp_listener_fragmentation(&self) -> Option<bool> {
        self.udp.then_some(self.socket.udp_fragment)
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        let dispatcher = ours_api::detour::detour(dispatcher, &self.detour);
        let mut binding = Binding::new(&self.id, self.listen, &self.socket, shard, sockets);
        let tcp = if self.tcp {
            Some(binding.socket(
                true,
                tproxy::tcp_listener_handed,
                tproxy::inherited_tcp_listener,
            )?)
        } else {
            None
        };
        let udp = if self.udp {
            Some(binding.socket(
                false,
                tproxy::udp_socket_handed,
                tproxy::inherited_udp_socket,
            )?)
        } else {
            None
        };
        if shard.index == 0 {
            if let Some(listener) = &tcp {
                info!(
                    "inbound/{TYPE}[{}]: tcp server started at {}",
                    self.tag,
                    listener.local_addr()?
                );
            }
            if let Some(udp) = &udp {
                info!(
                    "inbound/{TYPE}[{}]: udp server started at {}",
                    self.tag,
                    udp.local_addr()?
                );
            }
        }
        binding.keep();
        if let Some(listener) = tcp {
            self.tasks.spawn(accept(
                listener,
                Arc::clone(&self.tag),
                TYPE,
                Arc::clone(&dispatcher),
                self.socket.clone(),
            ));
        }
        if let Some(udp) = udp {
            let replies = SocketOptions {
                bind_interface: self.socket.bind_interface.clone(),
                routing_mark: self.socket.routing_mark,
                own_mark: self.socket.own_mark.clone(),
                udp_fragment: self.socket.udp_fragment,
                netns: self.socket.netns.clone(),
                ..SocketOptions::default()
            };
            self.tasks.spawn(receive(
                udp,
                Arc::clone(&self.tag),
                TYPE,
                self.udp_timeout,
                replies,
                Arc::clone(&self.nat),
                dispatcher,
            ));
        }
        Ok(())
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        self.tasks.close()
    }
}

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "tproxy",
    requires: &[],
    provides: &[
        ours_api::Provide::Inbound {
            key: "tproxy",
            decode: config::decode,
            build: |tag, blocks, cx| build(tag, blocks.protocol()?, cx.services),
        },
        ours_api::Provide::Check(config::check),
        ours_api::Provide::Schema {
            name: "inbounds.tproxy",
            schema: config::schema,
        },
    ],
};
