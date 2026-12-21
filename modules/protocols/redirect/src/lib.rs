//! The `redirect` inbound: TCP connections that netfilter `redirect` (or `dnat`) brought to it,
//! each routed to the destination it had before (`SO_ORIGINAL_DST`).

use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;

use ours_api::component::{ComponentId, ComponentKind};
use ours_api::config::Decoded;
use ours_api::session::unmap;
use ours_api::shard::Handover;
use ours_api::{
    BoxFuture, Dispatch, Inbound, Metadata, Network, ShardInfo, SocketIdentity, Stream,
};
use ours_codec::Options;
use ours_config as config;
use ours_config::options::ListenOptions;
use ours_net_sys::SocketOptions;
use ours_runtime::listen::{self, Binding, Tasks};
use tokio::net::TcpListener;
use tracing::{error, info};

const TYPE: &str = "redirect";

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RedirectInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
}

pub struct RedirectInbound {
    id: ComponentId,
    tag: Arc<str>,
    listen: SocketAddr,
    socket: SocketOptions,
    identity: Option<SocketIdentity>,
    tasks: Tasks,
}

fn decode(node: &ours_json::Node) -> ours_codec::Result<Decoded> {
    config::listener::<RedirectInboundOptions>(node)
}

pub fn build(
    tag: &str,
    options: &RedirectInboundOptions,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = &options.listen;
    if !listen.detour.is_empty() {
        return Err("detour: not implemented yet".to_string());
    }
    if !listen.listener.netns.is_empty() {
        return Err("netns: listening in a namespace is not implemented yet".to_string());
    }
    let address = match &listen.listen {
        Some(addr) => addr.0.to_std().ok_or("listen: invalid address")?,
        None => Ipv6Addr::UNSPECIFIED.into(),
    };
    Ok(Arc::new(RedirectInbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        tag: tag.into(),
        listen: SocketAddr::new(address, listen.listen_port),
        socket: listen.socket_options(services)?,
        identity: listen.socket_identity(),
        tasks: Tasks::default(),
    }))
}

impl Inbound for RedirectInbound {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.identity.clone()
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        let mut binding = Binding::new(&self.id, self.listen, &self.socket, shard, sockets);
        let listener = binding.tcp()?;
        if shard.index == 0 {
            info!(
                "inbound/{TYPE}[{}]: tcp server started at {}",
                self.tag,
                listener.local_addr()?
            );
        }
        binding.keep();
        self.tasks.spawn(accept(
            listener,
            Arc::clone(&self.tag),
            dispatcher,
            self.socket.clone(),
        ));
        Ok(())
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        self.tasks.close()
    }
}

async fn accept(
    listener: TcpListener,
    tag: Arc<str>,
    dispatcher: Arc<dyn Dispatch>,
    options: SocketOptions,
) {
    let name = Arc::from(format!("inbound/{TYPE}[{tag}]"));
    listen::accept(listener, name, options, move |stream, source| {
        let tag = Arc::clone(&tag);
        let dispatcher = Arc::clone(&dispatcher);
        async move {
            let destination = match ours_net_sys::original_destination(&stream) {
                Ok(destination) => unmap(destination),
                Err(error) => {
                    return error!("inbound/{TYPE}[{tag}]: process connection from {source}: get redirect destination: {error}");
                }
            };
            let metadata = Metadata::new(tag, TYPE, Network::Tcp, unmap(source), destination.into());
            dispatcher.route_stream(Stream::Tcp(stream), metadata)
        }
    })
    .await
}

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "redirect",
    requires: &[],
    provides: &[
        ours_api::Provide::Inbound {
            key: "redirect",
            decode,
            build: |tag, blocks, cx| build(tag, blocks.protocol()?, cx.services),
        },
        ours_api::Provide::Schema {
            name: "inbounds.redirect",
            schema: |_| {
                ours_config::schema::without(
                    ours_config::schema::inbound::<RedirectInboundOptions>(),
                    &["detour"],
                )
            },
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_that_was_not_redirected_has_no_original_destination() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let _client = tokio::net::TcpStream::connect(address).await.unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            // Without conntrack the kernel has no answer; with it, a connection nothing rewrote
            // was going where it arrived.
            if let Ok(destination) = ours_net_sys::original_destination(&stream) {
                assert_eq!(destination, address);
            }
        });
    }
}
