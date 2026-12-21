//! What `tproxy` redirects to a socket: connections and packets that keep their original
//! destination, handed to the routing. The `tproxy` inbound and `wireguard`'s capture share it.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ours_api::session::unmap;
use ours_api::{Destination, Dispatch, Metadata, Network, Stream};
use ours_net_sys::{SocketOptions, tproxy};
use ours_runtime::listen;
use tokio::net::{TcpListener, UdpSocket};
use tracing::{debug, error};

use crate::udpnat::{ReplySender, UdpNat};

/// Hands the connections `listener` takes to the routing as inbound `tag` of type `kind`,
/// each to its original destination.
pub async fn accept(
    listener: TcpListener,
    tag: Arc<str>,
    kind: &'static str,
    dispatcher: Arc<dyn Dispatch>,
    options: SocketOptions,
) {
    let name = Arc::from(format!("inbound/{kind}[{tag}]"));
    let port = listener.local_addr().map_or(0, |addr| addr.port());
    let probe = options.clone();
    listen::accept(listener, name, options, move |stream, source| {
        let tag = Arc::clone(&tag);
        let dispatcher = Arc::clone(&dispatcher);
        let probe = probe.clone();
        async move {
            let destination = match stream.local_addr() {
                Ok(addr) => unmap(addr),
                Err(error) => {
                    return error!("inbound/{kind}[{tag}]: original destination: {error}");
                }
            };
            if tproxy::is_own_listener(destination, port, &probe) {
                return debug!("inbound/{kind}[{tag}]: dropped a connection to itself");
            }
            let metadata =
                Metadata::new(tag, kind, Network::Tcp, unmap(source), destination.into());
            dispatcher.route_stream(Stream::Tcp(stream), metadata)
        }
    })
    .await
}

/// Hands the packets `socket` receives to the routing as flows of inbound `tag` of type `kind`;
/// replies leave from sockets bound to where each flow was sent, made with `options`.
pub async fn receive(
    socket: UdpSocket,
    tag: Arc<str>,
    kind: &'static str,
    timeout: Duration,
    options: SocketOptions,
    nat: Arc<UdpNat>,
    dispatcher: Arc<dyn Dispatch>,
) {
    let mut receiver = ours_net_sys::batch::Receiver::default();
    let mut report_at = tokio::time::Instant::now() + Duration::from_secs(1);
    let (mut reported_drops, mut reported_evictions) = (0, 0);
    let name = format!("inbound/{kind}[{tag}]");
    let port = socket.local_addr().map_or(0, |addr| addr.port());
    loop {
        let (packet, meta) = receiver.recv_retry(&socket, &name).await;
        let Some(destination) = meta.original_destination else {
            error!("inbound/{kind}[{tag}]: packet without original destination");
            continue;
        };
        let (source, destination) = (unmap(meta.source), unmap(destination));
        if tproxy::is_own_listener(destination, port, &options) {
            continue;
        }
        let reply = || {
            Box::new(Replies {
                batching: false,
                sockets: HashMap::new(),
                options: options.clone(),
            }) as Box<dyn ReplySender>
        };
        if let Some(flow) = nat.push(source, destination.into(), packet, reply) {
            let metadata = Metadata::new(
                Arc::clone(&tag),
                kind,
                Network::Udp,
                source,
                destination.into(),
            );
            dispatcher.route_packet(flow, metadata, timeout);
        }
        // Aggregate overload diagnostics; never log each dropped datagram or read a clock when
        // debug logging is disabled. Counters cover this inbound across all its shards.
        if tracing::enabled!(tracing::Level::DEBUG) && tokio::time::Instant::now() >= report_at {
            let stats = nat.stats();
            if (stats.dropped, stats.evicted) != (reported_drops, reported_evictions) {
                tracing::debug!(
                    dropped = stats.dropped,
                    evicted = stats.evicted,
                    queued_bytes = stats.queued_bytes,
                    flows = nat.len(),
                    "inbound/{kind}[{tag}]: UDP admission"
                );
                (reported_drops, reported_evictions) = (stats.dropped, stats.evicted);
            }
            report_at = tokio::time::Instant::now() + Duration::from_secs(1);
        }
    }
}

/// The reply sockets of one flow, one per remote address it has heard from.
struct Replies {
    batching: bool,
    sockets: HashMap<SocketAddr, (UdpSocket, ours_net_sys::batch::Sender)>,
    options: SocketOptions,
}

impl ReplySender for Replies {
    fn enable_batching(&mut self) {
        self.batching = true;
        for (_, sender) in self.sockets.values_mut() {
            sender.enable_batching();
        }
    }
    fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        for (socket, sender) in self.sockets.values_mut() {
            std::task::ready!(sender.poll_ready(socket, cx))?;
        }
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_flush(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        for (socket, sender) in self.sockets.values_mut() {
            std::task::ready!(sender.poll_flush(socket, cx))?;
        }
        std::task::Poll::Ready(Ok(()))
    }
    fn send_reply(
        &mut self,
        packet: ours_bufpool::Buf,
        from: &Destination,
        to: SocketAddr,
    ) -> io::Result<()> {
        let Destination::Socket(from) = from else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "reply from a domain",
            ));
        };
        let socket = match self.sockets.entry(*from) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert((
                UdpSocket::from_std(tproxy::reply_socket(*from, &self.options)?)?,
                if self.batching {
                    ours_net_sys::batch::Sender::batched()
                } else {
                    Default::default()
                },
            )),
        };
        if self.batching {
            socket.1.send(&socket.0, packet, to)
        } else {
            ours_net_sys::udp::send_one(&socket.0, &packet, to)
        }
    }
}
