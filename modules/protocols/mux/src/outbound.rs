//! A multiplexing outbound: sing-mux sessions over connections the protocol's own outbound opens
//! to [`crate::server::DESTINATION`]; the dial inherits the requesting connection's context.

use std::io;
use std::sync::Arc;

use ours_api::{BoxFuture, Destination, Metadata, Network, Outbound, PacketConn, Stream};

tokio::task_local! { static DIAL_METADATA: Metadata; }

/// Puts `base` behind a multiplexer; `tcp` and `udp` say what the outbound carries.
pub fn wrap(
    base: Arc<dyn Outbound>,
    config: &crate::OutboundConfig,
    tcp: bool,
    udp: bool,
) -> Result<Arc<dyn Outbound>, String> {
    let config = crate::ClientConfig::new(config.options()?)?;
    let dial_base = Arc::clone(&base);
    let dial: crate::client::Dialer = Arc::new(move || {
        let base = Arc::clone(&dial_base);
        Box::pin(async move {
            let mut metadata = DIAL_METADATA
                .try_with(Clone::clone)
                .map_err(io::Error::other)?;
            metadata.network = Network::Tcp;
            metadata.destination = Destination::Domain(crate::server::DESTINATION.into(), 444);
            metadata.learn().resolved.clear();
            Ok(Box::new(base.connect_stream(&metadata).await?) as Box<dyn crate::AsyncStream>)
        })
    });
    Ok(Arc::new(Multiplex {
        base,
        tcp,
        udp,
        client: crate::Client::new(config, dial),
    }))
}

struct Multiplex {
    base: Arc<dyn Outbound>,
    tcp: bool,
    udp: bool,
    client: Arc<crate::Client>,
}

impl Drop for Multiplex {
    fn drop(&mut self) {
        self.client.reset();
    }
}

impl Outbound for Multiplex {
    fn server(&self) -> Option<&Destination> {
        self.base.server()
    }

    fn kind(&self) -> &'static str {
        self.base.kind()
    }

    fn tag(&self) -> &str {
        self.base.tag()
    }

    fn supports(&self, network: Network) -> bool {
        match network {
            Network::Tcp => self.tcp,
            Network::Udp => self.udp,
        }
    }

    fn multiplex(&self) -> bool {
        true
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            if !self.tcp {
                return Err(io::ErrorKind::Unsupported.into());
            }
            let stream = DIAL_METADATA
                .scope(
                    metadata.clone(),
                    self.client.connect(metadata.destination.clone()),
                )
                .await?;
            Ok(Stream::Spliced(stream))
        })
    }

    fn connect_packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async move {
            if !self.udp {
                return Err(io::ErrorKind::Unsupported.into());
            }
            let stream = DIAL_METADATA
                .scope(
                    metadata.clone(),
                    self.client.connect_packet(metadata.destination.clone()),
                )
                .await?;
            Ok(Box::new(crate::packet::MuxPacketConn::new(
                stream,
                true,
                metadata.destination.clone(),
            )) as Box<dyn PacketConn>)
        })
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        self.base.host_cell()
    }
}
