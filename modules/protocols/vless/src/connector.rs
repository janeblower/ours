//! How the transport of an outbound reaches servers by itself: XHTTP's download from another
//! server, and HTTP/3. It dials as the outbound does, with its dialer, and puts TLS built the way
//! the outbound builds its own under the connections.

use std::net::SocketAddr;
use std::sync::Arc;

use ours_api::{Destination, Metadata, Network, Stream};
use ours_tls_options::OutboundTLSOptions;
use ours_transport_api::{Connector, Dial, Leg};

pub struct Outbound {
    pub dialer: Arc<dyn ours_api::dial::Dialer>,
    pub server: Destination,
    pub tls: Option<OutboundTLSOptions>,
    pub tls_factory: Option<ours_tls_options::Tls>,
    /// What dials over QUIC, when the build has the transport over QUIC.
    pub quic: Option<ours_transport_api::QuicDialer>,
}

/// What an outbound or inbound says when a transport needs QUIC and the build has none.
pub const QUIC_UNAVAILABLE: &str = "a transport over QUIC needs the transport feature `quic`";

/// The transport over QUIC the `transport` module of this build offers.
pub fn quic(
    services: &ours_api::Services,
) -> Option<&'static ours_transport_api::Quic<ours_config::options::ListenOptions>> {
    services
        .get::<ours_api::Extensions>()?
        .get(ours_transport_api::variant::BLOCK, ours_transport_api::QUIC)
}

impl Outbound {
    fn leg<'a>(
        &'a self,
        leg: Option<&'a Leg>,
    ) -> (&'a Destination, Option<&'a OutboundTLSOptions>) {
        match leg {
            Some(leg) => (&leg.server, leg.tls.as_ref()),
            None => (&self.server, self.tls.as_ref()),
        }
    }

    fn tls(
        &self,
        server: &Destination,
        tls: &OutboundTLSOptions,
        alpn: &[&str],
    ) -> Result<Arc<dyn ours_api::tls::TlsClient>, String> {
        let factory = self
            .tls_factory
            .as_ref()
            .ok_or("TLS is not available in this build")?;
        factory.client(&offering(tls, alpn), &host(server))
    }
}

/// `tls`, offering `alpn` unless it names protocols.
fn offering(tls: &OutboundTLSOptions, alpn: &[&str]) -> OutboundTLSOptions {
    let mut tls = tls.clone();
    if tls.alpn.is_empty() {
        tls.alpn =
            ours_codec::types::Listable(alpn.iter().map(|protocol| protocol.to_string()).collect());
    }
    tls
}

fn host(server: &Destination) -> String {
    match server {
        Destination::Domain(name, _) => name.to_string(),
        Destination::Socket(address) => address.ip().to_string(),
    }
}

fn metadata(server: &Destination, network: Network) -> Metadata {
    Metadata::new(
        Arc::from(""),
        "",
        network,
        SocketAddr::from(([0, 0, 0, 0], 0)),
        server.clone(),
    )
}

impl Connector for Outbound {
    fn stream(&self, leg: Option<&Leg>, alpn: &'static [&'static str]) -> Result<Dial, String> {
        let (server, tls) = self.leg(leg);
        let tls = match tls.filter(|tls| tls.enabled) {
            Some(tls) => Some(self.tls(server, tls, alpn)?),
            None => None,
        };
        let dialer = Arc::clone(&self.dialer);
        let metadata = metadata(server, Network::Tcp);
        Ok(Arc::new(move || {
            let (dialer, tls, metadata) = (Arc::clone(&dialer), tls.clone(), metadata.clone());
            Box::pin(async move {
                match (&tls, dialer.stream(&metadata).await?) {
                    (Some(tls), Stream::Tcp(tcp)) => tls.connect_tcp(tcp, true).await,
                    (Some(tls), stream) => tls.connect(stream).await,
                    (None, stream) => Ok(stream),
                }
            })
        }))
    }

    fn quic(
        &self,
        leg: Option<&Leg>,
        alpn: &'static [&'static str],
    ) -> Result<ours_transport_api::QuicDial, String> {
        let (server, tls) = self.leg(leg);
        let tls = tls.filter(|tls| tls.enabled).ok_or("QUIC needs TLS")?;
        let dial = self.quic.as_ref().ok_or(QUIC_UNAVAILABLE)?;
        dial(
            Arc::clone(&self.dialer),
            metadata(server, Network::Udp),
            &offering(tls, alpn),
            &host(server),
            alpn,
        )
    }
}
