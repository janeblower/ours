//! The transport over QUIC: the variant `quic` of the point `transport`, which dials for an
//! outbound's transport and listens for an inbound's.

use std::io;
use std::sync::Arc;

use ours_api::session::unmap;
use ours_api::{BoxFuture, ComponentId, Handover, ShardInfo};
use ours_config::options::ListenOptions;
use ours_runtime::{balance, listen};
use ours_tls_options::{InboundTLSOptions, OutboundTLSOptions};
use ours_transport_api::{
    HANDSHAKE_TIMEOUT, Quic, QuicDial, QuicDialer, QuicListener, QuicServe, ServerTransport,
};

pub(crate) const QUIC: Quic<ListenOptions> = Quic {
    dial: dialer,
    listen: listener,
};

/// Dials HTTP/3 with the QUIC TLS of the configuration being built, kept for transports that
/// dial later; a build without the `tls` module fails once QUIC needs TLS.
fn dialer(services: &ours_api::Services) -> QuicDialer {
    let factory = ours_quic::tls::Factory::of(services);
    let budget = ours_quic::window_budget(services);
    Arc::new(
        move |dialer: Arc<dyn ours_api::dial::Dialer>,
              metadata: ours_api::Metadata,
              options: &OutboundTLSOptions,
              server_name: &str,
              alpn: &[&str]| {
            let factory = factory.as_ref().map_err(String::clone)?;
            dial(
                dialer,
                metadata,
                factory.client(options, server_name, alpn)?,
                &budget,
            )
        },
    )
}

/// Dials HTTP/3 using the outbound's socket, detour, and TLS configuration.
fn dial(
    dialer: Arc<dyn ours_api::dial::Dialer>,
    metadata: ours_api::Metadata,
    tls: ours_quic::tls::ClientTls,
    budget: &ours_quic::QuicWindowBudget,
) -> Result<QuicDial, String> {
    let name = tls.server_name().to_string();
    let mut parameters = ours_quic::TransportConfig::default();
    ours_quic::transport(&mut parameters, &Default::default(), budget)?;
    // XHTTP keeps connections idle across sessions, as quic-go's HTTP/3 client does.
    parameters.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
    let config = tls.config(Arc::new(parameters))?;
    Ok(Arc::new(move || {
        let (dialer, config, metadata, name) = (
            Arc::clone(&dialer),
            config.clone(),
            metadata.clone(),
            name.clone(),
        );
        Box::pin(async move {
            let dialed = ours_quic::dial(&*dialer, &metadata, None).await?;
            let (endpoint, connection) =
                ours_quic::connect(dialed.socket, dialed.remote, config, &name, false).await?;
            Ok(ours_transport_api::QuicConnection {
                connection,
                endpoint,
            })
        })
    }))
}

fn listener(
    listen: &ListenOptions,
    transport: Arc<dyn ServerTransport>,
    services: &ours_api::Services,
    tls: Option<&InboundTLSOptions>,
) -> Result<Box<dyn QuicListener>, String> {
    let tls = tls.ok_or("a transport over QUIC needs TLS")?;
    let tls = ours_quic::tls::Factory::of(services)?.server(tls, transport.alpn())?;
    Ok(Box::new(Listener::new(listen, tls, transport, services)?))
}

struct Listener {
    listen: ours_quic::server::Listen,
    config: ours_quic::ServerConfig,
    transport: Arc<dyn ServerTransport>,
    running: ours_quic::server::Running,
}

impl Listener {
    fn new(
        listen: &ListenOptions,
        tls: ours_quic::tls::ServerTls,
        transport: Arc<dyn ServerTransport>,
        services: &ours_api::Services,
    ) -> Result<Self, String> {
        let mut parameters = ours_quic::TransportConfig::default();
        ours_quic::transport(
            &mut parameters,
            &Default::default(),
            &ours_quic::window_budget(services),
        )?;
        // HTTP/3 opens a bidirectional QUIC stream per request.
        parameters.max_concurrent_bidi_streams(512u32.into());
        Ok(Self {
            listen: ours_quic::server::Listen::new(listen, services)?,
            config: tls.config(Arc::new(parameters))?,
            transport,
            running: Default::default(),
        })
    }
}

impl QuicListener for Listener {
    fn start(
        &self,
        id: &ComponentId,
        shard: &ShardInfo,
        sockets: &Handover,
        name: Arc<str>,
        serve: QuicServe,
    ) -> io::Result<()> {
        let udp = self.listen.bind(id, shard, sockets)?;
        let local = unmap(udp.local_addr()?);
        if shard.index == 0 {
            tracing::info!("{name}: udp server started at {local}");
        }
        let endpoint = ours_quic::listen(udp, self.config.clone(), None)?;
        let accept = endpoint.clone();
        let transport = Arc::clone(&self.transport);
        let task = ours_api::task::spawn(async move {
            while let Some(incoming) = accept.accept().await {
                let transport = Arc::clone(&transport);
                let name = Arc::clone(&name);
                let serve = Arc::clone(&serve);
                balance::spawn(async move {
                    let source = unmap(incoming.remote_address());
                    let connection = match tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming).await {
                        Ok(Ok(connection)) => connection,
                        Ok(Err(error)) => return listen::refused(&name, source, &error),
                        Err(_) => {
                            return listen::refused(&name, source, &"QUIC handshake timed out");
                        }
                    };
                    let incoming = match transport.accept_quic(connection.into(), source).await {
                        Ok(incoming) => incoming,
                        Err(error) => return listen::refused(&name, source, &error),
                    };
                    if let Err(error) = incoming
                        .serve(HANDSHAKE_TIMEOUT, move |connection| {
                            let peer = connection.remote.unwrap_or(source);
                            serve(connection, peer, local)
                        })
                        .await
                    {
                        listen::refused(&name, source, &error);
                    }
                });
            }
        });
        self.running.push(endpoint, task);
        Ok(())
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        self.running.close()
    }
}
