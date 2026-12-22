//! The transport over QUIC: the variant `quic` of the point `transport`, which dials for an
//! outbound's transport and listens for an inbound's.

use std::io;
use std::sync::Arc;

use ours_api::session::unmap;
use ours_api::{BoxFuture, ComponentId, Handover, ShardInfo};
use ours_config::options::ListenOptions;
use ours_runtime::listen;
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
    // quic-go's HTTP/3 client takes no streams from the server.
    parameters.max_concurrent_bidi_streams(0u32.into());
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
        let transport = Arc::clone(&self.transport);
        let task = ours_api::task::spawn(ours_quic::accept(
            endpoint.clone(),
            name.to_string(),
            HANDSHAKE_TIMEOUT,
            self.listen.socket.max_handshakes,
            move |connection, source| {
                let (transport, name, serve) = (
                    Arc::clone(&transport),
                    Arc::clone(&name),
                    Arc::clone(&serve),
                );
                async move {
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
                }
            },
        ));
        self.running.push(endpoint, task);
        Ok(())
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        self.running.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_quic::server::Listen;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    fn data(name: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../system/tls/tests/data")
                .join(name),
        )
        .unwrap()
    }

    struct Refuses;
    impl ServerTransport for Refuses {
        fn kind(&self) -> &'static str {
            "test"
        }
        fn accept<'a>(
            &'a self,
            _: ours_api::Stream,
            _: SocketAddr,
        ) -> BoxFuture<'a, io::Result<ours_transport_api::Connection>> {
            Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
        }
    }

    /// Clients whose handshakes never end, because what the server answers is dropped, hold the
    /// inbound's handshakes: past half of `max_handshakes` the next is asked to retry.
    #[tokio::test]
    async fn handshakes_past_half_the_limit_are_retried() {
        let provider = Arc::new(ours_tls13::ring_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(&data("server.pem")).unwrap()],
                PrivateKeyDer::from_pem_slice(&data("server.key")).unwrap(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let parameters = Arc::new(ours_quic::TransportConfig::default());
        let address: SocketAddr = {
            let free = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            free.local_addr().unwrap()
        };
        let mut listen = Listen {
            address,
            socket: Default::default(),
            udp_timeout: Duration::from_secs(60),
            detour: String::new(),
            identity: None,
        };
        listen.socket.max_handshakes = Some(4);
        let listener = Listener {
            listen,
            config: ours_quic::server_config(tls, Arc::clone(&parameters)).unwrap(),
            transport: Arc::new(Refuses),
            running: Default::default(),
        };
        listener
            .start(
                &ours_api::ComponentId::new(ours_api::component::ComponentKind::Inbound, "in"),
                &ShardInfo {
                    index: 0,
                    count: 1,
                    cpu: None,
                    owned: true,
                },
                &ours_api::Handover::new(1),
                "inbound/vless[in]".into(),
                Arc::new(|_, _, _| Box::pin(async {})),
            )
            .unwrap();

        // Forwards each client's packets to the server and keeps the first byte of each answer.
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        upstream.connect(address).await.unwrap();
        let relay_address = relay.local_addr().unwrap();
        ours_api::task::spawn({
            let upstream = Arc::clone(&upstream);
            async move {
                let mut buf = [0; 2048];
                while let Ok((n, _)) = relay.recv_from(&mut buf).await {
                    let _ = upstream.send(&buf[..n]).await;
                }
            }
        });
        let (answers, mut answered) = tokio::sync::mpsc::unbounded_channel();
        ours_api::task::spawn(async move {
            let mut buf = [0; 2048];
            while let Ok(n) = upstream.recv(&mut buf).await {
                if n > 0 && answers.send(buf[0]).is_err() {
                    return;
                }
            }
        });

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(&data("ca.pem")).unwrap())
            .unwrap();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = ours_quic::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(ours_quic::client_config(client_tls, parameters).unwrap());

        let (mut retries, mut handshakes) = (0, 0);
        let mut connecting = Vec::new();
        for _ in 0..8 {
            connecting.push(client.connect(relay_address, "example.com").unwrap());
            let first = tokio::time::timeout(Duration::from_secs(5), answered.recv())
                .await
                .expect("an answer to a new client")
                .unwrap();
            // A long header: 0x30 bits 3 for Retry, 0 for Initial (a handshake or a refusal).
            match (first & 0x80 != 0, first & 0x30) {
                (true, 0x30) => retries += 1,
                (true, 0) => handshakes += 1,
                other => panic!("unexpected answer {first:#04x} ({other:?})"),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            while answered.try_recv().is_ok() {}
        }
        assert_eq!(
            (handshakes, retries),
            (2, 6),
            "first answers to 8 clients against max_handshakes 4"
        );
        listener.close().await;
    }
}
