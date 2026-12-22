//! The `shadowtls` outbound (`protocol/shadowtls/outbound.go` in sing-box 1.14.4): a connection
//! to the server, whatever destination is asked for. Another outbound's `detour` uses it.

use ours_config::dial::DialerContext;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use crate::options::ShadowTLSOutboundOptions;
use ours_api::tls::{TlsClient, connect_inner};
use ours_api::{BoxFuture, Context, Destination, Metadata, Network, Outbound, PacketConn, Stream};
use ours_tls_options::OutboundUTLSOptions;

use crate::Io;
use crate::frame::{invalid, sign_client_hello};
use crate::v3::{HandshakeStream, VerifiedStream, chains};

/// `C.TCPTimeout`: the TLS handshake timeout when the options set none.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub struct ShadowTlsOutbound {
    tag: String,
    dialer: Arc<dyn ours_api::dial::Dialer>,
    server: Destination,
    tls: Arc<dyn TlsClient>,
    handshake_timeout: Duration,
    version: i64,
    password: String,
}

pub fn build(
    tag: &str,
    options: &ShadowTLSOutboundOptions,
    blocks: &ours_api::config::Blocks,
    cx: &Context<'_>,
) -> Result<Arc<dyn Outbound>, String> {
    let tls_block = blocks.get::<ours_tls_options::OutboundTLSOptions>("tls");
    let mut tls = tls_block.ok_or("a `tls` block is required")?.clone();
    let version = if options.version == 0 {
        1
    } else {
        options.version
    };
    match version {
        1 => {
            // The server tells the handshake's end by TLS 1.2's records.
            tls.min_version = "1.2".to_string();
            tls.max_version = "1.2".to_string();
        }
        2 => {}
        3 => {
            // Only the uTLS engine writes a ClientHello this crate can sign.
            if !tls.utls.is_some() {
                tls.utls = Some(OutboundUTLSOptions {
                    fingerprint: "chrome".to_string(),
                });
            }
        }
        version => return Err(format!("unknown protocol version: {version}")),
    }
    let server = &options.server;
    if server.server.is_empty() || server.server_port == 0 {
        return Err("server and server_port are required".to_string());
    }
    let destination = server.destination();
    let factory = ours_tls_options::Tls::of(cx.services)?;
    let client = if version == 3 {
        let password = options.password.clone();
        factory.client_sealed(
            &tls,
            &server.server,
            Arc::new(move |hello, session_id| sign_client_hello(&password, hello, session_id)),
        )?
    } else {
        factory.client(&tls, &server.server)?
    };
    Ok(Arc::new(ShadowTlsOutbound {
        tag: tag.to_string(),
        dialer: cx.dialer(tag, blocks)?,
        server: destination,
        tls: client,
        handshake_timeout: tls
            .handshake_timeout
            .positive()
            .unwrap_or(HANDSHAKE_TIMEOUT),
        version,
        password: options.password.clone(),
    }))
}

impl ShadowTlsOutbound {
    async fn connect(&self, metadata: &Metadata) -> io::Result<Io> {
        let to_server = metadata.to_server(Network::Tcp, &self.server);
        let conn = crate::into_io(self.dialer.stream(&to_server).await?);
        match self.version {
            1 => connect_inner(&*self.tls, conn).await,
            2 => {
                // The TLS client's own limit does not cover the end of a record read after it.
                let connecting = crate::v2::connect(&*self.tls, conn, &self.password);
                match tokio::time::timeout(self.handshake_timeout, connecting).await {
                    Ok(stream) => Ok(Box::new(stream?)),
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "TLS handshake: timed out",
                    )),
                }
            }
            _ => {
                let handshake =
                    connect_inner(&*self.tls, HandshakeStream::new(conn, &self.password))
                        .await?
                        .finish();
                let (Some(random), Some(read_hmac)) =
                    (handshake.server_random, handshake.read_hmac)
                else {
                    return Err(invalid("traffic hijacked"));
                };
                if !handshake.authorized {
                    return Err(invalid("traffic hijacked"));
                }
                let (add, verify) = chains(&self.password, &random, true);
                Ok(Box::new(VerifiedStream::new(
                    handshake.io,
                    handshake.rest,
                    Vec::new(),
                    add,
                    verify,
                    Some(read_hmac),
                )))
            }
        }
    }
}

impl Outbound for ShadowTlsOutbound {
    fn server(&self) -> Option<&Destination> {
        Some(&self.server)
    }

    fn supports(&self, network: Network) -> bool {
        network == Network::Tcp
    }

    fn kind(&self) -> &'static str {
        "shadowtls"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move { Ok(Stream::Boxed(self.connect(metadata).await?)) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported network: udp",
            ))
        })
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        Some(self.dialer.host_cell())
    }
}
