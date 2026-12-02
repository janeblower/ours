//! The `vless` outbound (`protocol/vless/outbound.go` in sing-box 1.14.4).

use ours_config::dial::DialerContext;
use std::io;
use std::sync::Arc;

use crate::options::VLESSOutboundOptions;
use ours_api::{BoxFuture, Context, Destination, Metadata, Network, Outbound, PacketConn, Stream};

use crate::conn::{Conn, VlessStream};
use crate::packet::{Encoding, PacketStream};
use crate::protocol::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, FLOW_VISION, Request, configured_uuid, write_request,
};
use crate::vision::Vision;

pub struct VlessOutbound {
    tag: String,
    /// Connects to the server as `direct` would.
    dialer: Arc<dyn ours_api::dial::Dialer>,
    server: Destination,
    uuid: [u8; 16],
    flow: String,
    tls: Option<Arc<dyn ours_api::tls::TlsClient>>,
    #[cfg(feature = "vlessenc")]
    encryption: Option<ours_vlessenc::Client>,
    transport: Option<Arc<dyn ours_transport_api::ClientTransport>>,
    tcp: bool,
    udp: bool,
    encoding: Encoding,
}

pub fn build(
    tag: &str,
    options: &VLESSOutboundOptions,
    blocks: &ours_api::config::Blocks,
    cx: &Context<'_>,
) -> Result<Arc<dyn Outbound>, String> {
    if options
        .transport
        .as_ref()
        .is_some_and(|transport| !transport.type_name.is_empty())
    {
        return Err(
            "transport: set it in the native configuration's `transport` block".to_string(),
        );
    }
    #[cfg(not(feature = "vlessenc"))]
    crate::check_encryption(&options.encryption)?;
    if options
        .multiplex
        .as_ref()
        .is_some_and(|multiplex| multiplex.enabled)
    {
        return Err("multiplex: set it in the native configuration's `mux` block".to_string());
    }
    #[cfg(feature = "mux")]
    let multiplex = blocks.get::<ours_api::mux::Client>("mux");
    #[cfg(not(feature = "mux"))]
    let multiplex: Option<()> = None;
    #[cfg(feature = "mux-xray")]
    if multiplex.is_some_and(|client| client.0.cool()) && options.flow == FLOW_VISION {
        // Xray's server breaks a mux.cool connection under Vision that carries TCP.
        return Err("mux: xray: not with the Vision flow".to_string());
    }
    let tls_block = ours_tls_options::block::outbound(blocks, &options.tls)?;
    let server = &options.server;
    let destination = server.destination();
    // The connection to the server is the dialer's: its `detour`, `netns`, bind addresses and
    // `override_*` mean here what they mean for a direct outbound.
    let dialer = cx.dialer(tag, blocks)?;
    let connector = crate::connector::Outbound {
        dialer: Arc::clone(&dialer),
        server: destination.clone(),
        tls: tls_block.cloned(),
        tls_factory: ours_tls_options::Tls::of(cx.services).ok(),
        quic: crate::connector::quic(cx.services).map(|quic| (quic.dial)(cx.services)),
    };
    let setup = ours_transport_api::Setup {
        tls: tls_block.is_some_and(|tls| tls.enabled),
        reality: tls_block.is_some_and(|tls| {
            tls.enabled && tls.reality.as_ref().is_some_and(|reality| reality.enabled)
        }),
        server_name: tls_block.map_or_else(String::new, |tls| tls.server_name.clone()),
        alpn: tls_block
            .filter(|tls| tls.enabled)
            .map_or_else(Vec::new, |tls| tls.alpn.0.clone()),
        connector: Some(ours_transport_api::Connectors(Arc::new(connector))),
        browser: tls_block.and_then(|tls| {
            ours_tls_options::Tls::of(cx.services)
                .ok()
                .and_then(|factory| factory.browser(tls))
        }),
        ..Default::default()
    };
    let transport = ours_transport_api::client(blocks, &setup, ours_transport_api::Caps::STREAM)?;

    match options.flow.as_str() {
        "" | FLOW_VISION => {}
        flow => return Err(format!("unsupported flow: {flow}")),
    }
    let encoding = match options.packet_encoding.as_deref() {
        None | Some("xudp") => Encoding::XudpClient,
        Some("") => Encoding::Plain,
        Some("packetaddr") => Encoding::PacketAddr,
        Some(other) => return Err(format!("unknown packet encoding: {other}")),
    };
    if transport.is_some()
        && (options.encryption.is_empty() || options.encryption == "none")
        && !options.flow.is_empty()
    {
        return Err("flow: Vision over transports is not supported".into());
    }
    let tls = match tls_block.filter(|tls| {
        tls.enabled
            && !transport
                .as_ref()
                .is_some_and(|transport| transport.dials())
    }) {
        Some(tls) => {
            let mut tls = tls.clone();
            if tls.alpn.is_empty()
                && let Some(transport) = &transport
            {
                tls.alpn = ours_codec::types::Listable(
                    transport.alpn().iter().map(|v| v.to_string()).collect(),
                );
            }
            Some(ours_tls_options::Tls::of(cx.services)?.client(&tls, &server.server)?)
        }
        None => None,
    };
    let networks = options.network.build();
    let outbound: Arc<dyn Outbound> = Arc::new(VlessOutbound {
        tag: tag.to_string(),
        dialer,
        server: destination,
        uuid: configured_uuid(&options.uuid, &format!("outbound/vless[{tag}]")),
        flow: options.flow.clone(),
        tls,
        #[cfg(feature = "vlessenc")]
        encryption: ours_vlessenc::Client::with_cipher(
            &options.encryption,
            match options.encryption_cipher.as_str() {
                "" | "auto" | "aes-256-gcm" => true,
                "chacha20-poly1305" => false,
                _ => return Err("unsupported encryption_cipher".into()),
            },
        )?,
        transport,
        tcp: networks.contains(&"tcp") || multiplex.is_some(),
        udp: networks.contains(&"udp"),
        encoding,
    });
    match multiplex {
        #[cfg(feature = "mux")]
        Some(client) => client.0.wrap(
            outbound,
            networks.contains(&"tcp"),
            networks.contains(&"udp"),
        ),
        _ => Ok(outbound),
    }
}

impl VlessOutbound {
    /// A connection to the server, with its TLS if any. The kernel takes the TLS over at once,
    /// unless Vision will need the TCP connection under it; then only a direction where Vision
    /// ends padding without going direct, later.
    async fn connect(&self, metadata: &Metadata, vision: bool) -> io::Result<Conn> {
        let to_server = || metadata.to_server(Network::Tcp, &self.server);
        let conn = if let Some(transport) = &self.transport {
            let stream = ours_transport_api::connect_client(
                transport.as_ref(),
                ours_transport_api::Request::new(self.server.clone()),
                async || {
                    Ok(self
                        .connect_server(&to_server(), vision)
                        .await?
                        .into_stream())
                },
                || {
                    let dialer = Arc::clone(&self.dialer);
                    let tls = self.tls.clone();
                    let metadata = to_server();
                    Arc::new(move || {
                        let dialer = Arc::clone(&dialer);
                        let tls = tls.clone();
                        let metadata = metadata.clone();
                        Box::pin(async move {
                            match (&tls, dialer.stream(&metadata).await?) {
                                (Some(tls), Stream::Tcp(tcp)) => tls.connect_tcp(tcp, true).await,
                                (Some(tls), stream) => tls.connect(stream).await,
                                (None, stream) => Ok(stream),
                            }
                        })
                    })
                },
            )
            .await?;
            Conn::from(stream)
        } else {
            self.connect_server(&to_server(), vision).await?
        };
        let conn = self.encrypt(conn).await?;
        if vision && !conn.supports_vision() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "initialize vision: vision: not a valid supported TLS connection",
            ));
        }
        Ok(conn)
    }

    // A detour can return an arbitrary stream. Only our own TLS takes a plain TCP socket.
    async fn connect_server(&self, metadata: &Metadata, vision: bool) -> io::Result<Conn> {
        let stream = self.dialer.stream(metadata).await?;
        Ok(match &self.tls {
            Some(tls) => match stream {
                Stream::Tcp(tcp) => Conn::from(tls.connect_tcp(tcp, !vision).await?),
                other => Conn::from(tls.connect(other).await?),
            },
            None => Conn::from(stream),
        })
    }

    async fn encrypt(&self, conn: Conn) -> io::Result<Conn> {
        #[cfg(feature = "vlessenc")]
        if let Some(e) = &self.encryption {
            return Ok(Conn::Encrypted(Box::new(
                e.connect(conn.into_stream()).await?,
            )));
        }
        Ok(conn)
    }

    fn stream(&self, conn: Conn, request: Vec<u8>, vision: bool) -> VlessStream {
        let stream = VlessStream::client(conn, request, vision.then(|| Vision::new(self.uuid)));
        match &self.tls {
            Some(tls) if vision => {
                let (tx, rx) = tls.kernel();
                stream.with_kernel(tx, rx)
            }
            _ => stream,
        }
    }

    fn request(
        &self,
        command: u8,
        destination: Option<Destination>,
        flow: &str,
    ) -> io::Result<Vec<u8>> {
        let mut request = Vec::with_capacity(64);
        write_request(
            &Request {
                uuid: self.uuid,
                command,
                destination,
                flow: flow.to_string(),
            },
            &mut request,
        )?;
        Ok(request)
    }
}

impl Outbound for VlessOutbound {
    fn server(&self) -> Option<&Destination> {
        Some(&self.server)
    }

    fn supports(&self, network: ours_api::Network) -> bool {
        match network {
            ours_api::Network::Tcp => self.tcp,
            ours_api::Network::Udp => self.udp,
        }
    }
    fn multiplex(&self) -> bool {
        self.transport.as_ref().is_some_and(|t| t.multiplex())
    }

    fn kind(&self) -> &'static str {
        "vless"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            if !self.tcp {
                return Err(ours_api::Network::Tcp.unsupported());
            }
            // Xray's mux.cool goes by command Mux, the address left out.
            #[cfg(feature = "mux-xray")]
            if ours_api::mux::is_session(&metadata.destination, ours_wire::cool::DESTINATION) {
                let conn = self.connect(metadata, false).await?;
                let stream = self.stream(conn, self.request(COMMAND_MUX, None, "")?, false);
                return Ok(Stream::Spliced(Box::new(stream)));
            }
            let vision = self.flow == FLOW_VISION;
            let conn = self.connect(metadata, vision).await?;
            let request =
                self.request(COMMAND_TCP, Some(metadata.destination.clone()), &self.flow)?;
            let stream = self.stream(conn, request, vision);
            Ok(Stream::Spliced(Box::new(stream)))
        })
    }

    fn connect_packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async move {
            if !self.udp {
                return Err(ours_api::Network::Udp.unsupported());
            }
            let destination = metadata.destination.clone();
            let (request, vision) = match self.encoding {
                // sing-vmess leaves the flow out of a plain packet request.
                Encoding::Plain => (
                    self.request(COMMAND_UDP, Some(destination.clone()), "")?,
                    false,
                ),
                Encoding::PacketAddr => {
                    if !matches!(destination, Destination::Socket(_)) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "packetaddr: domain destination is not supported",
                        ));
                    }
                    let magic = Destination::Domain(Arc::from("sp.packet-addr.v2fly.arpa"), 0);
                    (self.request(COMMAND_UDP, Some(magic), "")?, false)
                }
                _ => (
                    self.request(COMMAND_MUX, None, &self.flow)?,
                    self.flow == FLOW_VISION,
                ),
            };
            let conn = self.connect(metadata, vision).await?;
            let stream = self.stream(conn, request, vision);
            Ok(
                Box::new(PacketStream::new(stream, self.encoding, destination))
                    as Box<dyn PacketConn>,
            )
        })
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        Some(self.dialer.host_cell())
    }
}
