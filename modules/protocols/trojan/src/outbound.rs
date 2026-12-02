//! The `trojan` outbound (`protocol/trojan/outbound.go` in sing-box 1.14.4): TLS to the server,
//! then the request and the connection's data, or its packets.

use ours_config::dial::DialerContext;
use std::io;
use std::sync::Arc;

use crate::options::TrojanOutboundOptions;
use ours_api::tls::TlsClient;
use ours_api::{
    BoxFuture, Context, Destination, Metadata, Network, Outbound, PacketConn as PacketFlow, Stream,
};

use crate::conn::Conn;
use crate::protocol::{COMMAND_TCP, COMMAND_UDP, Key, Request, key};
use crate::udp;

pub struct TrojanOutbound {
    tag: String,
    dialer: Arc<dyn ours_api::dial::Dialer>,
    transport: Option<Arc<dyn ours_transport_api::ClientTransport>>,
    server: Destination,
    key: Key,
    tls: Arc<dyn TlsClient>,
    tcp: bool,
    udp: bool,
}

pub fn build(
    tag: &str,
    options: &TrojanOutboundOptions,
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
    if options.password.is_empty() {
        return Err("password is required".to_string());
    }
    if options
        .multiplex
        .as_ref()
        .is_some_and(|multiplex| multiplex.enabled)
    {
        return Err("multiplex: set it in the native configuration's `mux` block".to_string());
    }
    #[cfg(feature = "mux")]
    let multiplex = blocks.get::<ours_api::mux::Client>("mux");
    #[cfg(feature = "mux")]
    if multiplex.is_some_and(|client| client.0.cool()) {
        return Err("mux: xray: mux.cool is for VLESS".to_string());
    }
    #[cfg(not(feature = "mux"))]
    let multiplex: Option<()> = None;

    // Trojan always runs over TLS: an outbound without it cannot speak to a server sing-box would
    // accept, and plain TCP is not Trojan. sing-box's own outbound silently skips TLS here, which
    // reaches nobody; refusing says so instead.
    let tls_block = ours_tls_options::block::outbound(blocks, &options.tls)?;
    let tls_options = tls_block
        .filter(|tls| tls.enabled)
        .ok_or("a `tls` block is required")?;
    let setup = ours_transport_api::Setup {
        tls: true,
        reality: tls_options
            .reality
            .as_ref()
            .is_some_and(|reality| reality.enabled),
        server_name: tls_options.server_name.clone(),
        browser: ours_tls_options::Tls::of(cx.services)
            .ok()
            .and_then(|tls| tls.browser(tls_options)),
        ..Default::default()
    };
    let transport = ours_transport_api::client(blocks, &setup, ours_transport_api::Caps::STREAM)?;
    let mut tls_options = tls_options.clone();
    if tls_options.alpn.is_empty()
        && let Some(transport) = &transport
    {
        tls_options.alpn =
            ours_codec::types::Listable(transport.alpn().iter().map(|v| v.to_string()).collect());
    }

    let server = &options.server;
    if server.server.is_empty() {
        return Err("server is required".to_string());
    }
    if server.server_port == 0 {
        return Err("server_port is required".to_string());
    }
    let destination = server.destination();
    let tls = ours_tls_options::Tls::of(cx.services)?.client(&tls_options, &server.server)?;
    // The connection to the server is the dialer's: `detour`, `netns`, bind addresses and
    // `domain_resolver` mean here what they mean for a direct outbound.
    let dialer = cx.dialer(tag, blocks)?;
    let networks = options.network.build();
    let outbound = Arc::new(TrojanOutbound {
        tag: tag.to_string(),
        dialer,
        transport,
        server: destination,
        key: key(&options.password),
        tls,
        tcp: networks.contains(&"tcp") || multiplex.is_some(),
        udp: networks.contains(&"udp"),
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

impl TrojanOutbound {
    /// A TLS connection to the server. The kernel takes the TLS over at once, both directions.
    async fn connect(&self, metadata: &Metadata) -> io::Result<Conn> {
        let to_server = || metadata.to_server(Network::Tcp, &self.server);
        let Some(transport) = &self.transport else {
            return self.connect_server(&to_server()).await;
        };
        let stream = ours_transport_api::connect_client(
            transport.as_ref(),
            ours_transport_api::Request::new(self.server.clone()),
            async || {
                Ok(self
                    .connect_server(&to_server())
                    .await?
                    .into_stream(Vec::new()))
            },
            || {
                let dialer = Arc::clone(&self.dialer);
                let tls = Arc::clone(&self.tls);
                let metadata = to_server();
                Arc::new(move || {
                    let dialer = Arc::clone(&dialer);
                    let tls = Arc::clone(&tls);
                    let metadata = metadata.clone();
                    Box::pin(async move {
                        match dialer.stream(&metadata).await? {
                            Stream::Tcp(tcp) => tls.connect_tcp(tcp, true).await,
                            stream => tls.connect(stream).await,
                        }
                    })
                })
            },
        )
        .await?;
        Ok(Conn::from(stream))
    }

    // A detour can return an arbitrary stream. Only our own TLS takes a plain TCP socket.
    async fn connect_server(&self, metadata: &Metadata) -> io::Result<Conn> {
        let stream = self.dialer.stream(metadata).await?;
        Ok(match stream {
            Stream::Tcp(tcp) => Conn::from(self.tls.connect_tcp(tcp, true).await?),
            other => Conn::from(self.tls.connect(other).await?),
        })
    }

    fn request(&self, command: u8, destination: Destination) -> Request {
        Request {
            key: self.key,
            command,
            destination,
        }
    }
}

impl Outbound for TrojanOutbound {
    fn server(&self) -> Option<&Destination> {
        Some(&self.server)
    }

    fn supports(&self, network: ours_api::Network) -> bool {
        match network {
            ours_api::Network::Tcp => self.tcp,
            ours_api::Network::Udp => self.udp,
        }
    }

    fn kind(&self) -> &'static str {
        "trojan"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            if !self.tcp {
                return Err(ours_api::Network::Tcp.unsupported());
            }
            let mut conn = self.connect(metadata).await?;
            let request = self.request(COMMAND_TCP, metadata.destination.clone());
            tokio::io::AsyncWriteExt::write_all(&mut conn, &request.encode()).await?;
            Ok(conn.into_stream(Vec::new()))
        })
    }

    fn connect_packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketFlow>>> {
        Box::pin(async move {
            if !self.udp {
                return Err(ours_api::Network::Udp.unsupported());
            }
            let conn = self.connect(metadata).await?;
            let request = self.request(COMMAND_UDP, metadata.destination.clone());
            Ok(Box::new(udp::PacketConn::client(
                conn,
                request.encode(),
                metadata.destination.clone(),
            )) as Box<dyn PacketFlow>)
        })
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        Some(self.dialer.host_cell())
    }
}

#[cfg(all(test, feature = "tls"))]
mod tests {
    use super::*;

    struct Inspect;
    impl Outbound for Inspect {
        fn kind(&self) -> &'static str {
            "test"
        }
        fn tag(&self) -> &str {
            "inspect"
        }
        fn connect_stream<'a>(
            &'a self,
            metadata: &'a Metadata,
        ) -> BoxFuture<'a, io::Result<Stream>> {
            Box::pin(async move {
                assert_eq!(
                    metadata.destination,
                    Destination::Domain("proxy.invalid".into(), 443)
                );
                assert!(metadata.learned().resolved.is_empty());
                Err(io::Error::other("inspected proxy metadata"))
            })
        }
        fn connect_packet<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> BoxFuture<'a, io::Result<Box<dyn PacketFlow>>> {
            Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
        }
    }

    #[tokio::test]
    async fn proxy_dials_do_not_reuse_the_targets_dns_answer() {
        let outbounds: Vec<TrojanOutboundOptions> = ours_codec::entities(br#"{"outbounds":[{"type":"trojan","server":"proxy.invalid","server_port":443,"password":"test","detour":"inspect"}]}"#, "outbounds").unwrap();
        let dns = ours_api::DnsCell::new();
        let certificates = ours_mod_tls::Certificates::new(None).unwrap();
        let mut blocks = ours_api::config::Blocks::default();
        blocks.insert(
            "tls",
            ours_tls_options::block::decode_outbound(
                &ours_json::parse(br#"{"insecure": true}"#).unwrap(),
            )
            .unwrap(),
        );
        let table = ours_api::DialTable::new();
        let mut services = ours_api::Services::of(Arc::clone(&certificates));
        ours_tls_options::Tls::new(certificates).publish(&mut services);
        services.insert(Arc::clone(&table));
        ours_config::dial::publish(&mut services, Arc::new(ours_mod_dial::Factory));
        let cx = Context {
            default_mark: 0,
            dns: &dns,
            services: &services,
            host: None,
        };
        let typed = &outbounds[0];
        blocks.insert("dial", ours_api::config::Decoded::new(typed.dialer.clone()));
        let outbound = build("test", typed, &blocks, &cx).unwrap();
        table.set(std::collections::HashMap::from([(
            "inspect".into(),
            Arc::new(Inspect) as Arc<dyn Outbound>,
        )]));

        let mut meta = Metadata::new(
            "test".into(),
            "test",
            Network::Tcp,
            "127.0.0.1:1".parse().unwrap(),
            Destination::Domain("target.example".into(), 80),
        );
        meta.learn().resolved.push("192.0.2.1".parse().unwrap());
        assert_eq!(
            outbound
                .connect_stream(&meta)
                .await
                .err()
                .unwrap()
                .to_string(),
            "inspected proxy metadata"
        );
        meta.network = Network::Udp;
        assert_eq!(
            outbound
                .connect_packet(&meta)
                .await
                .err()
                .unwrap()
                .to_string(),
            "inspected proxy metadata"
        );
    }
}
