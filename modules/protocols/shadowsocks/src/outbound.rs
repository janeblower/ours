//! The `shadowsocks` outbound: a TCP stream and a UDP flow to the server, both sealed.
//!
//! A SIP003 `plugin` opens the TCP connections in place of the dialer. `udp_over_tcp` carries
//! UDP in a stream to the UoT address, and `mux` puts sing-mux sessions over the streams, as
//! sing-box does: not both.

use ours_config::dial::DialerContext;
use std::io;
use std::sync::Arc;

use crate::options::ShadowsocksOutboundOptions;
use ours_api::dial::Dialer;
use ours_api::{BoxFuture, Context, Destination, Metadata, Network, Outbound, PacketConn, Stream};
use tokio::io::AsyncWriteExt;

use crate::method::Method;
use crate::plugin::Plugin;
use crate::stream::Stream as SsStream;
use crate::udp::{ClientSession, open_reply, seal_client};

pub struct ShadowsocksOutbound {
    tag: String,
    dialer: Arc<dyn Dialer>,
    server: Destination,
    method: Arc<Method>,
    tcp: bool,
    udp: bool,
    plugin: Option<Arc<dyn Plugin>>,
    /// The UoT version UDP goes over, if it does.
    uot: Option<u8>,
}

pub fn build(
    tag: &str,
    options: &ShadowsocksOutboundOptions,
    blocks: &ours_api::config::Blocks,
    cx: &Context<'_>,
) -> Result<Arc<dyn Outbound>, String> {
    if options.plugin.is_empty() && !options.plugin_options.is_empty() {
        return Err("plugin_opts: no plugin to take them".to_string());
    }
    if options
        .multiplex
        .as_ref()
        .is_some_and(|multiplex| multiplex.enabled)
    {
        return Err("multiplex: set it in the native configuration's `mux` block".to_string());
    }
    let uot = options
        .udp_over_tcp
        .as_ref()
        .filter(|uot| uot.enabled)
        .map(|uot| uot.version);
    if uot.is_some_and(|version| version > 2) {
        return Err("udp_over_tcp: unknown version".to_string());
    }
    #[cfg(feature = "mux")]
    let multiplex = blocks.get::<ours_api::mux::Client>("mux");
    #[cfg(feature = "mux")]
    if multiplex.is_some_and(|client| client.0.cool()) {
        return Err("mux: xray: mux.cool is for VLESS".to_string());
    }
    #[cfg(feature = "mux")]
    let multiplex = multiplex.filter(|_| uot.is_none());
    #[cfg(not(feature = "mux"))]
    let multiplex: Option<()> = None;
    let method = Method::parse(&options.method, &options.password)?
        .with_clock(ours_config::options::clock(cx.services));
    let server = &options.server;
    let destination = server.destination();
    let networks = options.network.build();
    let dialer = cx.dialer(tag, blocks)?;
    let plugin = match options.plugin.as_str() {
        "" => None,
        name => Some(crate::plugin::build(
            name,
            &options.plugin_options,
            &destination,
            cx,
        )?),
    };
    let outbound = Arc::new(ShadowsocksOutbound {
        tag: tag.to_string(),
        dialer,
        server: destination,
        method: Arc::new(method),
        tcp: networks.contains(&"tcp") || multiplex.is_some(),
        udp: networks.contains(&"udp"),
        plugin,
        uot,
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

impl Outbound for ShadowsocksOutbound {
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
        "shadowsocks"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            if !self.tcp {
                return Err(ours_api::Network::Tcp.unsupported());
            }
            self.stream_to(metadata, &metadata.destination).await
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
            if let Some(version) = self.uot {
                let magic = if version == 1 {
                    ours_uot::MAGIC_V1
                } else {
                    ours_uot::MAGIC_V2
                };
                let mut stream = self
                    .stream_to(metadata, &Destination::Domain(Arc::from(magic), 0))
                    .await?;
                if version != 1 {
                    stream
                        .write_all(&ours_uot::request(&metadata.destination)?)
                        .await?;
                }
                return Ok(Box::new(ours_uot::PacketStream::new(stream)) as Box<dyn PacketConn>);
            }
            let to_server = metadata.to_server(metadata.network, &self.server);
            let conn = self.dialer.packet(&to_server).await?;
            let mut bytes = [0u8; 8];
            crate::stream::fill_random(&mut bytes)?;
            let session_id = u64::from_be_bytes(bytes);
            Ok(Box::new(ClientFlowConn {
                conn,
                method: Arc::clone(&self.method),
                server: self.server.clone(),
                session_id,
                packet_id: 0,
                reply: ClientSession {
                    local_id: session_id,
                    ..ClientSession::default()
                },
            }) as Box<dyn PacketConn>)
        })
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        Some(self.dialer.host_cell())
    }
}

impl ShadowsocksOutbound {
    /// A sealed stream to `destination`, over the plugin when there is one.
    async fn stream_to(
        &self,
        metadata: &Metadata,
        destination: &Destination,
    ) -> io::Result<Stream> {
        let to_server = metadata.to_server(Network::Tcp, &self.server);
        let conn = match &self.plugin {
            Some(plugin) => plugin.connect(&*self.dialer, &to_server).await?,
            None => self.dialer.stream(&to_server).await?,
        };
        let stream = SsStream::client(conn, Arc::clone(&self.method), destination)?;
        Ok(Stream::Spliced(Box::new(stream)))
    }
}

/// A client flow over the dialer's packet connection, including detours.
struct ClientFlowConn {
    conn: Box<dyn PacketConn>,
    method: Arc<Method>,
    server: Destination,
    session_id: u64,
    packet_id: u64,
    reply: ClientSession,
}

impl PacketConn for ClientFlowConn {
    fn enable_batching(&mut self) {
        self.conn.enable_batching();
    }
    fn poll_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<(ours_bufpool::Buf, Destination)>> {
        loop {
            let (datagram, _) = std::task::ready!(self.conn.poll_recv(cx))?;
            let (destination, payload) = match open_reply(
                &self.method,
                self.method.client_psk(),
                &datagram,
                &mut self.reply,
            ) {
                Ok(packet) => packet,
                Err(error) => {
                    tracing::debug!("shadowsocks: dropped a reply: {error}");
                    continue;
                }
            };
            let mut packet = ours_bufpool::packet_buf(payload.len());
            packet
                .extend_from_slice(&payload)
                .map_err(io::Error::other)?;
            return std::task::Poll::Ready(Ok((packet, destination)));
        }
    }

    fn poll_send_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.conn.poll_send_ready(cx)
    }

    fn poll_flush(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        self.conn.poll_flush(cx)
    }

    fn send(&mut self, packet: ours_bufpool::Buf, destination: &Destination) -> io::Result<()> {
        self.packet_id = self.packet_id.wrapping_add(1);
        let sealed = seal_client(
            &self.method,
            self.method.client_psk(),
            self.session_id,
            self.packet_id,
            destination,
            &packet,
        )?;
        let mut packet = ours_bufpool::packet_buf(sealed.len());
        packet
            .extend_from_slice(&sealed)
            .map_err(io::Error::other)?;
        self.conn.send(packet, &self.server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn built(config: &str) -> Result<Arc<dyn Outbound>, String> {
        let outbounds: Vec<ShadowsocksOutboundOptions> =
            ours_codec::entities(config.as_bytes(), "outbounds").unwrap();
        let options = &outbounds[0];
        let dns = Arc::new(ours_api::DnsCell::new());
        let certificates = ours_mod_tls::Certificates::new(None).unwrap();
        let mut services = ours_api::Services::of(Arc::clone(&certificates));
        ours_tls_options::Tls::new(certificates).publish(&mut services);
        ours_config::dial::publish(&mut services, Arc::new(ours_mod_dial::Factory));
        services.insert(Arc::new(ours_api::Extensions::new(&[
            &ours_mod_transport_ws::MODULE,
        ])));
        let cx = Context {
            default_mark: 0,
            dns: &dns,
            services: &services,
            host: None,
        };
        build("ss", options, &ours_api::config::Blocks::new(), &cx)
    }

    #[test]
    fn an_unknown_plugin_is_refused() {
        let error = built(r#"{"outbounds": [{"type": "shadowsocks", "server": "127.0.0.1", "server_port": 1, "method": "aes-256-gcm", "password": "p", "plugin": "kcptun"}]}"#)
            .err()
            .unwrap();
        assert_eq!(error, "plugin not found: kcptun");
    }

    #[test]
    fn the_built_in_plugins_build() {
        for (plugin, options) in [
            ("obfs-local", "obfs=tls;obfs-host=a.example"),
            ("v2ray-plugin", "tls;host=a.example;mux=0"),
        ] {
            let config = format!(
                r#"{{"outbounds": [{{"type": "shadowsocks", "server": "127.0.0.1", "server_port": 1, "method": "aes-256-gcm", "password": "p", "plugin": "{plugin}", "plugin_opts": "{options}"}}]}}"#
            );
            assert!(built(&config).is_ok(), "{plugin}");
        }
        let error = built(r#"{"outbounds": [{"type": "shadowsocks", "server": "127.0.0.1", "server_port": 1, "method": "aes-256-gcm", "password": "p", "plugin": "obfs-local", "plugin_opts": "obfs=xor"}]}"#)
            .err()
            .unwrap();
        assert_eq!(error, "unknown obfs mode xor");
    }

    #[test]
    fn a_plugin_option_without_a_plugin_is_refused() {
        let error = built(r#"{"outbounds": [{"type": "shadowsocks", "server": "127.0.0.1", "server_port": 1, "method": "aes-256-gcm", "password": "p", "plugin_opts": "obfs=http"}]}"#)
            .err()
            .unwrap();
        assert_eq!(error, "plugin_opts: no plugin to take them");
    }

    #[test]
    fn udp_over_tcp_needs_a_known_version() {
        let error = built(r#"{"outbounds": [{"type": "shadowsocks", "server": "127.0.0.1", "server_port": 1, "method": "aes-256-gcm", "password": "p", "udp_over_tcp": {"enabled": true, "version": 3}}]}"#)
            .err()
            .unwrap();
        assert_eq!(error, "udp_over_tcp: unknown version");
    }

    #[test]
    fn an_unknown_method_is_refused() {
        let error = built(r#"{"outbounds": [{"type": "shadowsocks", "server": "127.0.0.1", "server_port": 1, "method": "rc4-md5", "password": "p"}]}"#)
            .err()
            .unwrap();
        assert_eq!(error, "unsupported method: rc4-md5");
    }
}
