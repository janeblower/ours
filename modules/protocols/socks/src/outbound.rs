//! The `socks` outbound: a SOCKS4, SOCKS4a or SOCKS5 client (`protocol/socks/outbound.go` and
//! sing's `Client`), over TCP and UDP.

use ours_config::dial::DialerContext;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::options::SOCKSOutboundOptions;
use ours_api::dial::Dialer;
use ours_api::{BoxFuture, Context, Destination, Metadata, Network, Outbound, PacketConn, Stream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use ours_proto::socks::associate::{RoutedAssociate, associate_server};
use ours_proto::socks::socks4;
use ours_proto::socks::socks5;
use ours_proto::socks::wire::Wire;
use ours_wire::addr::Variant;

/// The version a client speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    V4,
    V4a,
    V5,
}

impl Version {
    /// The `version` option: `4`, `4a` or `5`, and `5` when it is empty.
    pub fn parse(version: &str) -> Result<Version, String> {
        match version {
            "" | "5" => Ok(Version::V5),
            "4" => Ok(Version::V4),
            "4a" => Ok(Version::V4a),
            other => Err(format!("unknown socks version: {other}")),
        }
    }
}

pub struct SocksOutbound {
    tag: String,
    dialer: Arc<dyn Dialer>,
    server: Destination,
    version: Version,
    username: String,
    password: String,
    tcp: bool,
    udp: bool,
    uot: Option<u8>,
}

pub fn build(
    tag: &str,
    options: &SOCKSOutboundOptions,
    blocks: &ours_api::config::Blocks,
    cx: &Context<'_>,
) -> Result<Arc<dyn Outbound>, String> {
    let version = Version::parse(&options.version.0)?;
    let uot = options
        .udp_over_tcp
        .as_ref()
        .filter(|option| option.enabled)
        .map(|option| option.version);
    if uot.is_some_and(|version| version > 2) {
        return Err("udp_over_tcp: unknown version".into());
    }
    let server = &options.server;
    if server.server.is_empty() {
        return Err("server: missing server address".to_string());
    }
    if server.server_port == 0 {
        return Err("server_port: missing server port".to_string());
    }
    let destination = server.destination();
    // The connection to the server is the dialer's: its `detour`, `netns`, bind addresses and
    // `override_*` mean here what they mean for a direct outbound.
    let dialer = cx.dialer(tag, blocks)?;
    let networks = options.network.build();
    Ok(Arc::new(SocksOutbound {
        tag: tag.to_string(),
        dialer,
        server: destination,
        version,
        username: options.username.clone(),
        password: options.password.clone(),
        tcp: networks.contains(&"tcp"),
        udp: networks.contains(&"udp"),
        uot,
    }))
}

impl SocksOutbound {
    /// A connection to the server, dialed as `tcp` whatever the flow will carry.
    async fn connect(&self, metadata: &Metadata) -> io::Result<Stream> {
        let to_server = metadata.to_server(Network::Tcp, &self.server);
        self.dialer.stream(&to_server).await
    }

    /// Writes a request and reads its reply, for `command`.
    async fn request<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        command: u8,
        destination: Destination,
    ) -> io::Result<SocketAddr> {
        match self.version {
            Version::V4 | Version::V4a => {
                let request = socks4::Request {
                    command,
                    destination,
                    username: self.username.clone(),
                };
                stream.write_all(&socks4::write_request(&request)?).await?;
                let mut response = [0u8; 8];
                stream.read_exact(&mut response).await?;
                let (response, _) =
                    socks4::read_response(&response)?.expect("eight bytes are a reply");
                if response.reply_code != socks4::REPLY_GRANTED {
                    return Err(io::Error::other(format!(
                        "socks4: request rejected, code= {}",
                        response.reply_code
                    )));
                }
                Ok(response.destination)
            }
            Version::V5 => {
                let method = if self.username.is_empty() {
                    socks5::AUTH_NONE
                } else {
                    socks5::AUTH_USERNAME_PASSWORD
                };
                stream
                    .write_all(&socks5::write_auth_request(&socks5::AuthRequest {
                        methods: vec![method],
                    })?)
                    .await?;
                let chosen = self.read_reply(stream, socks5::read_auth_response).await?;
                if chosen == socks5::AUTH_USERNAME_PASSWORD {
                    let auth = socks5::Auth {
                        username: self.username.clone(),
                        password: self.password.clone(),
                    };
                    stream.write_all(&socks5::write_auth(&auth)?).await?;
                    let status = self.read_reply(stream, socks5::read_auth_status).await?;
                    if status != socks5::AUTH_STATUS_SUCCESS {
                        return Err(io::Error::other("socks5: incorrect user name or password"));
                    }
                } else if chosen != socks5::AUTH_NONE {
                    return Err(io::Error::other(format!(
                        "socks5: unsupported auth method: {chosen}"
                    )));
                }
                let destination = if command == socks5::COMMAND_UDP_ASSOCIATE {
                    socks5::associate_request(&destination)
                } else {
                    destination
                };
                stream
                    .write_all(&socks5::write_request(&socks5::Request {
                        command,
                        destination,
                    })?)
                    .await?;
                let reply = self.read_reply(stream, socks5::read_response).await?;
                if reply.reply_code != socks5::REPLY_SUCCESS {
                    return Err(io::Error::other(format!(
                        "socks5: request rejected, code={}",
                        reply.reply_code
                    )));
                }
                reply.bind.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "socks5: reply names no address")
                })
            }
        }
    }

    /// Reads a message whose length its own bytes announce: a reply may carry an address of any
    /// length, so it is read as far as it goes.
    async fn read_reply<S, T>(
        &self,
        stream: &mut S,
        parse: impl Fn(&[u8]) -> Result<Option<(T, usize)>, Wire>,
    ) -> io::Result<T>
    where
        S: AsyncRead + Unpin,
    {
        let mut data = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            match parse(&data) {
                Ok(Some((message, _used))) => return Ok(message),
                Ok(None) => {}
                Err(error) => return Err(error.into()),
            }
            if data.len() > socks5::MAX_REQUEST {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "socks5: reply too long",
                ));
            }
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            data.extend_from_slice(&chunk[..read]);
        }
    }
}

impl Outbound for SocksOutbound {
    fn server(&self) -> Option<&Destination> {
        Some(&self.server)
    }

    fn accepted_on_open(&self) -> bool {
        true
    }

    fn supports(&self, network: ours_api::Network) -> bool {
        match network {
            ours_api::Network::Tcp => self.tcp,
            ours_api::Network::Udp => {
                self.udp && (self.version == Version::V5 || self.uot.is_some())
            }
        }
    }

    fn kind(&self) -> &'static str {
        "socks"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            if !self.tcp {
                return Err(ours_api::Network::Tcp.unsupported());
            }
            let mut stream = self.connect(metadata).await?;
            let command = match self.version {
                Version::V5 => socks5::COMMAND_CONNECT,
                Version::V4 | Version::V4a => socks4::COMMAND_CONNECT,
            };
            let destination = if self.version == Version::V4
                && matches!(metadata.destination, Destination::Domain(..))
            {
                let (addresses, port, _) = self.dialer.addresses(metadata).await?;
                let ip = addresses
                    .into_iter()
                    .map(|ip| ip.to_canonical())
                    .find(|ip| ip.is_ipv4())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "socks4: no IPv4 address")
                    })?;
                Destination::Socket(SocketAddr::new(ip, port))
            } else {
                metadata.destination.clone()
            };
            self.request(&mut stream, command, destination).await?;
            // A plain socket stays one, so the relay can splice it once the reply is out.
            Ok(stream)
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
                let mut stream = self.connect(metadata).await?;
                let magic = if version == 1 {
                    "sp.udp-over-tcp.arpa"
                } else {
                    "sp.v2.udp-over-tcp.arpa"
                };
                let destination = Destination::Domain(Arc::from(magic), 0);
                let command = if self.version == Version::V5 {
                    socks5::COMMAND_CONNECT
                } else {
                    socks4::COMMAND_CONNECT
                };
                self.request(&mut stream, command, destination).await?;
                if version != 1 {
                    let mut request = vec![0];
                    metadata.destination.write(Variant::SOCKS5, &mut request)?;
                    stream.write_all(&request).await?;
                }
                return Ok(Box::new(ours_uot::PacketStream::new(stream)) as Box<dyn PacketConn>);
            }
            if self.version != Version::V5 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "socks4: udp unsupported",
                ));
            }
            let mut control = self.connect(metadata).await?;
            let bind = self
                .request(
                    &mut control,
                    socks5::COMMAND_UDP_ASSOCIATE,
                    metadata.destination.clone(),
                )
                .await?;
            let server = if bind.ip().is_unspecified() {
                match &control {
                    Stream::Tcp(tcp) => Destination::Socket(associate_server(bind, tcp)?),
                    _ => match &self.server {
                        Destination::Socket(addr) => {
                            Destination::Socket(SocketAddr::new(addr.ip(), bind.port()))
                        }
                        Destination::Domain(domain, _) => {
                            Destination::Domain(Arc::clone(domain), bind.port())
                        }
                    },
                }
            } else {
                Destination::Socket(bind)
            };
            let to_server = metadata.to_server(metadata.network, &server);
            let conn = self.dialer.packet(&to_server).await?;
            Ok(Box::new(RoutedAssociate::new(conn, server, control)) as Box<dyn PacketConn>)
        })
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        Some(self.dialer.host_cell())
    }
}
