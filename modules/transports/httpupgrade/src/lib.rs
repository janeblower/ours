//! HTTPUpgrade: a validated HTTP/1.1 upgrade followed by a transparent tunnel.
#![forbid(unsafe_code)]
use ours_api::{BoxFuture, Stream};
use ours_proto::http1::{self, bad};
use ours_transport_api::{
    ClientTransport, Connection, Request, ServerTransport, Setup, forwarded_source,
};
use std::{io, net::SocketAddr};
use tokio::io::AsyncWriteExt;

/// The `transport.httpupgrade` block as configured.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
pub struct Config {
    pub host: String,
    pub path: String,
    pub headers: ours_codec::types::HttpHeader,
    pub trusted_proxies: ours_codec::types::Listable<ours_codec::types::Prefixable>,
}

/// Validated options shared by each connection of one transport.
#[derive(Clone)]
pub struct Options {
    host: String,
    target: String,
    path: String,
    headers: http::HeaderMap,
    trusted: Vec<ours_codec::types::Prefixable>,
}
impl Options {
    pub fn new(options: &Config) -> Result<Self, String> {
        // An IDN goes in punycode.
        if !http1::valid_host(options.host.as_bytes()) {
            return Err(format!("invalid host {:?}", options.host));
        }
        let path = if options.path.starts_with('/') {
            options.path.clone()
        } else {
            format!("/{}", options.path)
        };
        // The path is sent escaped and compared unescaped, as Xray's client and both servers
        // take it, so a `%` is part of the path rather than an escape.
        Ok(Self {
            host: options.host.clone(),
            target: http1::escape_path(&path),
            path,
            headers: http1::headers(&options.headers)?,
            trusted: options.trusted_proxies.to_vec(),
        })
    }
}
/// The client upgrade handshake; early bytes follow the validated 101 response.
pub struct Client {
    options: Options,
    setup: Setup,
}
/// The server upgrade handshake; successful streams retain TCP/kTLS splice support.
pub struct Server {
    options: Options,
    setup: Setup,
}
impl Client {
    pub fn new(options: Options, setup: Setup) -> Self {
        Self { options, setup }
    }
}
impl Server {
    pub fn new(options: Options, setup: Setup) -> Self {
        Self { options, setup }
    }
}
fn upgraded(head: &http1::Head) -> bool {
    head.get("connection").eq_ignore_ascii_case("upgrade")
        && head.get("upgrade").eq_ignore_ascii_case("websocket")
}
impl ClientTransport for Client {
    fn kind(&self) -> &'static str {
        "httpupgrade"
    }
    fn alpn(&self) -> &'static [&'static str] {
        &["http/1.1"]
    }
    fn connect<'a>(
        &'a self,
        mut stream: Stream,
        request: Request,
    ) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            tokio::time::timeout(self.setup.handshake_timeout, async move {
            let host = if !self.options.host.is_empty() {self.options.host.clone()} else if !self.setup.server_name.is_empty() {self.setup.server_name.clone()} else {request.server.to_string()};
            http::HeaderValue::from_str(&host).map_err(|_| bad("invalid host"))?;
            // As Go's `Request.Write` in sing-box: `User-Agent` follows `Host`.
            let agent = self.options.headers.get(http::header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or(self.setup.user_agent());
            let mut head = format!("GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n", self.options.target);
            http1::append_headers(&mut head, &self.options.headers, &["host", "user-agent", "connection", "upgrade", "content-length", "transfer-encoding", "sec-websocket-key"]);
            head.push_str("\r\n"); stream.write_all(head.as_bytes()).await?; stream.flush().await?;
            let (response, mut stream) = http1::read_head(stream).await?;
            if response.status() != Some(101) || !upgraded(&response) { return Err(bad("HTTPUpgrade: invalid upgrade response")); }
            stream.write_all(&request.early).await?; stream.flush().await?;
            Ok(Connection::new(stream))
        }).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut,"HTTPUpgrade handshake timed out"))?
        })
    }
}
impl ServerTransport for Server {
    fn kind(&self) -> &'static str {
        "httpupgrade"
    }
    fn alpn(&self) -> &'static [&'static str] {
        &["http/1.1"]
    }
    fn accept<'a>(
        &'a self,
        stream: Stream,
        peer: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            tokio::time::timeout(self.setup.handshake_timeout, async move {
            let clock = self.setup.clock();
            let (head, mut stream) = http1::serve(stream, &clock, |head| {
                // The head has been screened, so its request line and path parse.
                let (method, target) = head.request().unwrap_or_default();
                let status = if !self.options.host.is_empty() && head.get("host") != self.options.host { 400 } else if method != "GET" || http1::path(target).unwrap_or_default() != self.options.path || !upgraded(head) { 404 } else { return Ok(()) };
                Err(http1::Refusal::Status(status, Vec::new(), "HTTPUpgrade: invalid request".into()))
            }).await?;
            let key = head.get("sec-websocket-key");
            // sing-box answers through Go's server, which adds `Date`; Xray, which answers a
            // key, writes the response itself.
            let accept = if key.is_empty() { format!("Date: {}\r\n", http1::date(&clock)) } else { format!("Sec-WebSocket-Accept: {}\r\n", accept_key(key)) };
            stream.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n{accept}\r\n").as_bytes()).await?; stream.flush().await?;
            let remote = forwarded_source(head.headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()),peer,&self.options.trusted);
            Ok(Connection::with_remote(stream,remote))
        }).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut,"HTTPUpgrade handshake timed out"))?
        })
    }
}
/// Configuration factories used by protocols.
pub mod options {
    use super::*;
    pub fn client(options: &Config, setup: &Setup) -> Result<Client, String> {
        Ok(Client::new(Options::new(options)?, setup.clone()))
    }
    pub fn server(options: &Config, setup: &Setup) -> Result<Server, String> {
        Ok(Server::new(Options::new(options)?, setup.clone()))
    }
}

fn accept_key(key: &str) -> String {
    use base64::Engine;
    use sha1::{Digest, Sha1};
    let mut hash = Sha1::new();
    hash.update(key.as_bytes());
    hash.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(hash.finalize())
}

const KIND: ours_transport_api::Kind<Config> = ours_transport_api::Kind {
    name: "httpupgrade",
    gives: ours_transport_api::Caps::STREAM,
    client: |o, s| Ok(std::sync::Arc::new(options::client(o, s)?)),
    server: |o, s| Ok(std::sync::Arc::new(options::server(o, s)?)),
};

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "transport-httpupgrade",
    requires: &["transport"],
    provides: &[
        ours_api::Provide::Block {
            block: "transport",
            key: "httpupgrade",
            decode: |node| ours_transport_api::variant::decode(node, &KIND),
        },
        ours_api::Provide::Schema {
            name: "transport.httpupgrade",
            schema: |_| {
                ours_config::schema::block(ours_config::schema::fields_of::<
                    ours_transport_api::options::V2RayHTTPUpgradeOptions,
                >(&[]))
            },
        },
    ],
};
