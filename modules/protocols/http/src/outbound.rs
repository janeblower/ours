//! The `http` outbound: a `CONNECT` tunnel through an upstream HTTP proxy.
//!
//! The reference (`protocol/http/outbound.go` in sing-box 1.14.4) dials the proxy, secures the
//! connection with the outbound's TLS options, and sends one `CONNECT` on it, keeping nothing
//! between connections. An `http` outbound is an HTTP/1.1 `CONNECT` client: the reference sets
//! no `version` on it, and refuses `path` together with a `Host` header when it builds the
//! connection, because Go's client sends one or the other. A proxy that speaks only HTTP/2
//! cannot be used by it, and this outbound says so instead of pretending.

use ours_config::dial::DialerContext;
use std::io;
use std::sync::Arc;

use crate::options::HTTPOutboundOptions;
use ours_api::dial::Dialer;
use ours_api::tls::TlsClient;
use ours_api::{
    BoxFuture, Destination, Metadata, Network, Outbound as OutboundTrait, PacketConn, Stream,
};
use tokio::io::{AsyncWriteExt, BufReader};

use ours_proto::http::auth;
use ours_proto::http::wire::valid_header;

const TYPE: &str = "http";

pub struct Outbound {
    tag: String,
    /// Connects to the proxy as `direct` would: `detour`, `netns` and bind addresses are its.
    dialer: Arc<dyn Dialer>,
    server: Destination,
    tls: Option<Arc<dyn TlsClient>>,
    /// The `Host` header, which names the proxy in place of the destination's authority.
    host: String,
    path: String,
    /// Every configured header but `Host`, which the request line carries.
    headers: Vec<(String, String)>,
    authorization: Option<String>,
}

pub fn build(
    tag: &str,
    options: &HTTPOutboundOptions,
    blocks: &ours_api::config::Blocks,
    cx: &ours_api::Context<'_>,
) -> Result<Arc<dyn OutboundTrait>, String> {
    let server_options = &options.server;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut host = String::new();
    for (name, values) in &options.headers {
        if name.eq_ignore_ascii_case("host") {
            host = values.0.first().cloned().unwrap_or_default();
            if host.is_empty() {
                return Err("headers: an empty Host".to_string());
            }
            continue;
        }
        for value in &values.0 {
            if !valid_header(name, value) {
                return Err(format!("headers: invalid header {name}: {value:?}"));
            }
            headers.push((name.clone(), value.clone()));
        }
    }
    if !host.is_empty() && !options.path.is_empty() {
        // The reference refuses this pair on the first connection; refusing it here names the
        // outbound in the error instead of failing every connection later.
        return Err("Host header and path are not allowed at the same time".to_string());
    }
    if !options.path.is_empty() && !valid_header("X", &options.path) {
        return Err(format!("path: invalid path {:?}", options.path));
    }
    let server = server_options.destination();
    let tls = match blocks.get::<ours_tls_options::OutboundTLSOptions>("tls") {
        Some(tls) => {
            Some(ours_tls_options::Tls::of(cx.services)?.client(tls, &server_options.server)?)
        }
        None => None,
    };
    let authorization =
        (!options.username.is_empty()).then(|| auth::basic(&options.username, &options.password));
    let dialer = cx.dialer(tag, blocks)?;
    Ok(Arc::new(Outbound {
        tag: tag.to_string(),
        dialer,
        server,
        tls,
        host,
        path: options.path.clone(),
        headers,
        authorization,
    }))
}

impl Outbound {
    /// The `CONNECT` head, as Go's `Request.Write` writes it for the reference's client: the
    /// request line carries `path` when one is set and the authority otherwise, a configured
    /// `Host` replaces the authority in the header, `User-Agent` is Go's unless configured, and
    /// `Proxy-Connection: Keep-Alive` is always there.
    pub fn request_head(&self, destination: &Destination) -> Vec<u8> {
        let authority = destination.to_string();
        let target = if self.path.is_empty() {
            authority.as_str()
        } else {
            self.path.as_str()
        };
        let host = if self.host.is_empty() {
            authority.as_str()
        } else {
            self.host.as_str()
        };
        let mut text = format!("CONNECT {target} HTTP/1.1\r\nHost: {host}\r\n");
        if !self
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        {
            text.push_str("User-Agent: Go-http-client/1.1\r\n");
        }
        text.push_str("Proxy-Connection: Keep-Alive\r\n");
        for (name, value) in &self.headers {
            text.push_str(name);
            text.push_str(": ");
            text.push_str(value);
            text.push_str("\r\n");
        }
        if let Some(authorization) = &self.authorization {
            text.push_str("Proxy-Authorization: ");
            text.push_str(authorization);
            text.push_str("\r\n");
        }
        text.push_str("\r\n");
        text.into_bytes()
    }

    /// The `Proxy-Authorization` value the outbound sends, for a caller that builds the head
    /// itself.
    pub fn authorization(&self) -> Option<&str> {
        self.authorization.as_deref()
    }

    async fn dial(&self) -> io::Result<Stream> {
        let metadata = Metadata::new(
            Arc::from(self.tag.as_str()),
            TYPE,
            Network::Tcp,
            std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            self.server.clone(),
        );
        let stream = self.dialer.stream(&metadata).await?;
        match &self.tls {
            Some(tls) => match stream {
                // Our own TLS 1.3 stays a socket the relay can splice through; anything older,
                // or a stream another outbound produced, is carried in the process.
                Stream::Tcp(tcp) => tls.connect_tcp(tcp, true).await,
                other => tls.connect(other).await,
            },
            None => Ok(stream),
        }
    }

    /// Dials the proxy and sends one `CONNECT`; gives the tunnel, with whatever the proxy sent
    /// after its answer in front of it.
    pub async fn connect(&self, destination: &Destination) -> io::Result<Stream> {
        // A name comes from an inbound's client: these would end the request line or a header.
        if let Destination::Domain(name, _) = destination
            && name.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("space or control character in the host {name:?}"),
            ));
        }
        let mut stream = self.dial().await?;
        stream.write_all(&self.request_head(destination)).await?;
        stream.flush().await?;
        let mut reader = BufReader::new(stream);
        let head =
            read_response_head(&mut reader, ours_proto::http::head::MAX_HEADER_BYTES).await?;
        if head.status != 200 {
            return Err(io::Error::other(status_error(&head)));
        }
        // The proxy may have sent the first bytes of the tunnel with its answer; they belong in
        // front of what the caller reads.
        let leftover = reader.buffer().to_vec();
        Ok(Stream::Spliced(Box::new(ours_api::stream::Prefixed::new(
            leftover,
            reader.into_inner(),
        ))))
    }
}

impl OutboundTrait for Outbound {
    fn server(&self) -> Option<&Destination> {
        Some(&self.server)
    }

    fn accepted_on_open(&self) -> bool {
        true
    }

    fn supports(&self, network: ours_api::Network) -> bool {
        network == ours_api::Network::Tcp
    }

    fn kind(&self) -> &'static str {
        TYPE
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move { self.connect(&metadata.destination).await })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "http: UDP is not supported",
            ))
        })
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        Some(self.dialer.host_cell())
    }
}

/// A response head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseHead {
    pub major: u8,
    pub minor: u8,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
}

impl ResponseHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// The error the reference reports for a status that is not `200`.
pub fn status_error(head: &ResponseHead) -> String {
    match head.status {
        407 => "authentication required".to_string(),
        405 => "method not allowed".to_string(),
        status => format!("unexpected status: {status} {}", head.reason.escape_debug()),
    }
}

/// Reads a status line and the headers after it, bounded by `max`. Bytes past the blank line
/// stay in `reader`.
pub async fn read_response_head<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> io::Result<ResponseHead> {
    let mut total = 0usize;
    let mut line = Vec::new();
    read_line(reader, &mut line, &mut total, max).await?;
    let text = String::from_utf8_lossy(&line).into_owned();
    let mut parts = text.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    let reason = parts.next().unwrap_or_default().to_string();
    let (major, minor) = parse_version(version).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed HTTP response {text:?}"),
        )
    })?;
    let status: u16 = status.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed HTTP status code {status:?}"),
        )
    })?;
    let mut headers = Vec::new();
    loop {
        read_line(reader, &mut line, &mut total, max).await?;
        if line.is_empty() {
            break;
        }
        // Nothing reads these but the caller's checks, so what is not UTF-8 may be replaced.
        let text = String::from_utf8_lossy(&line);
        let (name, value) = text.split_once(':').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed MIME header line: {text:?}"),
            )
        })?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok(ResponseHead {
        major,
        minor,
        status,
        reason,
        headers,
    })
}

async fn read_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut Vec<u8>,
    total: &mut usize,
    max: usize,
) -> io::Result<()> {
    line.clear();
    loop {
        let available = match tokio::io::AsyncBufReadExt::fill_buf(reader).await {
            Ok(available) => available,
            Err(error) => return Err(error),
        };
        if available.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "response head cut short",
            ));
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let take = newline.map_or(available.len(), |index| index + 1);
        *total += take;
        if *total > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "response header too large",
            ));
        }
        line.extend_from_slice(&available[..take]);
        tokio::io::AsyncBufReadExt::consume(reader, take);
        if newline.is_some() {
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(());
        }
    }
}

fn parse_version(text: &str) -> Option<(u8, u8)> {
    let rest = text.strip_prefix("HTTP/")?;
    let (major, minor) = rest.split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head_of(request: &[u8]) -> String {
        String::from_utf8(request.to_vec()).unwrap()
    }

    fn outbound(
        path: &str,
        host: &str,
        headers: Vec<(&str, &str)>,
        user: Option<(&str, &str)>,
    ) -> Outbound {
        let certificates = ours_mod_tls::Certificates::new(None).unwrap();
        let _ = certificates;
        Outbound {
            tag: "proxy".into(),
            dialer: Arc::new(ours_mod_dial::Dialer::new(
                "proxy",
                ours_config::dial::DialOptions::from_options(&Default::default(), 0).unwrap(),
                None,
            )),
            server: Destination::Domain("proxy.example".into(), 3128),
            tls: None,
            host: host.to_string(),
            path: path.to_string(),
            headers: headers
                .into_iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
            authorization: user.map(|(user, password)| auth::basic(user, password)),
        }
    }

    #[test]
    fn the_head_is_the_references() {
        let plain = outbound("", "", Vec::new(), None);
        let text = head_of(&plain.request_head(&Destination::Domain("example.com".into(), 443)));
        assert_eq!(
            text,
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nUser-Agent: Go-http-client/1.1\r\nProxy-Connection: Keep-Alive\r\n\r\n"
        );
    }

    #[test]
    fn credentials_go_into_proxy_authorization() {
        let authenticated = outbound("", "", Vec::new(), Some(("user", "pass")));
        let text =
            head_of(&authenticated.request_head(&Destination::Domain("example.com".into(), 443)));
        assert!(text.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
        assert_eq!(authenticated.authorization(), Some("Basic dXNlcjpwYXNz"));
    }

    #[test]
    fn a_path_replaces_the_request_target() {
        let with_path = outbound("/proxy", "", Vec::new(), None);
        let text =
            head_of(&with_path.request_head(&Destination::Domain("example.com".into(), 443)));
        assert!(text.starts_with("CONNECT /proxy HTTP/1.1\r\n"), "{text}");
        assert!(text.contains("Host: example.com:443\r\n"));
    }

    #[test]
    fn a_host_replaces_the_host_header() {
        let with_host = outbound("", "front.example", Vec::new(), None);
        let text =
            head_of(&with_host.request_head(&Destination::Domain("example.com".into(), 443)));
        assert!(text.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
        assert!(text.contains("Host: front.example\r\n"));
    }

    #[tokio::test]
    async fn a_name_that_would_add_a_header_is_refused() {
        let plain = outbound("", "", Vec::new(), None);
        for name in ["a\r\nX: y\r\n", "a b", "a\0"] {
            let error = plain
                .connect(&Destination::Domain(name.into(), 443))
                .await
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
        }
    }

    #[test]
    fn configured_headers_and_user_agent() {
        let configured = outbound(
            "",
            "",
            vec![("X-Test", "a"), ("User-Agent", "custom/1")],
            None,
        );
        let text =
            head_of(&configured.request_head(&Destination::Domain("example.com".into(), 443)));
        assert!(text.contains("X-Test: a\r\n"));
        assert!(text.contains("User-Agent: custom/1\r\n"));
        assert!(!text.contains("Go-http-client"));
    }

    #[test]
    fn an_ipv6_destination_keeps_its_brackets() {
        let plain = outbound("", "", Vec::new(), None);
        let text =
            head_of(&plain.request_head(&Destination::Socket("[::1]:8080".parse().unwrap())));
        assert!(
            text.starts_with("CONNECT [::1]:8080 HTTP/1.1\r\n"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_response_head_is_read_and_what_follows_kept() {
        let data =
            b"HTTP/1.1 200 Connection established\r\nX: y\r\nY: \xe9\r\n\r\n\x16\x03\x01".to_vec();
        let mut reader = BufReader::new(std::io::Cursor::new(data));
        let head = read_response_head(&mut reader, 1 << 20).await.unwrap();
        assert_eq!((head.major, head.minor, head.status), (1, 1, 200));
        assert_eq!(head.reason, "Connection established");
        assert_eq!(head.header("x"), Some("y"));
        assert_eq!(reader.buffer(), b"\x16\x03\x01");
    }

    #[tokio::test]
    async fn statuses_the_reference_reports() {
        for (status, text, expected) in [
            (
                407,
                "Proxy Authentication Required",
                "authentication required",
            ),
            (405, "Method Not Allowed", "method not allowed"),
            (403, "Forbidden", "unexpected status: 403 Forbidden"),
            (403, "\x1b[2J", "unexpected status: 403 \\u{1b}[2J"),
        ] {
            let data = format!("HTTP/1.1 {status} {text}\r\n\r\n");
            let mut reader = BufReader::new(std::io::Cursor::new(data.into_bytes()));
            let head = read_response_head(&mut reader, 1 << 20).await.unwrap();
            assert_eq!(status_error(&head), expected);
        }
    }

    #[tokio::test]
    async fn a_malformed_or_oversized_head_fails() {
        let mut reader = BufReader::new(std::io::Cursor::new(b"SMTP 200 OK\r\n\r\n".to_vec()));
        assert!(read_response_head(&mut reader, 1 << 20).await.is_err());
        let mut reader = BufReader::new(std::io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n".to_vec(),
        ));
        assert!(read_response_head(&mut reader, 1 << 20).await.is_err());
        let mut reader = BufReader::new(std::io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n".to_vec(),
        ));
        assert!(read_response_head(&mut reader, 8).await.is_err());
        let mut reader = BufReader::new(std::io::Cursor::new(b"HTTP/1.1 200 OK\r\n".to_vec()));
        assert!(read_response_head(&mut reader, 1 << 20).await.is_err());
    }
}
