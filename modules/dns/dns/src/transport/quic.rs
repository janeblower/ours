//! DNS over QUIC (RFC 9250, `quic`) and DNS over HTTP/3 (`h3`), as `dns/transport/quic` in
//! sing-box 1.14.4: one QUIC connection kept per server, a query per stream, and one retry on a
//! fresh connection when the kept one turns out closed.

use ours_api::lock;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
#[cfg(feature = "h3")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use ours_api::{BoxFuture, Destination, DnsContext, Metadata, Network, Outbounds, PacketConn};
use ours_bufpool::packet_buf;
#[cfg(feature = "h3")]
use ours_dns_types::options::RemoteHTTPSDNSServerOptions;
#[cfg(feature = "quic")]
use ours_dns_types::options::RemoteTLSDNSServerOptions;
use ours_quic::socket::{AsyncUdpSocket, RecvMeta, Runtime, TokioRuntime, Transmit, UdpPoller};
use ours_quic::{ConnectionError, Endpoint};
#[cfg(feature = "h3")]
use ours_quinn_ext::h3;

use super::{Address, Message, Transport};
use crate::dialer::Dialer;

/// The largest message a 16-bit length or a DNS body may carry.
const MAX_MESSAGE: usize = 65535;

#[cfg(feature = "h3")]
const H3_NO_ERROR: u32 = 0x100;

/// What dials the QUIC connections of one server.
struct Connector {
    address: Address,
    dialer: Arc<Dialer>,
    config: ours_quic::ClientConfig,
    server_name: String,
}

/// A connection and the endpoint whose socket it runs on.
#[derive(Clone)]
struct Live {
    _endpoint: Endpoint,
    connection: ours_quic::Connection,
}

impl Connector {
    fn new(
        tag: &str,
        address: Address,
        dialer: Arc<Dialer>,
        tls: ours_quic::tls::ClientTls,
        http3: bool,
    ) -> Result<Connector, String> {
        let mut transport = ours_quic::TransportConfig::default();
        ours_quic::go::transport(&mut transport);
        if http3 {
            // quic-go's HTTP/3 client takes no streams from the server.
            transport.max_concurrent_bidi_streams(0u32.into());
        }
        let config = tls
            .config(Arc::new(transport))
            .map_err(|error| format!("DNS server {tag}: {error}"))?;
        Ok(Connector {
            address,
            dialer,
            config,
            server_name: tls.server_name().to_string(),
        })
    }

    async fn connect(&self) -> io::Result<Live> {
        let mut last = io::Error::other("no DNS server addresses");
        for destination in self.address.destinations().await? {
            match self.connect_to(destination).await {
                Ok(live) => return Ok(live),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    async fn connect_to(&self, destination: Destination) -> io::Result<Live> {
        let runtime: Arc<dyn Runtime> = Arc::new(TokioRuntime);
        let (socket, remote): (Arc<dyn AsyncUdpSocket>, SocketAddr) = match &*self.dialer {
            Dialer::Direct(dialer) => {
                let Destination::Socket(server) = destination else {
                    return Err(io::Error::other("DNS server domain was not resolved"));
                };
                let (udp, dual_stack) = dialer.udp_socket(server).await?;
                let remote = if dual_stack {
                    ours_net_sys::to_dual_stack(server)
                } else {
                    server
                };
                (runtime.wrap_udp_socket(udp.into_std()?)?, remote)
            }
            Dialer::Outbound(outbound) => {
                let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
                let metadata = Metadata::new(
                    "".into(),
                    "",
                    Network::Udp,
                    unspecified,
                    destination.clone(),
                );
                let conn = outbound.connect_packet(&metadata).await?;
                // The outbound carries datagrams to the server whatever quinn calls it, so the
                // address quinn sees only has to stay the same.
                let remote = match destination {
                    Destination::Socket(address) => address,
                    Destination::Domain(_, port) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
                };
                (
                    Arc::new(Tunnel {
                        conn: Mutex::new(conn),
                        server: destination,
                        remote,
                    }),
                    remote,
                )
            }
        };
        let endpoint = Endpoint::new_with_abstract_socket(
            ours_quic::go::endpoint_config(false),
            None,
            socket,
            runtime,
        )?;
        let connecting = endpoint
            .connect_with(self.config.clone(), remote, &self.server_name)
            .map_err(|error| io::Error::other(format!("establish QUIC connection: {error}")))?;
        let connection = match connecting.into_0rtt() {
            Ok((connection, _accepted)) => connection,
            Err(connecting) => connecting
                .await
                .map_err(|error| io::Error::other(format!("establish QUIC connection: {error}")))?,
        };
        Ok(Live {
            _endpoint: endpoint,
            connection,
        })
    }
}

/// The kept connection, dialed again once it closes.
struct Pool<T> {
    current: tokio::sync::Mutex<Option<T>>,
}

impl<T: Clone> Pool<T> {
    fn new() -> Pool<T> {
        Pool {
            current: tokio::sync::Mutex::new(None),
        }
    }

    async fn acquire<F: Future<Output = io::Result<T>>>(
        &self,
        alive: impl Fn(&T) -> bool,
        dial: impl FnOnce() -> F,
    ) -> io::Result<T> {
        let mut current = self.current.lock().await;
        if let Some(kept) = current.as_ref().filter(|kept| alive(kept)) {
            return Ok(kept.clone());
        }
        *current = None;
        let fresh = dial().await?;
        *current = Some(fresh.clone());
        Ok(fresh)
    }

    async fn reset(&self) {
        *self.current.lock().await = None;
    }
}

/// Why an exchange failed, and whether a fresh connection may succeed where this one did not.
struct Failure {
    error: String,
    retry: bool,
}

impl Failure {
    fn fatal(error: impl fmt::Display) -> Failure {
        Failure {
            error: error.to_string(),
            retry: false,
        }
    }

    fn connection(context: &str, error: &ConnectionError) -> Failure {
        Failure {
            error: format!("{context}: {error}"),
            retry: retryable(error),
        }
    }
}

/// The closes AdGuard's dnsproxy, and sing-box after it, retry on: a graceful close, an idle
/// timeout or a stateless reset of the kept connection.
fn retryable(error: &ConnectionError) -> bool {
    match error {
        ConnectionError::ApplicationClosed(close) => {
            close.error_code == ours_quic::VarInt::from_u32(0)
        }
        ConnectionError::ConnectionClosed(close) => {
            close.error_code == ours_quic::TransportErrorCode::NO_ERROR
        }
        ConnectionError::TimedOut | ConnectionError::Reset | ConnectionError::LocallyClosed => true,
        _ => false,
    }
}

#[cfg(feature = "quic")]
fn write_failure(error: ours_quic::WriteError) -> Failure {
    match error {
        ours_quic::WriteError::ConnectionLost(error) => {
            Failure::connection("write request", &error)
        }
        ours_quic::WriteError::ZeroRttRejected => Failure {
            error: "write request: 0-RTT rejected".into(),
            retry: true,
        },
        error => Failure::fatal(format!("write request: {error}")),
    }
}

#[cfg(feature = "quic")]
fn read_failure(error: ours_quic::ReadToEndError) -> Failure {
    match error {
        ours_quic::ReadToEndError::Read(ours_quic::ReadError::ConnectionLost(error)) => {
            Failure::connection("read response", &error)
        }
        ours_quic::ReadToEndError::Read(ours_quic::ReadError::ZeroRttRejected) => Failure {
            error: "read response: 0-RTT rejected".into(),
            retry: true,
        },
        error => Failure::fatal(format!("read response: {error}")),
    }
}

#[cfg(feature = "quic")]
pub(super) struct Doq {
    tag: String,
    connector: Connector,
    pool: Pool<Live>,
}

#[cfg(feature = "quic")]
pub(super) fn build_quic(
    tag: &str,
    options: &RemoteTLSDNSServerOptions,
    outbounds: &Outbounds<'_>,
    namespaces: &ours_net_sys::netns::Namespaces,
    context: &DnsContext,
) -> Result<Doq, String> {
    let address = Address::new(&options.remote, 853, context)?;
    let dialer = Arc::new(Dialer::new(
        &options.remote.local.dialer,
        outbounds,
        namespaces,
        &context.services,
    )?);
    let tls = options.tls.clone().unwrap_or_default();
    let server = options
        .remote
        .address
        .server
        .trim_start_matches('[')
        .trim_end_matches(']');
    let tls = ours_quic::tls::Factory::of(&context.services)?.client(&tls, server, &["doq"])?;
    Ok(Doq {
        tag: tag.to_string(),
        connector: Connector::new(tag, address, dialer, tls, false)?,
        pool: Pool::new(),
    })
}

#[cfg(feature = "quic")]
impl Doq {
    async fn query(&self, query: &Message) -> Result<Message, String> {
        let mut last = String::new();
        for _ in 0..2 {
            let live = self
                .pool
                .acquire(
                    |live: &Live| live.connection.close_reason().is_none(),
                    || self.connector.connect(),
                )
                .await
                .map_err(|error| error.to_string())?;
            match exchange_stream(&live.connection, query).await {
                Ok(response) => return Ok(response),
                Err(failure) if failure.retry => {
                    self.pool.reset().await;
                    last = failure.error;
                }
                Err(failure) => return Err(failure.error),
            }
        }
        Err(last)
    }
}

/// One query on a stream of its own: the message with ID 0 behind its length, then the
/// stream's end; the answer the same way back.
#[cfg(feature = "quic")]
async fn exchange_stream(
    connection: &ours_quic::Connection,
    query: &Message,
) -> Result<Message, Failure> {
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|error| Failure::connection("open stream", &error))?;
    let mut request = query.clone();
    request.id = 0;
    let wire = request.write();
    let mut framed = Vec::with_capacity(2 + wire.len());
    framed.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    framed.extend_from_slice(&wire);
    send.write_all(&framed).await.map_err(write_failure)?;
    let _ = send.finish();
    let data = recv
        .read_to_end(2 + MAX_MESSAGE)
        .await
        .map_err(read_failure)?;
    if data.len() < 2 {
        return Err(Failure::fatal("read response: unexpected EOF"));
    }
    let length = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let body = data
        .get(2..2 + length)
        .ok_or_else(|| Failure::fatal("read response: unexpected EOF"))?;
    let mut response = Message::parse(body)
        .map_err(|error| Failure::fatal(format!("read response: {}", error.0)))?;
    response.id = query.id;
    Ok(response)
}

#[cfg(feature = "quic")]
impl Transport for Doq {
    fn kind(&self) -> &'static str {
        "quic"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(self.query(query))
    }
}

/// An HTTP/3 connection and its control stream, which must live as long as the connection.
#[derive(Clone)]
#[cfg(feature = "h3")]
struct H3Live {
    live: Live,
    _control: Arc<ours_quic::SendStream>,
    /// The server takes no more requests on it, though it still answers those it took.
    going: Arc<AtomicBool>,
}

#[cfg(feature = "h3")]
pub(super) struct Http3 {
    tag: String,
    authority: String,
    path: String,
    /// The fields after the pseudo-headers, in lower case, those of one name together where its
    /// first one was, as `http::HeaderMap` gave them to h3 before; an invalid one fails each
    /// query, as it did.
    headers: Result<Vec<(String, String)>, String>,
    connector: Connector,
    pool: Pool<H3Live>,
}

#[cfg(feature = "h3")]
pub(super) fn build_h3(
    tag: &str,
    options: &RemoteHTTPSDNSServerOptions,
    outbounds: &Outbounds<'_>,
    namespaces: &ours_net_sys::netns::Namespaces,
    context: &DnsContext,
) -> Result<Http3, String> {
    let remote = &options.remote.remote;
    let address = Address::new(remote, 443, context)?;
    let dialer = Arc::new(Dialer::new(
        &remote.local.dialer,
        outbounds,
        namespaces,
        &context.services,
    )?);
    let tls = options.remote.tls.clone().unwrap_or_default();
    let server = remote
        .address
        .server
        .trim_start_matches('[')
        .trim_end_matches(']');
    // HTTP/3 is the only protocol offered, whatever the options name.
    let config = ours_quic::tls::Factory::of(&context.services)?.client(
        &ours_tls_options::OutboundTLSOptions {
            alpn: Default::default(),
            ..tls.clone()
        },
        server,
        &["h3"],
    )?;
    // As Go: a Host header names the URL's host and is not sent as a header; without one the
    // TLS server name does, else the server.
    let mut host = None;
    let mut headers = Vec::new();
    for (name, values) in options.headers.iter() {
        if name.eq_ignore_ascii_case("host") {
            host = values.first().cloned();
            continue;
        }
        for value in values.iter() {
            headers.push((name.clone(), value.clone()));
        }
    }
    let host = host.filter(|host| !host.is_empty()).unwrap_or_else(|| {
        if tls.server_name.is_empty() {
            server.to_string()
        } else {
            tls.server_name.clone()
        }
    });
    let port = remote.address.server_port;
    let bracketed = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let authority = if port != 0 && port != 443 {
        format!("{bracketed}:{port}")
    } else {
        bracketed
    };
    let url = format!("https://{authority}{}", super::http_target(&options.path)?);
    let uri = http::Uri::try_from(url.as_str()).map_err(|error| error.to_string())?;
    let headers = request_fields(&headers);
    Ok(Http3 {
        tag: tag.to_string(),
        authority: uri
            .authority()
            .map(|authority| authority.to_string())
            .unwrap_or_default(),
        path: uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |path| path.to_string()),
        headers,
        connector: Connector::new(tag, address, dialer, config, true)?,
        pool: Pool::new(),
    })
}

/// `headers`, then the content type and the accepted type, as fields of a request.
#[cfg(feature = "h3")]
fn request_fields(headers: &[(String, String)]) -> Result<Vec<(String, String)>, String> {
    let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
    let fixed = [
        ("Content-Type", "application/dns-message"),
        ("Accept", "application/dns-message"),
    ];
    let all = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .chain(fixed);
    for (name, value) in all {
        http::HeaderName::try_from(name).map_err(|error| error.to_string())?;
        http::HeaderValue::from_bytes(value.as_bytes()).map_err(|error| error.to_string())?;
        let name = name.to_ascii_lowercase();
        match grouped.iter_mut().find(|(known, _)| *known == name) {
            Some((_, values)) => values.push(value.to_string()),
            None => grouped.push((name, vec![value.to_string()])),
        }
    }
    Ok(grouped
        .into_iter()
        .flat_map(|(name, values)| values.into_iter().map(move |value| (name.clone(), value)))
        .collect())
}

#[cfg(feature = "h3")]
impl Http3 {
    async fn connect(&self) -> io::Result<H3Live> {
        let live = self.connector.connect().await?;
        let control = h3::open_client_control(&live.connection).await?;
        let going = Arc::new(AtomicBool::new(false));
        let told = Arc::clone(&going);
        ours_api::task::spawn(h3::watch_uni(live.connection.clone(), move || {
            told.store(true, Ordering::Relaxed)
        }));
        Ok(H3Live {
            live,
            _control: Arc::new(control),
            going,
        })
    }

    async fn query(&self, query: &Message) -> Result<Message, String> {
        let mut last = String::new();
        for _ in 0..2 {
            let live = self
                .pool
                .acquire(
                    |live: &H3Live| {
                        !live.going.load(Ordering::Relaxed)
                            && live.live.connection.close_reason().is_none()
                    },
                    || self.connect(),
                )
                .await
                .map_err(|error| error.to_string())?;
            match self.round_trip(live, query).await {
                Ok(response) => return Ok(response),
                Err(failure) if failure.retry => {
                    self.pool.reset().await;
                    last = failure.error;
                }
                Err(failure) => return Err(failure.error),
            }
        }
        Err(last)
    }

    async fn round_trip(&self, live: H3Live, query: &Message) -> Result<Message, Failure> {
        let headers = self.headers.as_ref().map_err(Failure::fatal)?;
        let mut request = query.clone();
        request.id = 0;
        let connection = &live.live.connection;
        let failure = |error: io::Error| match connection.close_reason() {
            Some(reason) => {
                let mut failure = Failure::connection("HTTP/3", &reason);
                // HTTP/3's own graceful close, after which RFC 9114 §5.2 has the request sent again.
                failure.retry |= matches!(&reason, ConnectionError::ApplicationClosed(close)
                    if close.error_code == ours_quic::VarInt::from_u32(H3_NO_ERROR));
                failure
            }
            None if error.kind() == io::ErrorKind::InvalidData => Failure::fatal(error),
            None => Failure::fatal(format!("HTTP/3: {error}")),
        };
        let mut fields = vec![
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", self.authority.as_str()),
            (":path", self.path.as_str()),
        ];
        fields.extend(
            headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        );
        let (mut send, mut receive) = connection
            .open_bi()
            .await
            .map_err(|error| failure(io::Error::other(error)))?;
        send.write_all(&h3::frame(h3::FRAME_HEADERS, &h3::encode(&fields)))
            .await
            .map_err(|error| failure(error.into()))?;
        send.write_all(&h3::frame(h3::FRAME_DATA, &request.write()))
            .await
            .map_err(|error| failure(error.into()))?;
        send.finish()
            .map_err(|error| failure(io::Error::other(error)))?;
        let response = h3::read_headers(&mut receive, None)
            .await
            .map_err(failure)?;
        let status = h3::field(&response, ":status").unwrap_or_default();
        let status = http::StatusCode::from_bytes(status.as_bytes())
            .map_err(|_| Failure::fatal(format!("HTTP/3: bad response status {status:?}")))?;
        if status != http::StatusCode::OK {
            return Err(Failure::fatal(format!(
                "unexpected status: {} {}",
                status.as_u16(),
                status.canonical_reason().unwrap_or_default()
            )));
        }
        // The only data errors of a body are frames past the limits.
        let body = h3::read_body(&mut receive, MAX_MESSAGE)
            .await
            .map_err(|error| match error.kind() {
                io::ErrorKind::InvalidData => Failure::fatal("DNS HTTP/3 response too large"),
                _ => failure(error),
            })?;
        let mut response = Message::parse(&body).map_err(|error| Failure::fatal(error.0))?;
        response.id = query.id;
        Ok(response)
    }
}

#[cfg(feature = "h3")]
impl Transport for Http3 {
    fn kind(&self) -> &'static str {
        "h3"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(self.query(query))
    }
}

/// QUIC's datagrams carried by an outbound to the server.
struct Tunnel {
    conn: Mutex<Box<dyn PacketConn>>,
    server: Destination,
    remote: SocketAddr,
}

impl fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tunnel")
            .field("remote", &self.remote)
            .finish_non_exhaustive()
    }
}

impl Tunnel {
    fn conn(&self) -> std::sync::MutexGuard<'_, Box<dyn PacketConn>> {
        lock(&self.conn)
    }
}

#[derive(Debug)]
struct TunnelPoller(Arc<Tunnel>);

impl UdpPoller for TunnelPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.conn().poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Tunnel {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TunnelPoller(self))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut conn = self.conn();
        match conn.poll_send_ready(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Err(error),
            Poll::Pending => return Err(io::ErrorKind::WouldBlock.into()),
        }
        let mut packet = packet_buf(transmit.contents.len());
        packet
            .extend_from_slice(transmit.contents)
            .map_err(|_| io::Error::other("packet too large"))?;
        conn.send(packet, &self.server)?;
        let _ = conn.poll_flush(&mut Context::from_waker(Waker::noop()));
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut conn = self.conn();
        let (packet, _) = match conn.poll_recv(cx) {
            Poll::Ready(Ok(received)) => received,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        };
        let length = packet.len().min(bufs[0].len());
        bufs[0][..length].copy_from_slice(&packet[..length]);
        meta[0] = RecvMeta {
            addr: self.remote,
            len: length,
            stride: length,
            ..RecvMeta::default()
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
    }
}

#[cfg(all(test, feature = "h3"))]
mod tests {
    use super::*;

    #[test]
    fn a_configured_header_value_may_hold_non_ascii_text() {
        let field = |value: &str| request_fields(&[("X-Name".to_string(), value.to_string())]);
        let fields = field("дом").unwrap();
        assert_eq!(fields[0], ("x-name".to_string(), "дом".to_string()));
        assert!(field("a\nb").is_err());
    }
}
