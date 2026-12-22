//! The client side of a multiplexed outbound: sessions open when a stream first needs one,
//! streams stay ahead of demand up to a limit, and sessions left idle are closed.
//!
//! This follows sing-mux `client.go`. The dialer is whatever opens the underlying connection — a
//! VLESS outbound, a Trojan one — and is asked for the multiplexed connection as a whole, not for
//! each stream; the session request is written by [`RequestStream`] ahead of the session's first
//! byte.

use ours_api::lock;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use ours_wire::sing_mux::{self, Request};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::Instant;

/// How long opening a session may take, the Brutal exchange included.
const OPEN_TIMEOUT: Duration = Duration::from_secs(15);

#[cfg(feature = "padding")]
use rand_core::Rng;

use ours_api::Stream;
use ours_api::stream::{ReadForm, Splice, WriteForm};

use crate::session::{AnySession, Options, SessionConfig};
use crate::{AsyncStream, Protocol};

/// Opens the connection a session runs over.
/// Opens the connection a session runs over, for the connection whose `Metadata` asked for it.
pub type Dialer = Arc<
    dyn Fn(&ours_api::Metadata) -> Pin<Box<dyn Future<Output = io::Result<Stream>> + Send>>
        + Send
        + Sync,
>;

/// How the client behaves beyond the configuration.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// The multiplexing outbound's options; the pool reads its stream limits from here.
    pub options: Options,
    /// A stream is kept on a session this long after the last one closed; zero closes the
    /// session as soon as it empties, as sing-mux does with keep-idle off.
    pub keep_idle: Duration,
    pub smux_keepalive: Option<Duration>,
    pub yamux_keepalive: Option<Duration>,
}

impl ClientConfig {
    /// The configuration of a multiplexing outbound, checked the way sing-box checks it.
    pub fn new(options: Options) -> Result<ClientConfig, String> {
        if !options.enabled {
            // sing-box builds no client at all for a disabled mux.
            return Err("multiplex: disabled".into());
        }
        let options = options.normalize()?;
        Ok(ClientConfig {
            keep_idle: Duration::from_secs(30),
            options,
            smux_keepalive: None,
            yamux_keepalive: Some(Duration::from_secs(30)),
        })
    }
}

struct Entry {
    session: Arc<AnySession>,
    /// Streams this client has open on the session.
    streams: usize,
    last_empty: Instant,
}

/// The multiplexer of one outbound: its sessions, shared by every connection that outbound
/// carries.
pub struct Client {
    config: ClientConfig,
    dial: Dialer,
    sessions: Mutex<Vec<Entry>>,
    /// Woken when a session's stream count drops, so a waiter can take the freed place.
    released: Notify,
    dialing: tokio::sync::Mutex<()>,
}

impl Client {
    pub fn new(config: ClientConfig, dial: Dialer) -> Arc<Client> {
        Arc::new(Client {
            config,
            dial,
            sessions: Mutex::new(Vec::new()),
            released: Notify::new(),
            dialing: tokio::sync::Mutex::new(()),
        })
    }

    pub fn options(&self) -> &Options {
        &self.config.options
    }

    /// Opens a stream to `destination`, with its request framed ahead of the first write. The
    /// session's stream slot returns to the pool when the returned stream is dropped.
    pub async fn connect(
        self: &Arc<Self>,
        metadata: &ours_api::Metadata,
    ) -> io::Result<Box<dyn Splice>> {
        self.connect_keeping(metadata, false).await
    }

    /// As [`Client::connect`], but the session is kept even when its stream count reaches zero.
    pub async fn connect_keeping(
        self: &Arc<Self>,
        metadata: &ours_api::Metadata,
        keep: bool,
    ) -> io::Result<Box<dyn Splice>> {
        let stream = self.open_stream(metadata, keep).await?;
        Ok(Box::new(crate::session::ClientStream::new(
            stream,
            metadata.destination.clone(),
        )))
    }

    /// Opens an address-carrying UDP stream, sharing the TCP session pool.
    pub async fn connect_packet(
        self: &Arc<Self>,
        metadata: &ours_api::Metadata,
    ) -> io::Result<Box<dyn AsyncStream>> {
        let stream = self.open_stream(metadata, false).await?;
        Ok(Box::new(crate::session::ClientStream::packet(
            stream,
            metadata.destination.clone(),
        )))
    }

    async fn open_stream(
        self: &Arc<Self>,
        metadata: &ours_api::Metadata,
        keep: bool,
    ) -> io::Result<ReleasedStream> {
        let mut last_error = None;
        for _ in 0..2 {
            let session = self.offer(metadata).await?;
            match session.open().await {
                Ok(stream) => {
                    return Ok(ReleasedStream::new(Arc::clone(self), session, stream, keep));
                }
                Err(error) => {
                    self.release(&session, false);
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("multiplex: no session")))
    }

    /// Picks a session with room, opening one when every session is full and another may open.
    async fn offer(&self, metadata: &ours_api::Metadata) -> io::Result<Arc<AnySession>> {
        loop {
            // A session with room is taken without queueing behind a dial in progress.
            if let Ok(session) = self.choose() {
                return Ok(session);
            }
            // Reserve creation across the await; cancellation releases the guard too.
            let dialing = self.dialing.lock().await;
            // Registered before the list is inspected, so a release that lands between the check
            // and the wait still wakes this future.
            let notified = self.released.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.choose() {
                Ok(session) => return Ok(session),
                Err(true) => {
                    // Room for another connection, so open one outside the lock.
                    let session = tokio::time::timeout(OPEN_TIMEOUT, self.open_session(metadata))
                        .await
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::TimedOut,
                                "multiplex: the connection did not open in time",
                            )
                        })??;
                    let mut sessions = lock(&self.sessions);
                    sessions.push(Entry {
                        session: Arc::clone(&session),
                        streams: 1,
                        last_empty: Instant::now(),
                    });
                    return Ok(session);
                }
                Err(false) => {}
            }
            // Every session is full and none may open: wait for a place to be freed.
            drop(dialing);
            notified.await;
        }
    }

    /// Takes a place on a session with room; `Err(true)` when there is none and another session
    /// may open, `Err(false)` when there is none and none may.
    fn choose(&self) -> Result<Arc<AnySession>, bool> {
        let mut sessions = lock(&self.sessions);
        sessions.retain(|entry| {
            if entry.session.is_closed() {
                entry.session.close();
                false
            } else {
                true
            }
        });
        match self.pick(&sessions) {
            Some(index) => {
                let entry = &mut sessions[index];
                entry.streams += 1;
                entry.last_empty = Instant::now();
                Ok(Arc::clone(&entry.session))
            }
            None => Err(self.may_open(sessions.len())),
        }
    }

    /// The session that takes the next stream, following sing-box's choice: the emptiest, and
    /// only while it has room under the configured limit.
    fn pick(&self, sessions: &[Entry]) -> Option<usize> {
        if self.config.options.brutal.is_some() {
            // sing-mux keeps a Brutal client on its first session: the rate is the connection's.
            return (!sessions.is_empty()).then_some(0);
        }
        let index = (0..sessions.len())
            .filter(|&index| sessions[index].session.can_take_new_request())
            .min_by_key(|&index| sessions[index].streams)?;
        let streams = sessions[index].streams;
        if streams == 0 {
            return Some(index);
        }
        let options = &self.config.options;
        if options.max_connections > 0 {
            if sessions.len() >= options.max_connections || streams < options.min_streams {
                return Some(index);
            }
        } else if options.max_streams > 0 && streams < options.max_streams {
            return Some(index);
        }
        None
    }

    fn may_open(&self, open: usize) -> bool {
        if self.config.options.max_connections > 0 {
            open < self.config.options.max_connections
        } else {
            // With only a stream limit, another connection opens once every session is full.
            true
        }
    }

    /// Gives a stream's place back. With nothing kept idle, the session goes once it empties.
    fn release(&self, session: &Arc<AnySession>, keep: bool) {
        let mut sessions = lock(&self.sessions);
        let Some(entry) = sessions
            .iter_mut()
            .find(|entry| Arc::ptr_eq(&entry.session, session))
        else {
            return;
        };
        entry.streams = entry.streams.saturating_sub(1);
        if entry.streams == 0 {
            entry.last_empty = Instant::now();
        }
        let close = if entry.streams == 0 && !keep && self.config.keep_idle.is_zero() {
            // Taken off the list, then closed once the lock is gone: dropping the last reference
            // here would abort the frames that already went out.
            sessions.retain(|entry| !Arc::ptr_eq(&entry.session, session));
            true
        } else {
            false
        };
        drop(sessions);
        if close {
            session.close();
        }
        self.released.notify_waiters();
    }

    #[cfg_attr(
        not(feature = "brutal"),
        allow(unused_variables, reason = "only brutal needs the socket")
    )]
    async fn open_session(&self, metadata: &ours_api::Metadata) -> io::Result<Arc<AnySession>> {
        let (conn, socket) = ours_api::stream::capture_socket((self.dial)(metadata)).await;
        let conn = conn?;
        let protocol = self.config.options.protocol();
        let padding = cfg!(feature = "padding") && self.config.options.padding;
        let request = if padding {
            padded_request(protocol)
        } else {
            Request::unpadded(protocol.id())
        };
        let conn = with_request(conn, request, padding);
        let config = SessionConfig {
            padding: false,
            smux_keepalive: self.config.smux_keepalive,
            yamux_keepalive: self.config.yamux_keepalive,
        };
        let session = Arc::new(AnySession::client(protocol, conn, &config)?);
        #[cfg(feature = "brutal")]
        if let Some(rates) = self.config.options.brutal {
            let exchange = async {
                let stream = session.open().await?;
                let stream = crate::session::ClientStream::new(
                    stream,
                    crate::brutal::exchange_destination(),
                );
                crate::brutal::client_exchange(stream, rates, socket.as_ref()).await
            };
            if let Err(error) = exchange.await {
                session.close();
                return Err(io::Error::new(
                    error.kind(),
                    format!("brutal exchange: {error}"),
                ));
            }
        }
        Ok(session)
    }

    /// Closes the sessions that have carried no stream for the keep-idle time. The outbound
    /// owning the client calls this, as sing-box drives `CloseIdleConnections` from its lifecycle.
    pub fn close_idle(&self) {
        let keep = self.config.keep_idle;
        let closing: Vec<Arc<AnySession>> = {
            let mut sessions = lock(&self.sessions);
            let now = Instant::now();
            let mut closing = Vec::new();
            sessions.retain(|entry| {
                if entry.streams == 0 && now.duration_since(entry.last_empty) >= keep {
                    closing.push(Arc::clone(&entry.session));
                    false
                } else {
                    true
                }
            });
            closing
        };
        for session in closing {
            session.close();
        }
        // A stream waiting for room under `max_connections` may open a session in their place.
        self.released.notify_waiters();
    }

    /// Closes every session, as a reload of the outbound does.
    pub fn reset(&self) {
        let sessions: Vec<Entry> = std::mem::take(&mut *lock(&self.sessions));
        for entry in sessions {
            entry.session.close();
        }
        self.released.notify_waiters();
    }

    pub fn num_sessions(&self) -> usize {
        lock(&self.sessions).len()
    }

    pub fn num_streams(&self) -> usize {
        lock(&self.sessions).iter().map(|entry| entry.streams).sum()
    }
}

/// A stream from the pool: its place in the session's stream count returns when it goes.
pub struct ReleasedStream {
    client: Arc<Client>,
    session: Arc<AnySession>,
    stream: Box<dyn Splice>,
    keep: bool,
}

impl ReleasedStream {
    fn new(
        client: Arc<Client>,
        session: Arc<AnySession>,
        stream: Box<dyn Splice>,
        keep: bool,
    ) -> ReleasedStream {
        ReleasedStream {
            client,
            session,
            stream,
            keep,
        }
    }
}

impl Drop for ReleasedStream {
    fn drop(&mut self) {
        self.client.release(&self.session, self.keep);
    }
}

impl AsyncRead for ReleasedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ReleasedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

impl Splice for ReleasedStream {
    fn copy_buffer_size(&self) -> Option<usize> {
        self.stream.copy_buffer_size()
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        self.stream.read_form()
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        self.stream.write_form()
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        self.stream.take_read_pending()
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        self.stream.take_write_head()
    }

    fn put_back(&mut self, data: Vec<u8>) {
        self.stream.put_back(data);
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        for entry in lock(&self.sessions).drain(..) {
            entry.session.close();
        }
    }
}

/// A connection that writes the session request ahead of the session's first byte.
pub struct RequestStream<C> {
    inner: C,
    head: Vec<u8>,
}

impl<C> RequestStream<C> {
    pub fn new(inner: C, request: Option<Request>) -> RequestStream<C> {
        let head = request.map_or_else(Vec::new, |request| request.encode(b""));
        RequestStream { inner, head }
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for RequestStream<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // A connection that takes less than the request keeps the rest for its next write.
        while !this.head.is_empty() {
            let head = this.head.len();
            let mut framed = Vec::with_capacity(head + buf.len());
            framed.extend_from_slice(&this.head);
            framed.extend_from_slice(buf);
            match ready!(Pin::new(&mut this.inner).poll_write(cx, &framed))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                written if written > head || (written == head && buf.is_empty()) => {
                    this.head = Vec::new();
                    return Poll::Ready(Ok(written - head));
                }
                written if written == head => this.head = Vec::new(),
                written => drop(this.head.drain(..written)),
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.head.is_empty() {
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }
        let buf = bufs
            .iter()
            .find(|buf| !buf.is_empty())
            .map_or(&[][..], |buf| &buf[..]);
        Pin::new(this).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Over a protocol stream the request is one more head to send first, so the session can reach
/// the stream's own forms, as h2mux does to read TLS records in place.
impl Splice for RequestStream<Box<dyn Splice>> {
    fn copy_buffer_size(&self) -> Option<usize> {
        self.inner.copy_buffer_size()
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        self.inner.read_form()
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        if !self.head.is_empty() {
            return WriteForm::Copy;
        }
        self.inner.write_form()
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        self.inner.take_read_pending()
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        let mut head = self.inner.take_write_head();
        head.append(&mut self.head);
        head
    }

    fn put_back(&mut self, data: Vec<u8>) {
        self.inner.put_back(data);
    }
}

impl<C: AsyncRead + Unpin> AsyncRead for RequestStream<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

/// Version 1 carries the padding flag and its length inside the request itself.
#[cfg(feature = "padding")]
fn padded_request(protocol: Protocol) -> Request {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    Request {
        version: 1,
        protocol: protocol.id(),
        padding: true,
        padding_len: sing_mux::MIN_REQUEST_PADDING as u16 + (rng.next_u32() % 512) as u16,
    }
}

#[cfg(not(feature = "padding"))]
fn padded_request(protocol: Protocol) -> Request {
    Request::unpadded(protocol.id())
}

/// As in sing-mux, the request goes out before the padded frames the session writes.
#[cfg_attr(
    not(feature = "padding"),
    allow(unused_variables, reason = "the parameter is of padding")
)]
fn with_request(conn: Stream, request: Request, padding: bool) -> Stream {
    #[cfg(feature = "padding")]
    if padding {
        let conn = RequestStream::new(conn, Some(request));
        return Stream::Boxed(Box::new(crate::padding::Padded::new(conn)));
    }
    match conn {
        Stream::Spliced(conn) => Stream::Spliced(Box::new(RequestStream::new(conn, Some(request)))),
        conn => Stream::Boxed(Box::new(RequestStream::new(conn, Some(request)))),
    }
}

/// The server side of a multiplexed connection: the request names the protocol, then the
/// session takes the connection.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Refuse a connection whose request does not say it is padded.
    pub padding_required: bool,
    /// TCP Brutal for clients that ask for it; without it the server answers that it is off.
    pub brutal: Option<crate::brutal::Rates>,
    pub smux_keepalive: Option<Duration>,
    pub yamux_keepalive: Option<Duration>,
}

impl Default for ServerConfig {
    fn default() -> ServerConfig {
        ServerConfig {
            padding_required: false,
            brutal: None,
            smux_keepalive: None,
            yamux_keepalive: Some(Duration::from_secs(30)),
        }
    }
}

/// Reads the request at the head of an accepted connection and starts the session it names.
pub async fn accept_server(
    conn: Box<dyn AsyncStream>,
    config: &ServerConfig,
) -> io::Result<Arc<AnySession>> {
    let mut conn = conn;
    let (request, _) = read_request_prefix(&mut conn).await?;
    if config.padding_required && !request.padding {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "multiplex: non-padded connection rejected",
        ));
    }
    let protocol = match request.protocol {
        sing_mux::PROTOCOL_SMUX if cfg!(feature = "smux") => Protocol::Smux,
        sing_mux::PROTOCOL_YAMUX if cfg!(feature = "yamux") => Protocol::Yamux,
        sing_mux::PROTOCOL_H2MUX if cfg!(feature = "h2mux") => Protocol::H2Mux,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("multiplex: unknown protocol {other}"),
            ));
        }
    };
    // The request was read from the bare connection; the padded frames start after it.
    let conn: Box<dyn AsyncStream> = if request.padding {
        #[cfg(feature = "padding")]
        {
            Box::new(crate::padding::Padded::new(conn))
        }
        #[cfg(not(feature = "padding"))]
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "multiplex: padding is not built in",
            ));
        }
    } else {
        conn
    };
    let session_config = SessionConfig {
        padding: false,
        smux_keepalive: config.smux_keepalive,
        yamux_keepalive: config.yamux_keepalive,
    };
    AnySession::server(protocol, conn, &session_config).map(Arc::new)
}

/// Reads as much of a request as its length needs, without reading past it.
async fn read_request_prefix(conn: &mut Box<dyn AsyncStream>) -> io::Result<(Request, usize)> {
    let mut head = [0u8; 5];
    conn.read_exact(&mut head[..2]).await?;
    if head[0] > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("multiplex: unsupported version {}", head[0]),
        ));
    }
    let mut request = Request {
        version: head[0],
        protocol: head[1],
        padding: false,
        padding_len: 0,
    };
    let mut used = 2;
    if head[0] == 1 {
        conn.read_exact(&mut head[2..3]).await?;
        used += 1;
        if head[2] != 0 {
            conn.read_exact(&mut head[3..5]).await?;
            request.padding = true;
            request.padding_len = u16::from_be_bytes([head[3], head[4]]);
            // A sing-box client never pads more than the version 1 request allows.
            if request.padding_len as usize > sing_mux::MAX_REQUEST_PADDING {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "multiplex: request padding too long",
                ));
            }
            let mut skip = vec![0u8; request.padding_len as usize];
            conn.read_exact(&mut skip).await?;
            used += 2 + skip.len();
        }
    }
    Ok((request, used))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn request_goes_before_the_first_write() {
        let (raw, mut peer) = tokio::io::duplex(4096);
        let mut stream = RequestStream::new(raw, Some(Request::unpadded(sing_mux::PROTOCOL_SMUX)));
        stream.write_all(b"data").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire, [0, 0, b'd', b'a', b't', b'a']);
    }

    #[tokio::test]
    async fn server_reads_the_request_and_keeps_the_rest() {
        let (raw, peer) = tokio::io::duplex(4096);
        let mut stream = RequestStream::new(raw, Some(Request::unpadded(sing_mux::PROTOCOL_YAMUX)));
        stream.write_all(b"payload").await.unwrap();
        let mut conn = Box::new(peer) as Box<dyn AsyncStream>;
        let (request, used) = read_request_prefix(&mut conn).await.unwrap();
        assert_eq!(used, 2);
        assert_eq!(request.protocol, sing_mux::PROTOCOL_YAMUX);
        let mut rest = [0u8; 7];
        conn.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"payload");
    }

    #[test]
    fn defaults_follow_sing_box() {
        let options = Options {
            enabled: true,
            protocol: "smux".into(),
            ..Options::default()
        };
        let config = ClientConfig::new(options).unwrap();
        assert_eq!(config.options.min_streams, 8);
        assert!(
            ClientConfig::new(Options {
                enabled: true,
                ..Options::default()
            })
            .is_ok()
        );
    }
}
