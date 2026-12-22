//! One multiplexed session, of whichever protocol, as the client pool and the server route use it.
//!
//! A session opens streams; a client stream then starts with a request for the destination and
//! reads the server's answer before data, a server stream starts by reading that request. The
//! adapters below add that framing to the protocol streams, so the rest of the process sees plain
//! streams.

use std::io;
use std::pin::Pin;
#[cfg(any(feature = "smux", feature = "yamux", feature = "h2mux"))]
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use ours_api::Destination;
use ours_api::stream::{ReadForm, Splice, WriteForm};
use ours_wire::sing_mux::{self, ResponseReader};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::Protocol;
use crate::protocol::{self, StreamRequest};
#[cfg(feature = "smux")]
use crate::smux;
#[cfg(feature = "yamux")]
use crate::yamux;

/// The options a configuration gives its outbound multiplexer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub enabled: bool,
    /// `h2mux`, `smux` or `yamux`; empty stands for h2mux, as sing-box reads it.
    pub protocol: String,
    pub max_connections: usize,
    pub min_streams: usize,
    pub max_streams: usize,
    pub padding: bool,
    /// TCP Brutal: the client keeps one session and sets it up on it.
    pub brutal: Option<crate::brutal::Rates>,
}

impl Options {
    /// Checks the protocol name and fills in the default sing-box uses. sing-box itself accepts
    /// `max_streams` together with `max_connections`/`min_streams` and lets the connection branch
    /// win, so no conflict is refused here.
    pub fn normalize(&self) -> Result<Options, String> {
        if Protocol::parse(&self.protocol).is_err() {
            return Err(format!("multiplex: unknown protocol: {}", self.protocol));
        }
        if self.padding && !cfg!(feature = "padding") {
            return Err("multiplex: padding is not built in".into());
        }
        if self.brutal.is_some() && !cfg!(feature = "brutal") {
            return Err("multiplex: brutal is not built in".into());
        }
        let mut options = self.clone();
        if options.max_streams == 0 && options.max_connections == 0 {
            // sing-box's default. It only matters once `max_connections` is set: with both limits
            // zero `pick` never consults it and each stream may open a fresh connection.
            options.min_streams = 8;
        }
        Ok(options)
    }

    /// The protocol the options name; an empty name stands for h2mux, as sing-box reads it.
    pub fn protocol(&self) -> Protocol {
        Protocol::parse(&self.protocol).unwrap_or(Protocol::H2Mux)
    }
}

/// A session of any of the protocols, over a connection the caller dialed.
pub enum AnySession {
    #[cfg(feature = "smux")]
    Smux(Arc<smux::Session>),
    #[cfg(feature = "yamux")]
    Yamux(Arc<yamux::Session>),
    #[cfg(feature = "h2mux")]
    H2Mux(Arc<crate::h2mux::Session>),
}

/// What a caller sets on the connection before a session starts.
#[derive(Clone, Debug, Default)]
pub struct SessionConfig {
    pub padding: bool,
    /// smux keepalive, off in sing-box by default; yamux always pings.
    pub smux_keepalive: Option<std::time::Duration>,
    pub yamux_keepalive: Option<std::time::Duration>,
}

/// Runs `$body` on the session inside, whichever protocol it speaks.
macro_rules! each_session {
    ($self:expr, $session:ident => $body:expr) => {
        match $self {
            #[cfg(feature = "smux")]
            AnySession::Smux($session) => $body,
            #[cfg(feature = "yamux")]
            AnySession::Yamux($session) => $body,
            #[cfg(feature = "h2mux")]
            AnySession::H2Mux($session) => $body,
            #[cfg(not(any(feature = "smux", feature = "yamux", feature = "h2mux")))]
            _ => match *$self {},
        }
    };
}

/// What a protocol answers when its feature is not built: what an unknown one gets.
fn not_built(protocol: Protocol) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("multiplex: unknown protocol {}", protocol.id()),
    )
}

impl AnySession {
    /// Starts a client session of `protocol` over `conn`.
    #[cfg_attr(not(any(feature = "smux", feature = "yamux")), allow(unused_variables))]
    pub fn client(
        protocol: Protocol,
        conn: ours_api::Stream,
        config: &SessionConfig,
    ) -> io::Result<AnySession> {
        match protocol {
            #[cfg(feature = "smux")]
            Protocol::Smux => Ok(AnySession::Smux(smux::Session::client(
                conn,
                smux_config(config),
            )?)),
            #[cfg(feature = "yamux")]
            Protocol::Yamux => Ok(AnySession::Yamux(yamux::Session::client(
                conn,
                yamux_config(config),
            )?)),
            #[cfg(feature = "h2mux")]
            Protocol::H2Mux => Ok(AnySession::H2Mux(crate::h2mux::Session::client(conn))),
            #[allow(
                unreachable_patterns,
                reason = "no arm is left over when every mux feature is on"
            )]
            other => Err(not_built(other)),
        }
    }

    /// Starts a server session of `protocol` over `conn`.
    #[cfg_attr(
        not(any(feature = "smux", feature = "yamux", feature = "h2mux")),
        allow(unused_variables)
    )]
    pub fn server(
        protocol: Protocol,
        conn: impl crate::AsyncStream + 'static,
        config: &SessionConfig,
    ) -> io::Result<AnySession> {
        // The session request is read before this on a server, so the padding comes after it.
        let conn = padded(conn, config.padding)?;
        match protocol {
            #[cfg(feature = "smux")]
            Protocol::Smux => Ok(AnySession::Smux(smux::Session::server(
                conn,
                smux_config(config),
            )?)),
            #[cfg(feature = "yamux")]
            Protocol::Yamux => Ok(AnySession::Yamux(yamux::Session::server(
                conn,
                yamux_config(config),
            )?)),
            #[cfg(feature = "h2mux")]
            Protocol::H2Mux => Ok(AnySession::H2Mux(crate::h2mux::Session::server(conn))),
            #[allow(
                unreachable_patterns,
                reason = "no arm is left over when every mux feature is on"
            )]
            other => Err(not_built(other)),
        }
    }

    pub fn protocol(&self) -> Protocol {
        match self {
            #[cfg(feature = "smux")]
            AnySession::Smux(_) => Protocol::Smux,
            #[cfg(feature = "yamux")]
            AnySession::Yamux(_) => Protocol::Yamux,
            #[cfg(feature = "h2mux")]
            AnySession::H2Mux(_) => Protocol::H2Mux,
            #[cfg(not(any(feature = "smux", feature = "yamux", feature = "h2mux")))]
            _ => match *self {},
        }
    }

    /// Opens a stream; the caller writes its request.
    pub async fn open(&self) -> io::Result<Box<dyn Splice>> {
        each_session!(self, session => Ok(Box::new(session.open().await?)))
    }

    /// Waits for the next stream the peer opens; the caller reads its request.
    pub async fn accept(&self) -> io::Result<Box<dyn Splice>> {
        each_session!(self, session => Ok(Box::new(session.accept().await?)))
    }

    pub fn is_closed(&self) -> bool {
        each_session!(self, session => session.is_closed())
    }

    pub fn num_streams(&self) -> usize {
        each_session!(self, session => session.num_streams())
    }

    pub fn can_take_new_request(&self) -> bool {
        match self {
            #[cfg(feature = "smux")]
            AnySession::Smux(session) => session.can_take_new_request(),
            #[cfg(feature = "yamux")]
            AnySession::Yamux(session) => session.can_take_new_request(),
            #[cfg(feature = "h2mux")]
            AnySession::H2Mux(session) => !session.is_closed(),
            #[cfg(not(any(feature = "smux", feature = "yamux", feature = "h2mux")))]
            _ => match *self {},
        }
    }

    pub fn close(&self) {
        each_session!(self, session => session.close())
    }
}

/// Adds sing-box's padding framing under the session. On a server that is after the session
/// request; on a client [`crate::client`] pads the connection before it sends the request, so the
/// request travels inside the first padded frame as sing-mux sends it.
fn padded(
    conn: impl crate::AsyncStream + 'static,
    padding: bool,
) -> io::Result<Box<dyn crate::AsyncStream>> {
    if !padding {
        return Ok(Box::new(conn));
    }
    #[cfg(feature = "padding")]
    return Ok(Box::new(crate::padding::Padded::new(conn)));
    #[cfg(not(feature = "padding"))]
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "multiplex: padding is not built in",
    ))
}

#[cfg(feature = "smux")]
fn smux_config(config: &SessionConfig) -> smux::Config {
    smux::Config {
        keepalive: config.smux_keepalive,
        ..smux::Config::default()
    }
}

#[cfg(feature = "yamux")]
fn yamux_config(config: &SessionConfig) -> yamux::Config {
    yamux::Config {
        keepalive: config.yamux_keepalive,
        ..yamux::Config::default()
    }
}

/// A client stream: writes go after a request for the destination, reads after the server's
/// answer. The request goes with the first write, as sing-box sends it.
///
/// `pending` holds at most one frame whose connection write came up short, and is drained by the
/// next write or flush; no caller buffer is kept past the frame that carries it.
pub struct ClientStream<S> {
    inner: S,
    network: ours_api::Network,
    packet_addr: bool,
    destination: Destination,
    /// The frame being written; the caller's bytes are taken even when the connection is not.
    pending: Vec<u8>,
    pending_written: usize,
    request_written: bool,
    response: Response,
    message: Vec<u8>,
}

impl<S> ClientStream<S> {
    pub fn new(inner: S, destination: Destination) -> ClientStream<S> {
        ClientStream {
            inner,
            destination,
            network: ours_api::Network::Tcp,
            packet_addr: false,
            pending: Vec::new(),
            pending_written: 0,
            request_written: false,
            response: Response::Head(ResponseReader::default()),
            message: Vec::new(),
        }
    }

    pub fn packet(inner: S, destination: Destination) -> Self {
        let mut stream = Self::new(inner, destination);
        stream.network = ours_api::Network::Udp;
        stream.packet_addr = true;
        stream
    }

    /// The encoded request the first write carries.
    pub fn request(&self, network: ours_api::Network) -> io::Result<Vec<u8>> {
        let mut request = match network {
            ours_api::Network::Tcp => StreamRequest::tcp(self.destination.clone()),
            ours_api::Network::Udp => StreamRequest::udp(self.destination.clone()),
        };
        request.packet_addr = self.packet_addr;
        request.encode()
    }
}

/// How much of the server's answer a client stream has read.
enum Response {
    /// The status and, for an error, its message's length.
    Head(ResponseReader),
    Message {
        len: usize,
        read: usize,
    },
    Read,
}

/// Reads one byte of the answer; `None` once the connection has no more for now.
fn poll_byte<R: AsyncRead + Unpin>(
    reader: &mut R,
    cx: &mut Context<'_>,
) -> Poll<io::Result<Option<u8>>> {
    let mut byte = [0u8; 1];
    let mut buf = ReadBuf::new(&mut byte);
    match Pin::new(reader).poll_read(cx, &mut buf) {
        Poll::Ready(Ok(())) if buf.filled().is_empty() => Poll::Ready(Ok(None)),
        Poll::Ready(Ok(())) => Poll::Ready(Ok(Some(byte[0]))),
        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        Poll::Pending => Poll::Pending,
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.response {
                Response::Read => return Pin::new(&mut this.inner).poll_read(cx, buf),
                Response::Head(mut head) => match ready!(poll_byte(&mut this.inner, cx))? {
                    None => return Poll::Ready(Ok(())),
                    Some(byte) => match head.push(byte) {
                        Ok(None) => this.response = Response::Head(head),
                        Ok(Some(sing_mux::Response::Success)) => this.response = Response::Read,
                        Ok(Some(sing_mux::Response::Error(len))) => {
                            this.message = vec![0u8; len];
                            this.response = Response::Message { len, read: 0 };
                        }
                        Err(error) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("multiplex response: {error}"),
                            )));
                        }
                    },
                },
                Response::Message { len, read } => {
                    if read == len {
                        let message = String::from_utf8_lossy(&this.message).into_owned();
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("remote error: {message}"),
                        )));
                    }
                    let mut chunk = ReadBuf::new(&mut this.message[read..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut chunk) {
                        Poll::Ready(Ok(())) if chunk.filled().is_empty() => {
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(())) => {
                            let filled = chunk.filled().len();
                            this.response = Response::Message {
                                len,
                                read: read + filled,
                            };
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(flush_pending(
            &mut this.inner,
            &mut this.pending,
            &mut this.pending_written,
            cx
        ))?;
        if this.request_written {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let request = match this.request(this.network) {
            Ok(request) => request,
            Err(error) => return Poll::Ready(Err(error)),
        };
        let mut framed = Vec::with_capacity(request.len() + buf.len());
        framed.extend_from_slice(&request);
        framed.extend_from_slice(buf);
        this.request_written = true;
        match Pin::new(&mut this.inner).poll_write(cx, &framed) {
            // Whatever the connection did not take stays queued, request included, so the
            // caller's bytes are all owned by the stream and `write_all` must not resend them.
            Poll::Ready(Ok(written)) => {
                this.pending = framed.split_off(written.min(framed.len()));
                this.pending_written = 0;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => {
                this.pending = framed;
                this.pending_written = 0;
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // A client with nothing to send still owes the server its request.
        if !this.request_written {
            this.pending = this.request(this.network)?;
            this.pending_written = 0;
            this.request_written = true;
        }
        ready!(flush_pending(
            &mut this.inner,
            &mut this.pending,
            &mut this.pending_written,
            cx
        ))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // A client that closes without a write still owes the server its request.
        if !this.request_written {
            this.pending = this.request(this.network)?;
            this.pending_written = 0;
            this.request_written = true;
        }
        ready!(flush_pending(
            &mut this.inner,
            &mut this.pending,
            &mut this.pending_written,
            cx
        ))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Once the request is out and the answer read, the stream under it is the stream.
impl<S: Splice> Splice for ClientStream<S> {
    fn copy_buffer_size(&self) -> Option<usize> {
        self.inner.copy_buffer_size()
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        match self.response {
            Response::Read => self.inner.read_form(),
            _ => ReadForm::Copy,
        }
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        if self.request_written && self.pending.is_empty() {
            self.inner.write_form()
        } else {
            WriteForm::Copy
        }
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        self.inner.take_read_pending()
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        self.inner.take_write_head()
    }

    fn put_back(&mut self, data: Vec<u8>) {
        self.inner.put_back(data);
    }
}

/// Writes the frame `pending` still holds past `written`; `Pending` when the connection takes
/// no more for now.
fn flush_pending<W: AsyncWrite + Unpin>(
    inner: &mut W,
    pending: &mut Vec<u8>,
    written: &mut usize,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    while *written < pending.len() {
        match Pin::new(&mut *inner).poll_write(cx, &pending[*written..]) {
            Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
            Poll::Ready(Ok(count)) => *written += count,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
    }
    pending.clear();
    *written = 0;
    Poll::Ready(Ok(()))
}

/// A server stream: the request comes first, then the answer goes with the first data.
pub struct ServerStream<S> {
    inner: S,
    request: Option<StreamRequest>,
    pending: Vec<u8>,
    pending_written: usize,
    response_written: bool,
    /// Put back after sniffing, read before the stream.
    back: Vec<u8>,
}

impl<S: AsyncRead + Unpin> ServerStream<S> {
    /// Reads the request a client stream begins with.
    pub async fn accept(inner: S) -> io::Result<(ServerStream<S>, StreamRequest)> {
        let mut inner = inner;
        let request = protocol::read_stream_request(&mut inner).await?;
        Ok((
            ServerStream {
                inner,
                request: Some(request.clone()),
                pending: Vec::new(),
                pending_written: 0,
                response_written: false,
                back: Vec::new(),
            },
            request,
        ))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ServerStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.back.is_empty() {
            let n = this.back.len().min(buf.remaining());
            buf.put_slice(&this.back[..n]);
            this.back.drain(..n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

/// Once the answer is out, the stream under it is the stream.
impl Splice for ServerStream<Box<dyn Splice>> {
    fn copy_buffer_size(&self) -> Option<usize> {
        self.inner.copy_buffer_size()
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        if self.back.is_empty() {
            self.inner.read_form()
        } else {
            ReadForm::Copy
        }
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        if self.response_written && self.pending.is_empty() {
            self.inner.write_form()
        } else {
            WriteForm::Copy
        }
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        let mut pending = std::mem::take(&mut self.back);
        pending.extend(self.inner.take_read_pending());
        pending
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        self.inner.take_write_head()
    }

    fn put_back(&mut self, mut data: Vec<u8>) {
        data.extend_from_slice(&self.back);
        self.back = data;
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ServerStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(flush_pending(
            &mut this.inner,
            &mut this.pending,
            &mut this.pending_written,
            cx
        ))?;
        if this.response_written {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let mut framed = Vec::with_capacity(1 + buf.len());
        framed.push(0);
        framed.extend_from_slice(buf);
        this.response_written = true;
        match Pin::new(&mut this.inner).poll_write(cx, &framed) {
            // The status byte and the caller's data are queued together, so all of the data is
            // taken even when the connection stops inside the frame.
            Poll::Ready(Ok(written)) => {
                this.pending = framed.split_off(written.min(framed.len()));
                this.pending_written = 0;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => {
                this.pending = framed;
                this.pending_written = 0;
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(flush_pending(
            &mut this.inner,
            &mut this.pending,
            &mut this.pending_written,
            cx
        ))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(flush_pending(
            &mut this.inner,
            &mut this.pending,
            &mut this.pending_written,
            cx
        ))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncWrite + Unpin> ServerStream<S> {
    /// Answers the stream with an error status instead of data, as sing-mux answers a failed
    /// handshake; the client reads the reason rather than waiting for a success byte.
    pub async fn fail(mut self, message: &str) -> io::Result<()> {
        if self.response_written {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "multiplex: stream already answered",
            ));
        }
        let this = &mut self;
        std::future::poll_fn(|cx| {
            flush_pending(
                &mut this.inner,
                &mut this.pending,
                &mut this.pending_written,
                cx,
            )
        })
        .await?;
        protocol::write_error(&mut self.inner, message).await
    }
}

/// The request a server stream was opened with.
impl<S> ServerStream<S> {
    pub fn request(&self) -> Option<&StreamRequest> {
        self.request.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn sing_box_defaults_min_streams() {
        let options = Options {
            enabled: true,
            ..Options::default()
        };
        assert_eq!(options.normalize().unwrap().min_streams, 8);

        let options = Options {
            enabled: true,
            max_connections: 4,
            min_streams: 4,
            ..Options::default()
        };
        assert_eq!(options.normalize().unwrap().min_streams, 4);
    }

    #[test]
    fn max_streams_with_connections_is_accepted_as_upstream() {
        // sing-box documents the conflict but checks nothing, so a configuration it takes must
        // not be refused here; the connection limit is the branch that wins.
        let options = Options {
            enabled: true,
            max_connections: 4,
            max_streams: 8,
            ..Options::default()
        };
        assert!(options.normalize().is_ok());
        let options = Options {
            enabled: true,
            min_streams: 4,
            max_streams: 8,
            ..Options::default()
        };
        assert!(options.normalize().is_ok());
    }

    #[test]
    fn protocol_names_match_sing_box() {
        assert_eq!(
            Options {
                protocol: String::new(),
                ..Options::default()
            }
            .protocol(),
            Protocol::H2Mux
        );
        assert_eq!(
            Options {
                protocol: "h2mux".into(),
                ..Options::default()
            }
            .protocol(),
            Protocol::H2Mux
        );
        assert_eq!(
            Options {
                protocol: "smux".into(),
                ..Options::default()
            }
            .protocol(),
            Protocol::Smux
        );
        assert_eq!(
            Options {
                protocol: "yamux".into(),
                ..Options::default()
            }
            .protocol(),
            Protocol::Yamux
        );
        assert!(
            Options {
                protocol: "quic".into(),
                ..Options::default()
            }
            .normalize()
            .is_err()
        );
    }

    /// A writer that takes a few bytes per poll, so the request and the data go out separately.
    struct Trickle {
        inner: tokio::io::DuplexStream,
        chunk: usize,
    }

    impl AsyncWrite for Trickle {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            Pin::new(&mut this.inner).poll_write(cx, &buf[..buf.len().min(this.chunk)])
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn a_short_write_is_not_sent_twice() {
        // Eight bytes a poll: the request comes up short, and a stream that under-reports its
        // caller's bytes makes `write_all` send the data again behind the buffered frame.
        let (inner, mut peer) = tokio::io::duplex(1 << 16);
        let mut stream = ClientStream::new(
            Trickle { inner, chunk: 8 },
            Destination::Domain("example.com".into(), 443),
        );
        stream.write_all(b"body").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        assert_eq!(&wire[4..15], b"example.com");
        assert_eq!(&wire[17..], b"body");
    }

    #[tokio::test]
    async fn a_short_server_write_is_not_sent_twice() {
        let (inner, mut peer) = tokio::io::duplex(1 << 16);
        let mut stream = ServerStream {
            inner: Trickle { inner, chunk: 3 },
            request: None,
            pending: Vec::new(),
            pending_written: 0,
            response_written: false,
            back: Vec::new(),
        };
        stream.write_all(b"answer").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        assert_eq!(&wire[..], b"\x00answer");
    }

    #[cfg(feature = "smux")]
    #[tokio::test]
    async fn data_put_back_is_read_before_the_stream() {
        let (client_conn, server_conn) = tokio::io::duplex(1 << 16);
        let client = smux::Session::client(client_conn, smux::Config::default()).unwrap();
        let server = smux::Session::server(server_conn, smux::Config::default()).unwrap();
        let mut opened = client.open().await.unwrap();
        opened.write_all(b"tail").await.unwrap();
        let mut stream = ServerStream {
            inner: Box::new(server.accept().await.unwrap()) as Box<dyn Splice>,
            request: None,
            pending: Vec::new(),
            pending_written: 0,
            response_written: false,
            back: Vec::new(),
        };
        stream.put_back(b"head-".to_vec());
        assert!(matches!(stream.read_form(), ReadForm::Copy));
        let mut read = [0u8; 9];
        stream.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"head-tail");
    }

    #[tokio::test]
    async fn a_server_stream_can_answer_with_an_error() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let stream = ServerStream {
            inner,
            request: None,
            pending: Vec::new(),
            pending_written: 0,
            response_written: false,
            back: Vec::new(),
        };
        stream.fail("no route").await.unwrap();
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire[0], 1);
        assert_eq!(&wire[2..], b"no route");
    }

    #[tokio::test]
    async fn client_stream_puts_the_request_before_the_first_write() {
        let (raw_client, raw_server) = tokio::io::duplex(4096);
        let mut stream =
            ClientStream::new(raw_client, Destination::Domain("example.com".into(), 443));
        stream.write_all(b"GET /").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut wire = Vec::new();
        let mut raw_server = raw_server;
        raw_server.read_to_end(&mut wire).await.unwrap();
        assert_eq!(u16::from_be_bytes([wire[0], wire[1]]), 0);
        assert_eq!(wire[2], 3);
        assert_eq!(wire[3], 11);
        assert_eq!(&wire[4..15], b"example.com");
        assert_eq!(&wire[15..17], &443u16.to_be_bytes());
        assert_eq!(&wire[17..], b"GET /");
    }

    #[tokio::test]
    async fn client_stream_sends_the_request_at_flush_without_data() {
        let (raw_client, mut raw_server) = tokio::io::duplex(4096);
        let mut stream =
            ClientStream::new(raw_client, Destination::Domain("example.com".into(), 443));
        stream.flush().await.unwrap();
        let mut request = [0u8; 17];
        raw_server.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[4..15], b"example.com");
        stream.write_all(b"GET /").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut rest = Vec::new();
        raw_server.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"GET /", "the request is not sent twice");
    }

    #[tokio::test]
    async fn a_response_length_past_64_bits_is_refused() {
        let mut answer = vec![1];
        answer.extend_from_slice(&[0xff; 9]);
        answer.push(0x02);
        let mut stream = ClientStream::new(answer.as_slice(), Destination::Domain("a".into(), 1));
        let error = stream.read(&mut [0; 16]).await.unwrap_err();
        assert_eq!(error.to_string(), "multiplex response: varint too long");
    }

    /// sing-mux's `ReadStreamResponse` reads a message only after the error status.
    #[tokio::test]
    async fn a_status_other_than_error_is_success() {
        for status in [2, 0xff] {
            let answer = [status, 1, b'x'];
            let mut stream =
                ClientStream::new(answer.as_slice(), Destination::Domain("a".into(), 1));
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, [1, b'x'], "status {status}");
        }
    }
}
