//! sing-mux h2mux: one HTTP/2 CONNECT request per stream.
use std::io;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use ours_api::stream::{ReadForm, ReadPieces, Splice, WriteForm, WriteOwned};
use ours_bufpool::Buf;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, mpsc};

use crate::AsyncStream;

/// The most one write of the relay queues.
const MAX_WRITE: usize = 64 * 1024;

struct Shared {
    closed: AtomicBool,
    active: AtomicUsize,
    task: std::sync::Mutex<Option<tokio::task::AbortHandle>>,
}

enum Client {
    New(Option<ours_api::Stream>),
    Ready(ours_h2::client::SendRequest),
}

/// A stream carries one proxied connection. Only uploads are held back by the receiver's stream
/// window, so only the server's is larger. Whatever the stream window, a session holds at most
/// the connection's 8 MiB unread however many streams the peer opens.
fn config(stream_window: u32) -> ours_h2::Config {
    ours_h2::Config {
        stream_window,
        connection_window: 8 * 1024 * 1024,
        max_concurrent_streams: u32::MAX,
        ..ours_h2::Config::default()
    }
}

pub struct Session {
    shared: Arc<Shared>,
    client: Mutex<Option<Client>>,
    incoming: Mutex<mpsc::Receiver<Stream>>,
}

impl Session {
    pub fn client(conn: ours_api::Stream) -> Arc<Self> {
        let (_, incoming) = mpsc::channel(1);
        Arc::new(Self {
            shared: Arc::new(Shared {
                closed: AtomicBool::new(false),
                active: AtomicUsize::new(0),
                task: std::sync::Mutex::new(None),
            }),
            client: Mutex::new(Some(Client::New(Some(conn)))),
            incoming: Mutex::new(incoming),
        })
    }

    pub fn server(conn: impl AsyncStream + 'static) -> Arc<Self> {
        let (sender, incoming) = mpsc::channel(128);
        let session = Arc::new(Self {
            shared: Arc::new(Shared {
                closed: AtomicBool::new(false),
                active: AtomicUsize::new(0),
                task: std::sync::Mutex::new(None),
            }),
            client: Mutex::new(None),
            incoming: Mutex::new(incoming),
        });
        let shared = Arc::clone(&session.shared);
        let task = ours_api::task::spawn(async move {
            let mut connection = ours_h2::server::handshake(
                Io(ours_api::Stream::Boxed(Box::new(conn))),
                config(4 * 1024 * 1024),
            );
            let ok = ours_h2::Fields::new().with(":status", "200");
            while let Some(result) = connection.accept().await {
                let Ok((_, mut stream)) = result else { break };
                if stream.send_response(&ok, false).is_err() {
                    continue;
                }
                if sender
                    .send(Stream::new(stream, None, Arc::clone(&shared)))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            shared.closed.store(true, Ordering::Release);
        });
        *session
            .shared
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task.abort_handle());
        session
    }

    pub async fn open(&self) -> io::Result<Stream> {
        if self.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let mut client = self.client.lock().await;
        let state = client.as_mut().ok_or(io::ErrorKind::Unsupported)?;
        if let Client::New(conn) = state {
            let conn = conn.take().ok_or(io::ErrorKind::BrokenPipe)?;
            let (sender, connection) = ours_h2::client::handshake(Io(conn), config(1024 * 1024));
            let shared = Arc::clone(&self.shared);
            let task = ours_api::task::spawn(async move {
                let _ = connection.await;
                shared.closed.store(true, Ordering::Release);
            });
            *self
                .shared
                .task
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task.abort_handle());
            *state = Client::Ready(sender);
        }
        let Client::Ready(sender) = state else {
            unreachable!()
        };
        std::future::poll_fn(|cx| sender.poll_ready(cx)).await?;
        let request = ours_h2::Fields::new()
            .with(":method", "CONNECT")
            .with(":authority", "localhost");
        let (response, stream) = sender.send_request(&request, false)?;
        Ok(Stream::new(
            stream,
            Some(response),
            Arc::clone(&self.shared),
        ))
    }

    pub async fn accept(&self) -> io::Result<Stream> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }
    pub fn num_streams(&self) -> usize {
        self.shared.active.load(Ordering::Relaxed)
    }
    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
        let task = self
            .shared
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            task.abort();
        }
    }
}

/// The session's connection as HTTP/2 runs over it: TLS of our own opens records where they are
/// read, as for the HTTP/2 transports.
struct Io(ours_api::Stream);

impl AsyncRead for Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Io {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, data)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

impl ours_h2::Io for Io {
    fn poll_read_ranges(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<std::ops::Range<usize>>,
    ) -> Option<Poll<io::Result<usize>>> {
        match self.0.read_form().unless_spliced() {
            ReadForm::Ranges(reader) => Some(reader.poll_read_ranges(cx, buf, data)),
            _ => None,
        }
    }
}

pub struct Stream {
    stream: ours_h2::Stream,
    response: Option<ours_h2::ResponseFuture>,
    shared: Arc<Shared>,
}

impl Stream {
    fn new(
        stream: ours_h2::Stream,
        response: Option<ours_h2::ResponseFuture>,
        shared: Arc<Shared>,
    ) -> Self {
        shared.active.fetch_add(1, Ordering::Relaxed);
        Self {
            stream,
            response,
            shared,
        }
    }

    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(response) = &mut self.response {
            let fields = ready!(Pin::new(response).poll(cx))?;
            self.response = None;
            if fields.status() != Some(200) {
                return Poll::Ready(Err(io::Error::other(format!(
                    "h2mux: status {}",
                    fields.get_str(":status").unwrap_or("")
                ))));
            }
        }
        Poll::Ready(Ok(()))
    }

    /// The next DATA as it arrived; empty at the end.
    fn poll_piece(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        ready!(self.poll_response(cx))?;
        let chunk = ready!(self.stream.poll_chunk(cx, usize::MAX))?;
        Poll::Ready(Ok(chunk.unwrap_or_default()))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_response(cx))?;
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.shared.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The relay reads the DATA frames as they arrived and hands over its buffers whole, as for the
/// HTTP/2 transports, so neither direction copies between the relay and the frames.
impl Splice for Stream {
    fn copy_buffer_size(&self) -> Option<usize> {
        Some(MAX_WRITE)
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        ReadForm::Pieces(self)
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        WriteForm::Owned(self)
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn put_back(&mut self, _data: Vec<u8>) {}
}

impl ReadPieces for Stream {
    fn poll_read_piece(&mut self, cx: &mut Context<'_>) -> Option<Poll<io::Result<Bytes>>> {
        Some(self.poll_piece(cx))
    }
}

impl WriteOwned for Stream {
    fn headroom(&self) -> usize {
        0
    }

    fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
    ) -> Poll<io::Result<()>> {
        ready!(self.stream.poll_ready_send(cx))?;
        let buf = buf.take().expect("a buffer to write");
        self.stream.start_send(Bytes::from_owner(buf));
        if let Poll::Ready(Err(error)) = self.stream.poll_flush_send(cx) {
            return Poll::Ready(Err(error.into()));
        }
        Poll::Ready(Ok(()))
    }
}
