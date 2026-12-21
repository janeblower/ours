//! HTTP/2 (RFC 9113) for the transports of ours: what they use of it and no more, with
//! received DATA handed out as slices of pooled read buffers and sent DATA taken as it is.
//!
//! One task drives a connection's I/O: the client's [`client::Connection`] future, or the
//! server's [`server::Connection::poll_accept`]. Streams queue frames for it and take what it
//! received; it writes queued frames in batches with vectored writes.
#![forbid(unsafe_code)]
pub mod client;
mod conn;
pub mod fields;
pub mod frame;
mod frames;
pub mod hpack;
pub mod server;
mod stream;

pub use conn::Config;
pub use fields::Fields;
pub use frame::Reason;
pub use frames::Frames;
pub use stream::{ResponseFuture, Stream};

/// The byte stream a connection runs over.
pub trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {
    /// Reads into `buf`, leaving the data where it lies there, in the ranges pushed to `data`:
    /// TLS that opens records where they are read hands them over without a copy. Ready with
    /// how much of `buf` was used, 0 at the end; `None` to read through `AsyncRead` instead.
    fn poll_read_ranges(
        &mut self,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut [u8],
        _data: &mut Vec<std::ops::Range<usize>>,
    ) -> Option<std::task::Poll<std::io::Result<usize>>> {
        None
    }

    /// How [`Io::poll_write_records`] wants buffers laid out, if the stream seals records where
    /// they lie, as TLS of our own does: DATA is then read straight into frames of one record
    /// each, and nothing is copied on the way out.
    fn record_room(&mut self) -> Option<ours_bufpool::RecordRoom> {
        None
    }

    /// Takes `buf` holding the plaintext of `records`, laid out as [`Io::record_room`] says, and
    /// sends it sealed in place; until the stream can take it, `buf` stays with the caller.
    fn poll_write_records(
        &mut self,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut Option<ours_bufpool::Buf>,
        _records: &[std::ops::Range<usize>],
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::Unsupported.into()))
    }
}

impl Io for tokio::net::TcpStream {}
impl Io for tokio::io::DuplexStream {}

impl<T: Io + ?Sized> Io for Box<T> {
    fn poll_read_ranges(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<std::ops::Range<usize>>,
    ) -> Option<std::task::Poll<std::io::Result<usize>>> {
        (**self).poll_read_ranges(cx, buf, data)
    }

    fn record_room(&mut self) -> Option<ours_bufpool::RecordRoom> {
        (**self).record_room()
    }

    fn poll_write_records(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &mut Option<ours_bufpool::Buf>,
        records: &[std::ops::Range<usize>],
    ) -> std::task::Poll<std::io::Result<()>> {
        (**self).poll_write_records(cx, buf, records)
    }
}

/// Why a stream or its connection ended other than by both sides finishing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The stream was reset, by the peer or by us.
    Stream(Reason),
    /// The connection failed with this error code, ours or the peer's.
    Connection(Reason),
    /// The connection's I/O failed.
    Io(std::io::ErrorKind),
    /// The connection closed, or will not take new streams, before the stream finished.
    Closed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Stream(reason) => write!(f, "HTTP/2 stream reset: {reason}"),
            Error::Connection(reason) => write!(f, "HTTP/2 connection error: {reason}"),
            Error::Io(kind) => write!(f, "HTTP/2 connection I/O: {kind}"),
            Error::Closed => f.write_str("HTTP/2 connection closed"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for std::io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(kind) => std::io::Error::from(kind),
            Error::Closed => std::io::Error::new(std::io::ErrorKind::BrokenPipe, error),
            other => std::io::Error::other(other),
        }
    }
}

/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
