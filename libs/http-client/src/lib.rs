//! The HTTP of a client that brings its own connections: HTTP/1.1 requests and upgrades written
//! and read on a stream, and HTTP/2 connections pooled per server with their streams.

pub mod error;
pub mod h2;
pub mod http1;
pub mod pool;
pub mod url;

use tokio::io::{AsyncRead, AsyncWrite};

pub use error::Error;
pub use url::Url;

/// What the crate hands back as a raw stream: anything both ways.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

pub type BoxFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>;

/// A secured stream and the protocol TLS negotiated.
pub struct Secured {
    pub io: Box<dyn Io>,
    pub alpn: Option<Vec<u8>>,
}

/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
