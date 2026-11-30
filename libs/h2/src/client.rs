//! The client side of a connection.
use crate::conn::{Driver, Shared};
use crate::{Config, Error, Fields, Reason, ResponseFuture, Stream};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

/// Starts a connection over `io`: the preface and settings go out as soon as the connection
/// is polled. Spawn the [`Connection`] to drive it.
pub fn handshake<T: crate::Io>(io: T, config: Config) -> (SendRequest, Connection<T>) {
    let driver = Driver::new(io, true, config);
    let shared = Arc::clone(&driver.shared);
    (SendRequest { shared }, Connection { driver })
}

/// Opens streams. The connection ends once every handle and stream is gone.
pub struct SendRequest {
    shared: Arc<Shared>,
}

impl SendRequest {
    /// Ready when the peer's limit on concurrent streams allows another.
    pub fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.shared.lock().poll_ready(cx)
    }

    /// Sends a request's header block; `end` sends no body.
    pub fn send_request(
        &self,
        fields: &Fields,
        end: bool,
    ) -> Result<(ResponseFuture, Stream), Error> {
        let id = self.shared.lock().open(fields, end)?;
        Ok((
            ResponseFuture::new(Arc::clone(&self.shared), id),
            Stream::new(Arc::clone(&self.shared), id),
        ))
    }

    /// How many streams the peer lets this side have open at once.
    pub fn max_send_streams(&self) -> usize {
        self.shared.lock().peer_max_concurrent() as usize
    }

    /// Whether the peer allows extended CONNECT (RFC 8441): false until its SETTINGS say so.
    pub fn extended_connect_enabled(&self) -> bool {
        self.shared.lock().peer_connect_protocol()
    }

    /// The error code of the peer's GOAWAY, once it sent one.
    pub fn goaway_reason(&self) -> Option<Reason> {
        self.shared.lock().peer_goaway()
    }

    /// Sends a PING and is ready when the peer answers it.
    pub fn poll_ping(&self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.shared.lock().poll_ping(cx)
    }

    /// Opens no more streams and ends the connection with GOAWAY once those open are done.
    pub fn close(&self) {
        self.shared.lock().shutdown();
    }

    /// Why the connection failed, once it has.
    pub fn failed(&self) -> Option<Error> {
        self.shared.lock().failed()
    }
}

impl Clone for SendRequest {
    fn clone(&self) -> Self {
        self.shared.lock().handles += 1;
        SendRequest {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl Drop for SendRequest {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        state.handles -= 1;
        state.wake_driver();
    }
}

/// Drives the connection's I/O; resolves when the connection is over.
pub struct Connection<T> {
    driver: Driver<T>,
}

impl<T: crate::Io> Future for Connection<T> {
    type Output = Result<(), Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().driver.poll_drive(cx)
    }
}
