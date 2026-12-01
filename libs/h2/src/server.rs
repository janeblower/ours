//! The server side of a connection.
use crate::conn::Driver;
use crate::{Config, Error, Fields, Stream};
use std::sync::Arc;
use std::task::{Context, Poll};

/// Serves a connection over `io`, whose first bytes are the client preface.
pub fn handshake<T: crate::Io>(io: T, config: Config) -> Connection<T> {
    Connection {
        driver: Driver::new(io, false, config),
        over: false,
    }
}

/// A server connection; polling it for requests drives its I/O.
pub struct Connection<T> {
    driver: Driver<T>,
    over: bool,
}

impl<T: crate::Io> Connection<T> {
    /// The next request and its stream; `None` once the connection is over. Keep polling while
    /// streams are open: their I/O goes through here.
    pub fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<(Fields, Stream), Error>>> {
        if self.over {
            return Poll::Ready(None);
        }
        let driven = self.driver.poll_drive(cx);
        let accepted = self.driver.shared.lock().accepted.pop_front();
        if let Some((id, fields)) = accepted {
            if driven.is_ready() {
                cx.waker().wake_by_ref();
            }
            return Poll::Ready(Some(Ok((
                fields,
                Stream::new(Arc::clone(&self.driver.shared), id),
            ))));
        }
        match driven {
            Poll::Ready(result) => {
                self.over = true;
                Poll::Ready(result.err().map(Err))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    pub async fn accept(&mut self) -> Option<Result<(Fields, Stream), Error>> {
        std::future::poll_fn(|cx| self.poll_accept(cx)).await
    }

    /// Takes no new streams; the connection ends when the open ones are done.
    pub fn graceful_shutdown(&mut self) {
        self.driver.shared.lock().shutdown();
    }

    pub fn has_streams(&self) -> bool {
        let state = self.driver.shared.lock();
        !state.streams.is_empty() || !state.accepted.is_empty()
    }
}
