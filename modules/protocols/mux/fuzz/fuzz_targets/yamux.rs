//! A yamux server session fed what a hostile client sends: every stream it opens is accepted
//! and read to its end, until the input ends and the session with it.

#![no_main]

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use ours_mod_mux::yamux::{Config, Session};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// The client's bytes, then its end; what the session writes back is dropped.
struct Peer(Vec<u8>, usize);

impl AsyncRead for Peer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let take = buf.remaining().min(self.0.len() - self.1);
        let at = self.1;
        buf.put_slice(&self.0[at..at + take]);
        self.1 += take;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Peer {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fuzz_target!(|data: &[u8]| {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let Ok(session) = Session::server(Peer(data.to_vec(), 0), Config::default()) else {
            return;
        };
        let accepting = async {
            while let Ok(mut stream) = session.accept().await {
                tokio::spawn(async move {
                    let mut sink = Vec::new();
                    let _ = stream.read_to_end(&mut sink).await;
                });
            }
        };
        // The clock is paused, so the wait costs nothing once every task is idle.
        let _ = tokio::time::timeout(Duration::from_secs(60), accepting).await;
        session.close();
    });
});
