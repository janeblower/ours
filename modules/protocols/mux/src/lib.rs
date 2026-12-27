//! Multiplexed streams over one connection.
//!
//! A multiplexer takes one connection, opened through the outbound, and carries many streams on
//! it. The outbounds of sing-box speak three protocols over such a connection: smux and yamux,
//! whose framing their Go libraries define, and h2mux, which is HTTP/2 with every stream a
//! `CONNECT` request. What every session carries on top is the same, and is in [`protocol`]: a
//! request naming the protocol, then a request and a response per stream.

#![forbid(unsafe_code)]

pub mod brutal;
pub mod client;
mod config;
#[cfg(feature = "cool")]
pub use ours_proto::cool;
#[cfg(feature = "h2mux")]
mod h2mux;
pub mod outbound;
#[cfg(any(feature = "smux", feature = "yamux"))]
mod outbox;
pub mod packet;
#[cfg(feature = "padding")]
pub mod padding;
pub mod protocol;
pub mod server;
pub mod session;
#[cfg(feature = "smux")]
pub mod smux;
#[cfg(feature = "cool")]
pub mod xray;
#[cfg(feature = "yamux")]
pub mod yamux;

pub use client::{Client, ClientConfig, ServerConfig, accept_server};
pub use config::{Brutal, InboundConfig, MODULE, OutboundConfig};
pub use ours_api::stream::AsyncStream;
pub use packet::MuxPacketConn;
pub use session::{AnySession, ClientStream, Options, ServerStream};

use std::io;

/// The streams a yamux or h2mux session keeps open at once; the peer's next one is refused.
/// Each is a task on the serving side, and windows alone do not bound how many there are.
#[cfg(any(feature = "yamux", feature = "h2mux"))]
const MAX_STREAMS: usize = 1024;

/// Spawns a task of a session. A server's reads frames anyone may send: a panic there runs
/// `close` and ends the session, not the process. A client's session waits in a pool, which
/// would keep one whose task died: there a panic stays the process's.
#[cfg(any(feature = "smux", feature = "yamux", feature = "h2mux"))]
fn spawn_session(
    client: bool,
    task: impl std::future::Future<Output = ()> + Send + 'static,
    close: impl FnOnce() + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    if client {
        ours_api::task::spawn(task)
    } else {
        ours_api::task::spawn_isolated_or(task, close)
    }
}

#[cfg(any(feature = "smux", feature = "yamux"))]
use tokio::io::{AsyncRead, AsyncReadExt};

/// The `length` bytes of a frame's payload, read into memory nobody zeroes first.
///
/// The stream that consumes a payload often runs on another shard and frees it there, so the
/// reader's thread cache rarely has a block of that size; jemalloc then zeroes a recycled one
/// with `MADV_DONTNEED`, and every frame pays for page faults and TLB shootdowns.
#[cfg(any(feature = "smux", feature = "yamux"))]
pub(crate) async fn read_payload<R: AsyncRead + Unpin>(
    reader: &mut R,
    length: usize,
) -> io::Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(length);
    let mut frame = reader.take(length as u64);
    while payload.len() < length {
        if frame.read_buf(&mut payload).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(payload)
}

/// What a multiplexer's streams are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Smux,
    Yamux,
    H2Mux,
}

impl Protocol {
    /// The byte sing-mux names the protocol with in its request.
    pub fn id(self) -> u8 {
        match self {
            Protocol::Smux => ours_wire::sing_mux::PROTOCOL_SMUX,
            Protocol::Yamux => ours_wire::sing_mux::PROTOCOL_YAMUX,
            Protocol::H2Mux => ours_wire::sing_mux::PROTOCOL_H2MUX,
        }
    }

    /// The protocol a configuration names, and the one `h2mux` stands for when it names none.
    pub fn parse(name: &str) -> io::Result<Protocol> {
        match name {
            "" | "h2mux" if cfg!(feature = "h2mux") => Ok(Protocol::H2Mux),
            "smux" if cfg!(feature = "smux") => Ok(Protocol::Smux),
            "yamux" if cfg!(feature = "yamux") => Ok(Protocol::Yamux),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown multiplex protocol: {other}"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn payload_is_read_whole_into_its_own_size() {
        let (mut near, mut far) = tokio::io::duplex(3);
        let writer = ours_api::task::spawn(async move {
            tokio::io::AsyncWriteExt::write_all(&mut far, b"abcdefgh")
                .await
                .unwrap();
        });
        let payload = read_payload(&mut near, 7).await.unwrap();
        assert_eq!(payload, b"abcdefg");
        assert_eq!(
            payload.capacity(),
            7,
            "a full payload must not grow its buffer"
        );
        writer.await.unwrap();
        let mut rest = [0u8; 1];
        near.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"h", "the next frame's bytes stay in the connection");
    }

    #[tokio::test]
    async fn a_short_payload_is_an_unexpected_eof() {
        let mut reader: &[u8] = b"abc";
        let error = read_payload(&mut reader, 4).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}

#[cfg(test)]
mod session_failure_tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{duplex, join};
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn mux_sessions_close_on_write_failure_while_the_reader_is_idle() {
        let (reader, _read_peer) = duplex(64);
        let (writer, write_peer) = duplex(64);
        drop(write_peer);
        let smux = smux::Session::client(join(reader, writer), smux::Config::default()).unwrap();
        assert!(smux.open().await.is_err());
        assert!(smux.is_closed());
        assert!(
            timeout(Duration::from_secs(1), smux.accept())
                .await
                .unwrap()
                .is_err()
        );

        let (reader, _read_peer) = duplex(64);
        let (writer, write_peer) = duplex(64);
        drop(write_peer);
        let yamux = yamux::Session::client(join(reader, writer), yamux::Config::default()).unwrap();
        assert!(yamux.open().await.is_err());
        assert!(yamux.is_closed());
        assert!(
            timeout(Duration::from_secs(1), yamux.accept())
                .await
                .unwrap()
                .is_err()
        );
    }

    /// Reads as a peer's frame that a parser panics on: telling first whether the task reading
    /// was isolated.
    struct Panics(Arc<std::sync::Mutex<Option<bool>>>);

    impl tokio::io::AsyncRead for Panics {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            *self.0.lock().unwrap() = Some(ours_api::panic::isolated());
            panic!("a frame the parser did not expect");
        }
    }

    /// A panic in the session of a server is the connection's, and closes the session.
    #[tokio::test(start_paused = true)]
    async fn a_panic_reading_a_server_session_closes_it_alone() {
        let isolated = Arc::new(std::sync::Mutex::new(None));
        let (writer, _peer) = duplex(64);
        let conn = join(Panics(Arc::clone(&isolated)), writer);
        let smux = smux::Session::server(conn, smux::Config::default()).unwrap();
        timeout(Duration::from_secs(1), async {
            while !smux.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("smux: the session closes");
        assert_eq!(*isolated.lock().unwrap(), Some(true), "smux");

        let isolated = Arc::new(std::sync::Mutex::new(None));
        let (writer, _peer) = duplex(64);
        let conn = join(Panics(Arc::clone(&isolated)), writer);
        let yamux = yamux::Session::server(conn, yamux::Config::default()).unwrap();
        timeout(Duration::from_secs(1), async {
            while !yamux.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("yamux: the session closes");
        assert_eq!(*isolated.lock().unwrap(), Some(true), "yamux");

        let isolated = Arc::new(std::sync::Mutex::new(None));
        let (writer, _peer) = duplex(64);
        let h2mux = h2mux::Session::server(join(Panics(Arc::clone(&isolated)), writer));
        timeout(Duration::from_secs(1), async {
            while !h2mux.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("h2mux: the session closes");
        assert_eq!(*isolated.lock().unwrap(), Some(true), "h2mux");
    }
}
