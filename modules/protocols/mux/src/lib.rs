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
pub mod cool;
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
        let writer = tokio::spawn(async move {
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
}
