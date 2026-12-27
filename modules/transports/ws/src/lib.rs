//! The WebSocket transport (`ws`), RFC 6455 over a connection the caller dialled.
//!
//! This is `transport/v2raywebsocket` ported to [`ours_transport_api`]: the same handshake, the same
//! early-data placement, the same framing behaviour. Only binary frames carry the protocol's
//! bytes and no extension is negotiated, so permessage-deflate is never spoken, as in sing-box.
//!
//! # Client
//!
//! [`Client`] sends `GET <path>` with `Host` from a configured `Host` header else the server
//! [`Request::server`] names, `Upgrade: websocket`, `Connection: Upgrade`,
//! `Sec-WebSocket-Version: 13` and a random `Sec-WebSocket-Key`, then reads the `101` and
//! checks `Sec-WebSocket-Accept` (RFC 6455 section 1.3's computation). Configured headers follow
//! the required ones.
//!
//! With `max_early_data`, the first that many bytes of [`Request::early`], base64url without
//! padding, go into the request path or into `early_data_header_name` when one is configured;
//! what is left follows as binary frames after the `101`, split exactly as `writeRequest` in
//! `transport/v2raywebsocket/conn.go` splits them. The handshake is bounded by
//! [`Setup::handshake_timeout`].
//!
//! # Server
//!
//! [`Server`] reads the request, refuses anything but `GET` on this transport's path (a prefix
//! when early data can ride in it, exact otherwise, as `ServeHTTP` checks), answers `101` with
//! `Sec-WebSocket-Accept`, and returns a stream whose first bytes are the decoded early data.
//! `Host` is not checked, matching sing-box: dialling an IP with a domain `Host` is the usual
//! pattern, and a check would reject it. Configured headers are not applied to the answer for
//! the same reason — `server.go` builds an upgrader from them and never uses it.
//!
//! Both sides answer a ping with a pong, honour a close frame, and never fragment what they
//! write.

#![forbid(unsafe_code)]

mod conn;
mod frame;
mod handshake;
pub mod options;

use std::io;

use base64::Engine;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};
use ours_api::stream::Splice;
use ours_api::{BoxFuture, Stream};
use ours_proto::http1;
use ours_transport_api::{ClientTransport, Connection, Request, ServerTransport, Setup};
use tokio::io::AsyncWriteExt;

pub use conn::{Conn, MAX_FRAME};
pub use frame::{CloseBody, OP_BINARY, OP_CLOSE, OP_CONTINUATION, OP_PING, OP_PONG, OP_TEXT, Side};
pub use handshake::{accept_key, server_response};
pub use options::{Config, Options};

/// The base64url alphabet without padding: what sing-box's `base64.RawURLEncoding` writes and
/// reads for early data. Trailing bits are accepted on decode, as Go's decoder accepts them.
pub fn early_data_engine() -> GeneralPurpose {
    GeneralPurpose::new(
        &alphabet::URL_SAFE,
        NO_PAD.with_decode_allow_trailing_bits(true),
    )
}

/// A path longer than this cannot be escaped into a request target without giving a peer room to
/// fill a buffer with one line. Not a reference limit; it only refuses absurd configurations.
const MAX_TARGET: usize = 8 * 1024;

/// The client half of the `ws` transport.
pub struct Client {
    options: Options,
    setup: Setup,
}

impl Client {
    pub fn new(options: Options, setup: Setup) -> Client {
        Client { options, setup }
    }

    /// The first payload split into what rides in the handshake and what follows it. With
    /// `early_data_header_name` the handshake part goes in that header; otherwise it is appended
    /// to the request path, as much of it as [`MAX_TARGET`] leaves room for in base64.
    fn split_early<'e>(&self, early: &'e [u8]) -> (&'e [u8], &'e [u8]) {
        let mut limit = self.options.max_early_data as usize;
        if self.options.early_data_header_name.is_empty() {
            let path = http1::escape_path(&self.options.path).len();
            limit = limit.min(MAX_TARGET.saturating_sub(path) / 4 * 3);
        }
        if early.len() > limit {
            early.split_at(limit)
        } else {
            (early, &[])
        }
    }

    /// The request target: the path with the early data appended, percent-escaped as Go's URL
    /// writer escapes it.
    fn target(&self, early: &[u8]) -> io::Result<String> {
        let mut path = self.options.path.clone();
        if !early.is_empty() && self.options.early_data_header_name.is_empty() {
            path.push_str(&early_data_engine().encode(early));
        }
        let target = http1::escape_path(&path);
        if target.len() > MAX_TARGET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "websocket path is over 8 KiB",
            ));
        }
        Ok(target)
    }

    /// The headers the client sends: the configured ones with `Host` taken out and the
    /// [`Setup::user_agent`] unless one is configured, then the early-data header when one is
    /// configured and there is data for it.
    fn headers(&self, early: &[u8]) -> Vec<(String, String)> {
        let mut headers = Vec::new();
        for (name, values) in &self.options.headers {
            if name.eq_ignore_ascii_case("host") {
                continue;
            }
            for value in values.iter() {
                headers.push((name.clone(), value.clone()));
            }
        }
        if !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        {
            let at = headers
                .partition_point(|(name, _)| name.to_ascii_lowercase().as_str() < "user-agent");
            headers.insert(at, ("User-Agent".into(), self.setup.user_agent().into()));
        }
        if !early.is_empty() && !self.options.early_data_header_name.is_empty() {
            headers.push((
                self.options.early_data_header_name.clone(),
                early_data_engine().encode(early),
            ));
        }
        headers
    }
}

fn timed_out(timeout: std::time::Duration) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("websocket handshake did not finish in {timeout:?}"),
    )
}

impl ClientTransport for Client {
    fn kind(&self) -> &'static str {
        "ws"
    }

    fn alpn(&self) -> &'static [&'static str] {
        &["http/1.1"]
    }

    fn connect<'a>(
        &'a self,
        stream: Stream,
        request: Request,
    ) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            let timeout = self.setup.handshake_timeout;
            match tokio::time::timeout(timeout, self.handshake(stream, request)).await {
                Ok(result) => result,
                Err(_) => Err(timed_out(timeout)),
            }
        })
    }
}

impl Client {
    async fn handshake(&self, mut stream: Stream, request: Request) -> io::Result<Connection> {
        let (early_handshake, early_frames) = self.split_early(&request.early);
        let host = options::host_for(&request.server, &self.options.headers);
        let target = self.target(early_handshake)?;
        let headers = self.headers(early_handshake);
        let key = handshake::generate_key();
        let bytes = handshake::client_request(&host, &target, &key, &headers)?;

        stream.write_all(&bytes).await?;
        stream.flush().await?;
        let (head, stream) = http1::read_head(stream).await?;
        handshake::check_response(&head, &key, &[])?;

        let mut conn = Conn::new(stream, Vec::new(), Side::Client);
        if !early_frames.is_empty() {
            conn.write_all(early_frames).await?;
        }
        conn.flush().await?;
        Ok(Connection::new(Stream::Spliced(Box::new(conn))))
    }
}

/// The server half of the `ws` transport.
pub struct Server {
    options: Options,
    setup: Setup,
}

impl Server {
    pub fn new(options: Options, setup: Setup) -> Server {
        Server { options, setup }
    }

    /// The early data a request carries, or the refusal to answer it with. `head` is the parsed
    /// request, `path` its path without the query.
    fn early_data(
        &self,
        head: &http1::Head,
        path: &str,
        raw_path: &str,
    ) -> Result<Vec<u8>, (u16, String)> {
        let engine = early_data_engine();
        // Go's server compares `URL.Path`, which is the target's path unescaped.
        let exact = http1::path(path).is_ok_and(|unescaped| unescaped == self.options.path());
        if !self.options.early_data_header_name.is_empty() {
            if !exact {
                return Err((404, format!("bad path: {path}")));
            }
            return match head.get(&self.options.early_data_header_name) {
                "" => Ok(Vec::new()),
                value => engine
                    .decode(value)
                    .map_err(|error| (400, format!("decode early data: {error}"))),
            };
        }
        if self.options.max_early_data == 0 {
            return if exact {
                Ok(Vec::new())
            } else {
                Err((404, format!("bad path: {path}")))
            };
        }
        // `ServeHTTP` compares the request URI, which carries the query, against the path, so a
        // query makes the prefix check see the early data as starting with `?` and fail. Only
        // the path is compared here; the query is not part of this transport. The prefix is the
        // path as a client escapes it, where sing-box takes it as written and so refuses a path
        // that needs escaping.
        let Some(rest) = raw_path.strip_prefix(http1::escape_path(self.options.path()).as_str())
        else {
            return Err((404, format!("bad path: {path}")));
        };
        if rest.is_empty() {
            return Ok(Vec::new());
        }
        engine
            .decode(rest)
            .map_err(|error| (400, format!("decode early data: {error}")))
    }
}

impl ServerTransport for Server {
    fn kind(&self) -> &'static str {
        "ws"
    }

    fn accept<'a>(
        &'a self,
        stream: Stream,
        peer: std::net::SocketAddr,
    ) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async move {
            let timeout = self.setup.handshake_timeout;
            match tokio::time::timeout(timeout, self.handshake(stream, peer)).await {
                Ok(result) => result,
                Err(_) => Err(timed_out(timeout)),
            }
        })
    }
}

impl Server {
    async fn handshake(
        &self,
        stream: Stream,
        peer: std::net::SocketAddr,
    ) -> io::Result<Connection> {
        let mut early = Vec::new();
        let (request, mut stream) = http1::serve(stream, &self.setup.clock(), |request| {
            let target = request.first.split(' ').nth(1).unwrap_or("");
            let (path, raw_path) = split_target(http1::origin(target));
            early = self
                .early_data(request, path, raw_path)
                .map_err(|(status, why)| http1::Refusal::Status(status, Vec::new(), why))?;
            match handshake::refusal(request, request.first.ends_with("HTTP/1.0")) {
                Some((answer, why)) => Err(http1::Refusal::Hijacked(answer, why)),
                None => Ok(()),
            }
        })
        .await?;
        let key = request.get("Sec-WebSocket-Key");
        stream.write_all(&handshake::server_response(key)).await?;
        stream.flush().await?;

        let remote = ours_transport_api::forwarded_source(
            request
                .headers
                .get_all("x-forwarded-for")
                .iter()
                .map(http1::text),
            peer,
            &self.options.trusted_proxies,
        );
        let mut conn = Conn::new(stream, Vec::new(), Side::Server);
        conn.put_back(early);
        Ok(Connection::with_remote(
            Stream::Spliced(Box::new(conn)),
            remote,
        ))
    }
}

/// Splits a request target into its path and the path plus query, both as sent.
fn split_target(target: &str) -> (&str, &str) {
    match target.split_once('?') {
        Some((path, _)) => (path, target),
        None => (target, target),
    }
}

const KIND: ours_transport_api::Kind<Config> = ours_transport_api::Kind {
    name: "ws",
    gives: ours_transport_api::Caps::STREAM,
    client: |o, s| Ok(std::sync::Arc::new(options::client(o, s)?)),
    server: |o, s| Ok(std::sync::Arc::new(options::server(o, s)?)),
};

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "transport-ws",
    requires: &["transport"],
    provides: &[
        ours_api::Provide::Block {
            block: "transport",
            key: "ws",
            decode: |node| ours_transport_api::variant::decode(node, &KIND),
        },
        ours_api::Provide::Schema {
            name: "transport.ws",
            schema: |_| {
                ours_config::schema::block(
                    ours_config::schema::fields_of::<crate::options::Config>(&[]),
                )
            },
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_split_before_the_query() {
        assert_eq!(split_target("/ws?ed=abc"), ("/ws", "/ws?ed=abc"));
        assert_eq!(split_target("/ws"), ("/ws", "/ws"));
    }

    #[test]
    fn the_engine_is_unpadded_url_safe_and_forgiving() {
        let engine = early_data_engine();
        assert_eq!(engine.encode([0xfb, 0xff]), "-_8");
        assert_eq!(engine.decode("-_8").unwrap(), [0xfb, 0xff]);
        // Go's RawURLEncoding accepts nonzero trailing bits.
        assert_eq!(engine.decode("-_9").unwrap(), [0xfb, 0xff]);
        assert!(
            engine.decode("ab==").is_err(),
            "padding is not part of the raw encoding"
        );
    }
}
