//! Transports protocols run over.
//!
//! A transport is the layer under a protocol such as VLESS, VMess or Trojan: it turns one
//! connection into the byte stream the protocol speaks, hiding WebSocket frames, an HTTP
//! upgrade, an HTTP request and response, or a gRPC message sequence. The protocol writes and
//! reads bytes and knows none of it.
//!
//! # The interface
//!
//! [`ClientTransport::connect`] is handed a connection the caller already dialled and does the
//! client half of the transport over it; [`ServerTransport::accept`] is handed a connection the
//! inbound accepted, with its TLS if the inbound runs over one, and does the server half. Both
//! give back the [`Stream`] the protocol runs over, wrapped so that what it reads and writes is
//! its own bytes and not the transport's.
//!
//! Protocols open a logical stream through [`connect_client`]. It coordinates session reuse,
//! the first connection and redialing. Transports that manage their own connections use the
//! outbound's [`Connector`], so its TLS, detour and interface settings still apply.
//! Protocol datagrams belong to the protocol (VLESS XUDP, VMess) or to mux.
//!
//! What the caller tells a transport about those connections is fixed when the transport is
//! built ([`Setup`]); what it says about one connection comes with it ([`Request`]).
//!
//! ## Handshake and ownership
//!
//! A transport owns the connection it is handed. On every failure it closes the connection and
//! anything it spawned for it (a handshake task, an HTTP/2 driver) before returning `Err`: the
//! caller has no handle left, and an `Err` that leaves the fd open leaks it.
//!
//! Every handshake is bounded by [`Setup::handshake_timeout`], defaulting to
//! [`HANDSHAKE_TIMEOUT`] (15 s, the reference's `constant.TCPTimeout`). On the client that is
//! one dialled connection. On the server the transport must bound the read of the request
//! itself — a silent peer must not pin the
//! task and the fd. A caller may additionally wrap the future in `tokio::time::timeout`.
//!
//! sing-box bounds most of its handshakes that way, and not all of them: the ws client sets
//! `SetDeadline(now+TCPTimeout)` round the upgrade, the `http` obfs and grpc-lite clients cap
//! their round trip with `handshakeTimeout = TCPTimeout`, and the ws, httpupgrade and `http`
//! servers set `ReadHeaderTimeout: TCPTimeout`. Two do not: the httpupgrade client has no
//! deadline anywhere in its package (only the dialling context's), and the grpc-lite server's
//! `http.Server` sets neither `ReadHeaderTimeout` nor `IdleTimeout`. Ours is bounded on both
//! sides of every transport, so it is stricter than the reference where the reference is
//! unbounded.
//!
//! ## Early data
//!
//! The four transports here make the protocol's first payload part of their own first write,
//! except where their handshake must be answered first: the WebSocket upgrade request, the body
//! of an HTTP obfs request, the first gRPC message, and for `httpupgrade` the first bytes after
//! the `101`. When the caller already has that first write it passes it as [`Request::early`];
//! this is our own contract, not a pre-read. The reference does not wait for a payload before
//! dialling: its outbounds return the first payload opportunistically, and it kicks a lazy
//! handshake with a 300 ms write deadline (`constant.ReadPayloadTimeout`), which is not a
//! configuration option. A transport that can carry the payload in the handshake does; one that
//! cannot — or that must read the server's answer first, as `httpupgrade` does — writes it as
//! the first bytes of the stream. Either way the caller does not learn which, and the bytes
//! arrive in order.
//!
//! On the server side, bytes the client carried in its handshake come back from the start of
//! the stream [`ServerTransport::accept`] returns, before anything else the client sent.
//!
//! ## What the transport reports
//!
//! A connection can tell the protocol something its bytes do not: [`Connection::remote`], the
//! address at the other end as the transport learned it. On the server side that is the client,
//! which an inbound records as the connection's source; an HTTP transport takes it from
//! `X-Forwarded-For` when a trusted proxy in front sent one, through
//! [`forwarded_source`] (with sing-box's unmapping of IPv4-mapped IPv6). A transport also
//! says whether one of its connections carries several protocol streams
//! ([`ClientTransport::multiplex`]) and which ALPN it speaks ([`ClientTransport::alpn`]).
//!
//! # How a protocol uses it
//!
//! Outbound (VLESS, VMess, Trojan): dial the server through the outbound's dialer,
//! put TLS under the connection if the options enable it, then
//!
//! ```text
//! let request = Request::new(server).with_early(protocol_header_and_first_data);
//! let Connection { stream, .. } = transport.connect(stream, request).await?;
//! let stream = VlessStream::client(stream, ...);
//! ```
//!
//! The protocol's own early write (`Conn::write_request`/`DialEarlyConn` in sing-box) becomes
//! [`Request::early`]; the protocol does not write a header itself first. A transport built
//! without one, such as a bare `direct` connection, uses [`Identity`], which writes `early`
//! unchanged, so the protocol has one code path.
//!
//! Inbound: accept the connection, complete TLS, then
//!
//! ```text
//! let Connection { stream, remote, .. } = transport.accept(stream, peer).await?;
//! let metadata = Metadata::new(..., source, ...);  // `remote` overrides `peer`
//! ```
//!
//! and read the protocol's request from `stream`; early data the client sent is already at its
//! front. A transport built for an inbound contributes [`ServerTransport::alpn`] to the TLS
//! options before the handshake (servers offering several transports on one port are not covered
//! here; sing-box picks by ALPN and path inside one HTTP server).
//!
//! On both sides the caller offers [`ClientTransport::alpn`] / [`ServerTransport::alpn`] in the
//! TLS options before the handshake, so that a TLS connection negotiates what the transport
//! speaks. The sets differ per side, as in sing-box v1.14.4: `ws` client `http/1.1`, server none;
//! `httpupgrade` `http/1.1` on both; `http` obfs client `h2` only, server `h2` and `http/1.1`;
//! `grpc` `h2` on both.
//!
//! `http` and `grpc` multiplex their transport (HTTP/2), so mux must not wrap them, and a URL
//! test warms a session first: [`ClientTransport::multiplex`] is what tells it.
//!
//! # Transports that implement this
//!
//! Each transport module owns the options of its kind and decodes them from the `transport`
//! block of the native configuration ([`variant::decode`]); a transport is built from them and a
//! [`Setup`] for one outbound or inbound, and stores neither the server address (it comes with
//! each [`Request`]) nor TLS (the caller has it).
//!
//! ## `ws` — `ours_mod_transport_ws::options::Config`
//!
//! WebSocket over HTTP/1.1 (`transport/v2raywebsocket`), implemented by `ours-mod-transport-ws`.
//!
//! Client: sends `GET` to `path` with `Connection: Upgrade`, `Upgrade: websocket`, a
//! `Sec-WebSocket-Key` and `Sec-WebSocket-Version: 13`; `Host` from a configured `Host` header
//! else the server; `User-Agent: Go-http-client/1.1` unless configured otherwise. With
//! `max_early_data` the first payload's first that many bytes, base64url without padding, go
//! into the request path, or into the header `early_data_header_name` when that is set, and the
//! rest follows as frames. Only binary frames are sent and accepted; the client masks them, the
//! server does not; control frames are answered (pong to ping, close answered and honoured on
//! close); nothing is fragmented by the writer. ALPN: `http/1.1`.
//!
//! Server: checks the path (a prefix when early data rides in it, exact otherwise) and replies
//! `101`, decodes the early data and returns it first, then unmasks and reassembles frames.
//! The path check applies as `ServeHTTP` does it: exact when no early data can ride in the path
//! (`max_early_data` zero or an `early_data_header_name` set), a prefix otherwise. sing-box does
//! not compare `Host` on the ws server, and does not apply the configured `headers` there: the
//! `upgrader` it builds from them is never used. A `Host` check would reject the usual pattern
//! of dialling an IP with a domain `Host`, so this transport does not check it either.
//! permessage-deflate is not negotiated, as in sing-box. ALPN: none — the ws server offers
//! nothing, as `v2raywebsocket/server.go` sets no `NextProtos`.
//!
//! Client and server framing is the two crates' business; this crate only fixes the shape, the
//! options read above, and the early-data rule. `max_early_data` is the client's limit; the
//! server decodes whatever the request carries.
//!
//! ## `httpupgrade` — `ours_mod_transport_httpupgrade::Config`
//!
//! An upgrade request whose only job is to be an upgrade request (`transport/v2rayhttpupgrade`),
//! implemented by `ours-mod-transport-httpupgrade`.
//!
//! Client: `GET path` with `Connection: Upgrade` and `Upgrade: websocket` and, unlike a real
//! WebSocket request, no `Sec-WebSocket-Key`; `Host` from `host` else the TLS `server_name`
//! without port else the server; `User-Agent` after `Host`: the configured one, else the browser's
//! whose hello uTLS sends, else `Go-http-client/1.1`. It expects `101` with both upgrade headers and nothing else
//! before the tunnel. The request carries no body, and sing-box's client sends nothing after it
//! until the `101`, so [`Request::early`] is written once the upgrade is answered: a server
//! reading the request through a buffered reader would take it earlier, but Xray's server does
//! not require that and sing-box's own client does not send it early. ALPN: `http/1.1`.
//!
//! Server: requires `GET`, the exact path, `host` equality when configured, both upgrade
//! headers, and the absence of `Sec-WebSocket-Key`; answers `101` with them and tunnels.
//!
//! After the handshake the transport is transparent in both directions, so a stream it returns
//! may be a [`Stream::Spliced`] whose sides splice once the handshake is done, as sing-box's
//! `ReaderReplaceable`/`WriterReplaceable` allow.
//!
//! ## `http` (obfs) — `ours_proto::h2::Config`
//!
//! HTTP/1.1 or HTTP/2 camouflage (`transport/v2rayhttp`), implemented by `ours-mod-transport-http`.
//!
//! HTTP/1.1 (`Setup::tls` false): the first payload is the body of a `PUT` (the default
//! `method`; `GET` and `POST` are accepted too) to `path`, with one of `host` picked at random
//! when several are configured, and `Cache-Control: no-store` in the response; after the `200`
//! the connection is a tunnel. `Host` defaults differ by version, as in `v2rayhttp/client.go`:
//! HTTP/1.1 sends the server address (bracketed when IPv6), HTTP/2 sends the literal
//! `www.example.com` (v2fly's choice), and either uses `host` when configured. HTTP/2
//! (`Setup::tls` true): one `POST` per protocol stream with the payload as its body,
//! `idle_timeout` and `ping_timeout` for the connection.
//!
//! Server: checks the host against the configured list when one is configured, the path as a
//! prefix, and the method only when `method` is configured (empty means any), then hijacks after
//! `200` on HTTP/1.1 or wraps the request body and writer on HTTP/2. A request whose
//! `Content-Length` exceeds `buf.MaxPooledBufferSize` (73728) is refused with `413` before the
//! body is buffered. ALPN: client `h2`; server `h2` and `http/1.1`.
//!
//! The HTTP/2 side multiplexes, so [`ClientTransport::multiplex`] is true there: mux over it
//! would nest one multiplexer in another, and a URL test should warm a session instead of
//! counting two dials. HTTP/2 itself comes from `ours-http`; nothing here does HTTP. The
//! `Stream` a transport returns owns the session or driver it depends on, so a stream that
//! outlives `connect` keeps the h2 connection alive (see [`Connection`]).
//!
//! ## `grpc` — `ours_mod_transport_grpc::Config`
//!
//! gRPC's framing without gRPC's services (`transport/v2raygrpclite`), implemented by
//! `ours-mod-transport-grpc`.
//!
//! One HTTP/2 `POST /{service_name}/Tun` per protocol connection, with `Content-Type:
//! application/grpc`, `User-Agent: grpc-go/1.48.0` and `TE: trailers`; TLS or not, it is h2
//! (plaintext is h2 with prior knowledge). Every write is one gRPC message: the 5-byte header
//! (`0x00` and the big-endian length of what follows), then the protobuf field marker `0x0A`,
//! the message length as a varint, then the payload. Reads mirror `GunConn.read` in
//! `transport/v2raygrpclite/conn.go`: discard 6 bytes (the 5-byte header and the `0x0A` field
//! marker), take the message length as a varint, then serve the message in chunks out of the
//! caller's buffer — the reader keeps the remaining `readRemaining` and never allocates or
//! pre-sizes from the declared length, which the peer controls. A declared length above
//! [`GRPC_MAX_MESSAGE_LEN`] is an error; that cap is our own, not the reference's — its reader
//! accepts any length. The first payload is the
//! first message.
//!
//! Server: takes `POST` of `application/grpc` to the exact path or to its `TunMulti` (Xray's
//! `multiMode`, whose messages carry several fields), answers `200` with `application/grpc`,
//! tunnels the body and writer, and ends with `grpc-status: 0` in trailers. Other requests get
//! grpc-go's answers: `415`, `405`, or `grpc-status: 12` for an unknown service or method. Both
//! sides take gzip-compressed messages when the peer's `grpc-encoding` says so, and the client
//! fails on a `grpc-status` other than `0`. Protobuf services are not implemented; the options'
//! `permit_without_stream` and `ping_timeout` are keepalive parameters of h2.
//! [`ClientTransport::multiplex`] is true.
//!
//! ## `quic` — not here
//!
//! `quic` has no dialled connection to wrap: its streams come out of a QUIC connection the
//! transport owns, and V2Ray's QUIC transport is not implemented. XHTTP over HTTP/3 is the one
//! transport over QUIC: its client dials through [`Setup::connector`]
//! ([`ClientTransport::dials`]), its server takes the inbound's QUIC connections
//! ([`ServerTransport::quic`]).
//!
//! # What this crate deliberately does not depend on
//!
//! `h2`, `http` and the transport crates: a transport crate takes `ours-http` when it needs
//! HTTP/2, so this interface stays small enough for every protocol to depend on.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use ours_api::{BoxFuture, Destination, Stream};
use ours_codec::types::Prefixable;

/// The reference's `constant.TCPTimeout`: every handshake it starts is bounded by it.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// The largest gRPC-lite message a read accepts; a peer-declared length above it is an error.
///
/// This cap is ours, not the reference's: `GunConn.read` accepts any uvarint length. It is
/// here so one absurd frame cannot occupy a stream indefinitely; enforcing it rejects frames
/// sing-box would carry.
/// Reads are chunked into the caller's buffer, so the cap is not what keeps memory bounded;
/// 16 MiB is far above any protocol's first payload.
pub const GRPC_MAX_MESSAGE_LEN: u64 = 16 * 1024 * 1024;

/// What the caller fixes about the connections one transport is handed, when it is built for
/// one outbound or one inbound. Every transport constructor takes it after the options of its
/// own type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setup {
    /// Whether the caller puts TLS under every connection of this transport. An HTTP transport
    /// chooses its version by it, as sing-box does: obfs is HTTP/2 under TLS and HTTP/1.1
    /// without.
    pub tls: bool,
    /// Whether that TLS is REALITY: XHTTP's `auto` mode picks by it, as Xray does.
    pub reality: bool,
    /// `server_name` as configured, empty when the caller names no server and the address
    /// does. A transport that speaks HTTP takes its default `Host` from it before the address.
    pub server_name: String,
    /// How long a transport may spend on its own handshake over one connection, counted from
    /// the moment it is handed the connection. A peer that goes silent must not pin the task
    /// and the fd, so every handshake — client or server — is bounded by it, where sing-box
    /// bounds the handshakes it does bound with `TCPTimeout`. Defaults to
    /// [`HANDSHAKE_TIMEOUT`].
    pub handshake_timeout: Duration,
    /// The ALPN that TLS is configured with, empty when it names none: XHTTP picks HTTP/3 by
    /// it, as Xray does.
    pub alpn: Vec<String>,
    /// How a client transport reaches servers on its own, when its outbound gives it the means.
    pub connector: Option<Connectors>,
    /// The `User-Agent` of the browser whose hello the TLS under the transport sends, if it
    /// sends one: a client that speaks HTTP over it then says it is that browser.
    pub browser: Option<&'static str>,
    /// The clock of the instance, which dates what a server transport answers; the system's
    /// when `None`.
    pub clock: Option<ours_clock::Clock>,
}

impl Default for Setup {
    fn default() -> Setup {
        Setup {
            tls: false,
            reality: false,
            server_name: String::new(),
            handshake_timeout: HANDSHAKE_TIMEOUT,
            alpn: Vec::new(),
            connector: None,
            browser: None,
            clock: None,
        }
    }
}

impl Setup {
    /// The `User-Agent` a client sends when its options name none: the browser's whose hello TLS
    /// sends, else Go's, as sing-box's clients send.
    pub fn user_agent(&self) -> &'static str {
        self.browser.unwrap_or("Go-http-client/1.1")
    }

    pub fn clock(&self) -> ours_clock::Clock {
        self.clock.clone().unwrap_or_default()
    }
}

/// A server a transport reaches besides the one its outbound names, and the TLS it is reached
/// under.
#[derive(Clone, Debug, PartialEq)]
pub struct Leg {
    pub server: Destination,
    pub tls: Option<ours_tls_options::OutboundTLSOptions>,
}

/// What a client transport dials with when it makes connections of its own: XHTTP's download
/// from another server, and HTTP/3. Each call takes `leg`, or the outbound's own server and TLS
/// when it is `None`; the TLS offers `alpn` unless its options name an ALPN.
pub trait Connector: Send + Sync {
    /// Streams as the outbound dials them, under the leg's TLS.
    fn stream(&self, leg: Option<&Leg>, alpn: &'static [&'static str]) -> Result<Dial, String>;

    /// QUIC connections over the outbound's dialer.
    fn quic(&self, _leg: Option<&Leg>, _alpn: &'static [&'static str]) -> Result<QuicDial, String> {
        Err("this outbound does not dial QUIC".into())
    }
}

/// A shared [`Connector`]; setups compare equal when they share one.
#[derive(Clone)]
pub struct Connectors(pub std::sync::Arc<dyn Connector>);

impl std::fmt::Debug for Connectors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Connectors")
    }
}

impl PartialEq for Connectors {
    fn eq(&self, other: &Connectors) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Connectors {}

/// A QUIC connection a [`Connector`] made, with the endpoint it runs on.
#[cfg(feature = "quic")]
pub struct QuicConnection {
    pub connection: ours_quic::Connection,
    pub endpoint: ours_quic::Endpoint,
}

/// The uninhabited result of a QUIC dial in a build without the QUIC backend.
#[cfg(not(feature = "quic"))]
pub enum QuicConnection {}

pub type QuicDial =
    std::sync::Arc<dyn Fn() -> BoxFuture<'static, io::Result<QuicConnection>> + Send + Sync>;

/// The key the transport over QUIC is a variant of the point `transport` under.
pub const QUIC: &str = "quic";

/// The transport over QUIC, which the module opening the point `transport` adds to it as the
/// variant [`QUIC`]; built without QUIC, it refuses. `L` is the inbound's listen options
/// (`ours_config::options::ListenOptions`), which the contract does not name.
pub struct Quic<L: 'static> {
    /// What dials servers for the outbounds built with `services`, with their QUIC TLS.
    pub dial: fn(services: &ours_api::Services) -> QuicDialer,
    /// A listener for `transport` where the inbound listens, secured with `tls` (refused
    /// without).
    pub listen: QuicListen<L>,
}

/// Builds the listener over QUIC of an inbound: where it listens, its transport, the
/// configuration's services and the TLS options it is secured with.
pub type QuicListen<L> = fn(
    listen: &L,
    transport: std::sync::Arc<dyn ServerTransport>,
    services: &ours_api::Services,
    tls: Option<&ours_tls_options::InboundTLSOptions>,
) -> Result<Box<dyn QuicListener>, String>;

/// Dials a server over QUIC: through the dialer, to the metadata's destination, with TLS from the
/// options for the server name, offering the ALPN protocols.
pub type QuicDialer = std::sync::Arc<
    dyn Fn(
            std::sync::Arc<dyn ours_api::dial::Dialer>,
            ours_api::Metadata,
            &ours_tls_options::OutboundTLSOptions,
            &str,
            &[&str],
        ) -> Result<QuicDial, String>
        + Send
        + Sync,
>;

/// Serves one connection a listener over QUIC accepted, from its peer to the local address.
pub type QuicServe = std::sync::Arc<
    dyn Fn(Connection, SocketAddr, SocketAddr) -> BoxFuture<'static, ()> + Send + Sync,
>;

/// An inbound's listener over QUIC.
pub trait QuicListener: Send + Sync {
    /// Binds the shard's socket and serves what the transport accepts on it.
    fn start(
        &self,
        id: &ours_api::ComponentId,
        shard: &ours_api::ShardInfo,
        sockets: &ours_api::Handover,
        name: std::sync::Arc<str>,
        serve: QuicServe,
    ) -> io::Result<()>;

    /// Closes the endpoints and waits for them.
    fn close(&self) -> BoxFuture<'static, ()>;
}

/// One connection a client transport is asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The server the caller dialled, named as its outbound names it: a domain or an address.
    /// A transport that speaks HTTP addresses its request here unless its options say
    /// otherwise.
    pub server: Destination,
    /// What the protocol would send first, if the caller already has it.
    ///
    /// A transport carries it in its handshake when it can and writes it first when it cannot,
    /// so the caller only has to keep the order: these bytes, then what it writes later.
    pub early: Vec<u8>,
}

impl Request {
    pub fn new(server: Destination) -> Request {
        Request {
            server,
            early: Vec::new(),
        }
    }

    /// Replaces `early` with `early`; a second call replaces the first payload rather than
    /// appending to it, since the protocol has one first write.
    pub fn with_early(mut self, early: Vec<u8>) -> Request {
        self.early = early;
        self
    }
}

/// A connection a transport made: the bytes the protocol runs over and what the transport
/// learned about it that those bytes do not carry.
///
/// The returned `Stream` owns whatever keeps it working after `connect`/`accept` returns: an
/// HTTP/2 session and its driver a `http` or `grpc` stream rides on, a WebSocket decoder, a
/// buffered reader with bytes already read. Use [`Stream::Boxed`] with a wrapper type that holds
/// them; there is no separate guard slot, and a transport must not return a stream that only
/// works while some other task happens to keep the connection alive.
pub struct Connection {
    pub stream: Stream,
    /// The address at the other end, as the transport reports it. On the server side that is
    /// the client, taken from `X-Forwarded-For` when an HTTP request carries one; on the client
    /// side it is `None`, since the caller dialled and knows the server.
    pub remote: Option<SocketAddr>,
    /// The shard the connection was made on: for a stream of a session, where the session's
    /// driver ran then, and where the stream is best served, next to it.
    pub shard: Option<usize>,
    /// Called once the inbound authenticated the client, through
    /// [`ours_runtime::listen::authenticated`] while [`Incoming::serve`] runs the stream.
    pub authenticated: Option<ours_runtime::listen::Authenticated>,
}

impl Connection {
    pub fn new(stream: Stream) -> Connection {
        Connection {
            stream,
            remote: None,
            shard: ours_runtime::balance::here(),
            authenticated: None,
        }
    }

    pub fn with_remote(stream: Stream, remote: SocketAddr) -> Connection {
        Connection {
            stream,
            remote: Some(remote),
            shard: ours_runtime::balance::here(),
            authenticated: None,
        }
    }
}

/// The client half of a transport.
///
/// The implementation turns a connection the caller dialled into the protocol's stream; see
/// the [crate] documentation for what each of `ws`, `httpupgrade`, `http` and `grpc` does.
///
/// A transport that pools connections of its own (HTTP/2 obfs, grpc-lite) cannot get them from
/// here, since it is handed one connection per protocol stream: opening one HTTP/2 connection
/// per protocol stream is correct but loses sing-box's pooling. Such a transport therefore
/// takes the outbound's dialer in its constructor and opens and reuses its HTTP/2
/// sessions through it, instead of opening a connection per stream. The `stream` handed to
/// [`connect`](ClientTransport::connect) is used when the transport has to establish a session;
/// one it does not need, it closes, since it owns it. Pooling does not change this trait's shape
/// for the other transports.
pub type Dial = std::sync::Arc<dyn Fn() -> BoxFuture<'static, io::Result<Stream>> + Send + Sync>;

pub trait ClientTransport: Send + Sync {
    /// Split transports open additional sockets through the outbound's own dialer and TLS.
    fn connect_dial<'a>(
        &'a self,
        stream: Stream,
        request: Request,
        _dial: Dial,
    ) -> BoxFuture<'a, io::Result<Connection>> {
        self.connect(stream, request)
    }

    /// The options' `type` value, `http`, `ws`, `grpc` or `httpupgrade`, for logs and errors.
    fn kind(&self) -> &'static str;

    /// Does the client half of the transport over `stream`, a connection the caller already
    /// dialled to `request.server` and put its TLS under, if it wanted TLS, and returns the
    /// protocol's stream.
    ///
    /// The transport owns `stream` from the moment it is called: on failure it must close the
    /// connection and everything it spawned for it (a handshake task, an HTTP/2 driver) before
    /// returning `Err`. The caller has no handle left to close, so it cannot do it. The
    /// handshake is bounded by [`Setup::handshake_timeout`].
    fn connect<'a>(
        &'a self,
        stream: Stream,
        request: Request,
    ) -> BoxFuture<'a, io::Result<Connection>>;

    /// Opens a stream on an existing session before the caller dials another connection.
    fn reuse<'a>(&'a self, _request: Request) -> BoxFuture<'a, io::Result<Option<Connection>>> {
        Box::pin(async { Ok(None) })
    }

    /// Whether one of these connections carries several protocol streams at once, as HTTP/2
    /// does for `http` with TLS and for `grpc`. mux over such a transport would nest one
    /// multiplexer in another, and a URL test warms a session instead of counting two dials,
    /// as sing-box's `MultiplexEnabled` decides.
    fn multiplex(&self) -> bool {
        false
    }

    /// The ALPN protocols this transport speaks, which the caller offers when it does TLS;
    /// empty when it speaks any or the connection is plaintext.
    fn alpn(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether the transport makes its connections itself, through [`Setup::connector`],
    /// instead of being handed one: XHTTP over HTTP/3.
    fn dials(&self) -> bool {
        false
    }

    /// A connection of a transport that [`dials`](ClientTransport::dials).
    fn connect_own<'a>(&'a self, _request: Request) -> BoxFuture<'a, io::Result<Connection>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the transport is handed its connections",
            ))
        })
    }
}

/// Opens a logical stream, reusing a session before opening any new connection.
pub async fn connect_client(
    transport: &dyn ClientTransport,
    request: Request,
    dial: impl AsyncFnOnce() -> io::Result<Stream>,
    redial: impl FnOnce() -> Dial,
) -> io::Result<Stream> {
    if let Some(connection) = transport.reuse(request.clone()).await? {
        return Ok(connection.stream);
    }
    if transport.dials() {
        return Ok(transport.connect_own(request).await?.stream);
    }
    let stream = dial().await?;
    Ok(transport
        .connect_dial(stream, request, redial())
        .await?
        .stream)
}

/// A connection accepted by the transport's QUIC listener.
#[cfg(feature = "quic")]
pub struct QuicSession(ours_quic::Connection);

#[cfg(feature = "quic")]
impl From<ours_quic::Connection> for QuicSession {
    fn from(connection: ours_quic::Connection) -> Self {
        Self(connection)
    }
}

#[cfg(feature = "quic")]
impl QuicSession {
    /// Gives the HTTP/3 implementation access to QUIC streams.
    pub fn into_connection(self) -> ours_quic::Connection {
        self.0
    }
}

/// The server half of a transport.
///
/// The inbound accepts the connection and, if it runs over TLS, completes the handshake before
/// this: a transport does not listen, hold a listener or do TLS. Doing the transport's own
/// handshake per accepted connection is where this differs from sing-box, whose transports own
/// the listener and an HTTP server; the inbound and its shard own them here. The server-side
/// handshake is bounded the same way, by [`Setup::handshake_timeout`], so a silent peer cannot
/// hold the task and the fd.
pub trait ServerTransport: Send + Sync {
    /// The options' `type` value, `http`, `ws`, `grpc` or `httpupgrade`, for logs and errors.
    fn kind(&self) -> &'static str;

    /// Does the server half of the transport over a connection the inbound accepted from
    /// `peer`, and returns the protocol's stream, with any data the client carried in its
    /// handshake first.
    ///
    /// The transport owns `stream` from the moment it is called. It fails when the peer did not
    /// make a request of this transport (a wrong path, host or method), and on every failure it
    /// closes the connection and anything it spawned for it before returning `Err`: the caller
    /// has no handle left.
    fn accept<'a>(
        &'a self,
        stream: Stream,
        peer: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Connection>>;

    /// Accepts every logical stream carried by one connection. The receiver and each returned
    /// stream keep the session driver alive; dropping all of them cancels the driver.
    fn accept_session<'a>(
        &'a self,
        stream: Stream,
        peer: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Incoming>> {
        Box::pin(async move { Ok(Incoming::single(self.accept(stream, peer).await?)) })
    }

    /// The ALPN protocols this transport speaks, which the inbound merges into its TLS options
    /// before the handshake; empty when it speaks any or the connections are plaintext.
    fn alpn(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether the transport takes QUIC connections instead of TCP ones: XHTTP over HTTP/3.
    fn quic(&self) -> bool {
        false
    }

    /// Accepts every logical stream carried by a QUIC connection the inbound accepted, as
    /// [`accept_session`](ServerTransport::accept_session) does for a TCP one.
    #[cfg(feature = "quic")]
    fn accept_quic<'a>(
        &'a self,
        _connection: QuicSession,
        _peer: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Incoming>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the transport takes TCP connections",
            ))
        })
    }
}

/// The source an HTTP transport reports: `peer`, unless `peer` is a trusted proxy and
/// `forwarded` names the client. `trusted` is the transport's `trusted_proxies`; empty, only a
/// loopback peer — a proxy in front of ours on the same host — is trusted. sing-box's
/// `badhttp.SourceAddress` takes the header from any peer, which lets a client choose the source
/// `source_ip_cidr` rules see.
///
/// `forwarded` is the request's `X-Forwarded-For` header values in order; each may name several
/// addresses separated by commas, each proxy appending the address it got the request from. So
/// the addresses are walked from the right past trusted proxies, and the first one that is not
/// trusted is the client: the leftmost is whatever the client chose to send. An address that
/// does not parse ends the walk at the last one that did, the client being past it. An address
/// is taken as sing-box takes it: surrounding `[...]` as in a bracketed IPv6 literal is
/// stripped, and an IPv4-mapped IPv6 address is unmapped, so a dual-stack peer
/// (`::ffff:a.b.c.d`) reports IPv4 like the address it came from. The port is `peer`'s.
///
/// The unmapping applies to `peer` as well, with or without a forwarded address: sing-box's
/// `SourceAddress` unwraps `request.RemoteAddr` before it ever reaches `ForwardedSource`, and
/// relaying the peer mapped would make IPv4 `source_ip_cidr` rules miss on every direct client.
pub fn forwarded_source<T: AsRef<str>>(
    forwarded: impl IntoIterator<Item = T>,
    peer: SocketAddr,
    trusted: &[Prefixable],
) -> SocketAddr {
    let trusts = |ip: IpAddr| match trusted {
        [] => ip.is_loopback(),
        _ => trusted.iter().any(|prefix| within(&prefix.0, ip)),
    };
    let peer = ours_api::session::unmap(peer);
    if !trusts(peer.ip()) {
        return peer;
    }
    let forwarded: Vec<T> = forwarded.into_iter().collect();
    let hops: Vec<&str> = forwarded
        .iter()
        .flat_map(|value| value.as_ref().split(','))
        .collect();
    let mut source = peer;
    for hop in hops
        .iter()
        .map(|hop| hop.trim())
        .rev()
        .filter(|hop| !hop.is_empty())
    {
        let Ok(ip) = IpAddr::from_str(unwrap_brackets(hop)) else {
            break;
        };
        source = ours_api::session::unmap(SocketAddr::new(ip, peer.port()));
        if !trusts(source.ip()) {
            break;
        }
    }
    source
}

/// Whether `prefix` holds `ip`; an IPv4-mapped prefix holds the IPv4 addresses it maps.
fn within(prefix: &ours_codec::types::IpPrefix, ip: IpAddr) -> bool {
    let Some(mut net) = prefix.addr.to_std() else {
        return false;
    };
    let mut bits = u32::from(prefix.bits);
    if let IpAddr::V6(v6) = net
        && bits >= 96
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        (net, bits) = (IpAddr::V4(v4), bits - 96);
    }
    let (net, ip, len) = match (net, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => (u32::from(net).into(), u32::from(ip).into(), 32),
        (IpAddr::V6(net), IpAddr::V6(ip)) => (u128::from(net), u128::from(ip), 128),
        _ => return false,
    };
    bits == 0 || (net ^ ip) >> (len - bits) == 0
}

/// Strips the brackets an IPv6 literal may wear, as sing-box's `unwrapIPv6Address` does.
fn unwrap_brackets(address: &str) -> &str {
    if address.len() > 2 && address.starts_with('[') && address.ends_with(']') {
        &address[1..address.len() - 1]
    } else {
        address
    }
}

pub mod mock;
pub mod variant;

pub use mock::Identity;
pub use variant::{Caps, Configured, Kind, client, server};

/// Logical streams accepted from one transport connection.
pub struct Incoming {
    pub receiver: tokio::sync::mpsc::Receiver<io::Result<Connection>>,
    pub guard: Option<std::sync::Arc<Driver>>,
}
impl Incoming {
    /// Runs each returned stream on its requested shard, keeping the session alive. A stream has
    /// `timeout` from its arrival for its first request, as a connection has from accept.
    pub async fn serve<F>(
        mut self,
        timeout: std::time::Duration,
        serve: impl Fn(Connection) -> F,
    ) -> io::Result<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        while let Some(connection) = self.receiver.recv().await {
            let mut connection = connection?;
            let authenticated = connection.authenticated.take();
            ours_runtime::balance::spawn_at(
                connection.shard,
                ours_runtime::listen::timed(
                    timeout,
                    ours_runtime::listen::authenticating(authenticated, serve(connection)),
                ),
            );
        }
        Ok(())
    }

    pub fn single(connection: Connection) -> Self {
        let (tx, receiver) = tokio::sync::mpsc::channel(1);
        let _ = tx.try_send(Ok(connection));
        Self {
            receiver,
            guard: None,
        }
    }
}
/// Signals a connection driver to drain pending frames when its last owner is released.
pub struct Driver(Option<tokio::sync::oneshot::Sender<()>>);
impl Driver {
    pub fn channel() -> (std::sync::Arc<Self>, tokio::sync::oneshot::Receiver<()>) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        (std::sync::Arc::new(Self(Some(tx))), rx)
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        if let Some(stop) = self.0.take() {
            let _ = stop.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    fn prefixes(list: &[&str]) -> Vec<Prefixable> {
        let parse = |text: &&str| Prefixable(ours_codec::types::IpPrefix::parse(text).unwrap());
        list.iter().map(parse).collect()
    }

    #[test]
    fn forwarded_source_takes_the_client_past_trusted_hops() {
        let peer = at("127.0.0.1:1234");

        assert_eq!(forwarded_source([""; 0], peer, &[]), peer);
        assert_eq!(
            forwarded_source(["203.0.113.9"], peer, &[]),
            at("203.0.113.9:1234")
        );
        // The leftmost address is the client's own claim; the proxy appended the real one.
        assert_eq!(
            forwarded_source(["6.6.6.6, 203.0.113.9"], peer, &[]),
            at("203.0.113.9:1234")
        );
        assert_eq!(
            forwarded_source(["6.6.6.6", "203.0.113.9"], peer, &[]),
            at("203.0.113.9:1234")
        );
        // Trusted hops in between are passed over; all trusted leaves the leftmost.
        assert_eq!(
            forwarded_source(["203.0.113.9, 127.0.0.2, ::1"], peer, &[]),
            at("203.0.113.9:1234")
        );
        assert_eq!(
            forwarded_source(["127.0.0.2, ::1"], peer, &[]),
            at("127.0.0.2:1234")
        );
        assert_eq!(
            forwarded_source(["2001:db8::1"], peer, &[]),
            at("[2001:db8::1]:1234")
        );
        // Empty list items are skipped.
        assert_eq!(
            forwarded_source(["203.0.113.9, "], peer, &[]),
            at("203.0.113.9:1234")
        );
    }

    #[test]
    fn forwarded_source_stops_at_an_address_that_does_not_parse() {
        let peer = at("127.0.0.1:1234");

        assert_eq!(forwarded_source(["nonsense"], peer, &[]), peer);
        assert_eq!(forwarded_source(["203.0.113.9, nonsense"], peer, &[]), peer);
        assert_eq!(forwarded_source(["203.0.113.9:80"], peer, &[]), peer);
        assert_eq!(
            forwarded_source(["nonsense, 127.0.0.5"], peer, &[]),
            at("127.0.0.5:1234")
        );
        assert_eq!(
            forwarded_source(["nonsense, 203.0.113.9"], peer, &[]),
            at("203.0.113.9:1234")
        );
    }

    #[test]
    fn forwarded_source_unmaps_and_unbrackets_as_the_reference_does() {
        let peer = at("[::1]:1234");

        // `Socksaddr.Unwrap` turns a dual-stack peer's `::ffff:a.b.c.d` back into IPv4.
        assert_eq!(
            forwarded_source(["::ffff:203.0.113.9"], peer, &[]),
            at("203.0.113.9:1234")
        );
        // `unwrapIPv6Address` strips the brackets a literal may wear.
        assert_eq!(
            forwarded_source(["[2001:db8::1]"], peer, &[]),
            at("[2001:db8::1]:1234")
        );
        assert_eq!(forwarded_source(["[nonsense]"], peer, &[]), peer);
        assert_eq!(forwarded_source(["[]"], peer, &[]), peer);
    }

    #[test]
    fn forwarded_source_is_trusted_from_loopback_by_default() {
        let peer = at("192.0.2.1:1234");
        assert_eq!(forwarded_source(["10.0.0.1"], peer, &[]), peer);
        let mapped = at("[::ffff:192.0.2.1]:1234");
        assert_eq!(forwarded_source(["10.0.0.1"], mapped, &[]), peer);
    }

    #[test]
    fn forwarded_source_trusts_the_configured_proxies_only() {
        let cdn = prefixes(&["173.245.48.0/20", "2400:cb00::/32", "198.51.100.7/32"]);
        let take = |forwarded: &str, peer: &str| forwarded_source([forwarded], at(peer), &cdn);

        assert_eq!(
            take("203.0.113.9", "173.245.49.1:443"),
            at("203.0.113.9:443")
        );
        assert_eq!(
            take("203.0.113.9", "[2400:cb00:1::2]:443"),
            at("203.0.113.9:443")
        );
        assert_eq!(
            take("203.0.113.9", "198.51.100.7:443"),
            at("203.0.113.9:443")
        );
        assert_eq!(
            take("203.0.113.9", "[::ffff:173.245.49.1]:443"),
            at("203.0.113.9:443")
        );
        // A peer outside the list is the source whatever it sends, loopback included once a
        // list is set.
        assert_eq!(
            take("203.0.113.9", "173.245.64.1:443"),
            at("173.245.64.1:443")
        );
        assert_eq!(
            take("203.0.113.9", "198.51.100.8:443"),
            at("198.51.100.8:443")
        );
        assert_eq!(take("203.0.113.9", "127.0.0.1:443"), at("127.0.0.1:443"));
        // The client is the first untrusted address from the right, not a spoofed leftmost.
        assert_eq!(
            take("6.6.6.6, 203.0.113.9, 173.245.48.5", "173.245.49.1:443"),
            at("203.0.113.9:443")
        );
        assert_eq!(
            take("2001:db8::9, 2400:cb00::1", "173.245.49.1:443"),
            at("[2001:db8::9]:443")
        );

        let mapped = prefixes(&["::ffff:10.0.0.0/104", "0.0.0.0/0"]);
        assert!(within(&mapped[0].0, "10.1.2.3".parse().unwrap()));
        assert!(!within(&mapped[0].0, "11.1.2.3".parse().unwrap()));
        assert!(within(&mapped[1].0, "11.1.2.3".parse().unwrap()));
        assert!(!within(&mapped[1].0, "::1".parse().unwrap()));
    }

    #[test]
    fn forwarded_source_unmaps_the_peer_too() {
        // The common direct-client path: a dual-stack inbound accepts `::ffff:a.b.c.d` and the
        // request carries no `X-Forwarded-For`. `badhttp.SourceAddress` unwraps `RemoteAddr`
        // before the forwarded lookup, so the reported source is IPv4, not IPv6-mapped.
        let peer = at("[::ffff:127.0.0.1]:1234");

        assert_eq!(forwarded_source([""; 0], peer, &[]), at("127.0.0.1:1234"));
        assert_eq!(
            forwarded_source(["nonsense"], peer, &[]),
            at("127.0.0.1:1234")
        );
        assert_eq!(
            forwarded_source(["203.0.113.9"], peer, &[]),
            at("203.0.113.9:1234")
        );
    }
}
