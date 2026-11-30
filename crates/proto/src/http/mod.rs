//! The HTTP proxy server: the `http` inbound, and the HTTP side of the `mixed` inbound, which
//! puts it together with the SOCKS server on the same port.
//!
//! The inbound is an HTTP/1.x proxy for `CONNECT` tunnels, with Basic authentication and optional
//! TLS (`protocol/http` and `protocol/mixed` in sing-box 1.14.4). The mixed inbound decides
//! between SOCKS and HTTP on the first byte, as `protocol/mixed/inbound.go` does; because `4` and
//! `5` cannot start an HTTP method token, that decision is exact rather than a race with the
//! HTTP parser.
//!
//! A forward proxy request (an absolute URI with a method other than `CONNECT`) is served as the
//! reference's `serveForward` serves one: the request is rewritten for the origin server, routed
//! through the dispatcher, and the response is streamed back, with keep-alive across requests.
//!
//! The HTTP outbound of the `http` module shares the header, authentication and tunnel parts.

pub mod auth;
mod base64;
mod destination;
pub mod forward;
pub mod head;
mod inbound;
pub mod options;
mod response;
mod server;
pub mod tunnel;
pub mod wire;

pub use auth::{Authenticator, basic, parse_basic};
pub use destination::{Authority, connect_destination, forward_destination};
pub use forward::{Framing, Replay, request_framing};
pub use head::{HeadError, MAX_HEADER_BYTES, Read, Request};
pub use inbound::{HttpInbound, build, build_mixed, enabled};
pub use response::REALM;
pub use server::{Kind, SOCKS4_VERSION, SOCKS5_VERSION, Server, Socks, TYPE_HTTP, TYPE_MIXED};
pub use tunnel::Buffered;
