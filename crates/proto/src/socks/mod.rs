//! The SOCKS4, SOCKS4a and SOCKS5 server: the `socks` inbound, and the SOCKS side of the `mixed`
//! inbound (sing-box 1.14.4, `protocol/socks` over `sing/protocol/socks`). The SOCKS outbound of
//! the `socks` module shares the wire formats and UDP ASSOCIATE.

pub mod associate;
mod inbound;
pub mod options;
pub mod socks4;
pub mod socks5;
pub mod wire;

pub use associate::{Associate, ClientConn};
pub use inbound::{Accepted, build};
