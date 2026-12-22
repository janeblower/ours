//! What the proxy protocol modules share.

#[cfg(feature = "carrier")]
pub mod carrier;
#[cfg(feature = "cool")]
pub mod cool;
#[cfg(feature = "decoy")]
pub mod decoy;
#[cfg(feature = "fallback")]
pub mod fallback;
#[cfg(feature = "h2")]
pub mod h2;
#[cfg(feature = "http-server")]
pub mod http;
#[cfg(feature = "http1")]
pub mod http1;
#[cfg(feature = "socks-server")]
pub mod socks;
#[cfg(feature = "users")]
pub mod users;
