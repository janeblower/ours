//! The WireGuard protocol without I/O: the handshake, sessions, cookies, timers and cryptokey
//! routing of the whitepaper, and the packet work a TUN device with offloads asks for. The
//! extensions of plain WireGuard plug in through [`ext`].

#![forbid(unsafe_code)]

pub mod allowed_ips;
#[cfg(feature = "awg")]
pub mod awg;
#[cfg(feature = "ciphers")]
pub mod ciphers;
pub mod cookie;
pub mod crypto;
pub mod device;
pub mod ext;
#[cfg(test)]
mod hostile;
pub mod keys;
pub mod noise;
pub mod offload;
pub mod range;
pub mod replay;
pub mod session;
