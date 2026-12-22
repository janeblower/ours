//! Sans-IO codecs for what proxy protocols put on the wire: they read and write byte slices and
//! leave the I/O, and the contract's types, to their callers.

#[cfg(feature = "addr")]
pub mod addr;

#[cfg(feature = "anytls")]
pub mod anytls;

#[cfg(feature = "chunked")]
pub mod chunked;

#[cfg(feature = "cool")]
pub mod cool;

#[cfg(feature = "field")]
pub mod field;

#[cfg(feature = "frag")]
pub mod frag;

#[cfg(feature = "sing-mux")]
pub mod sing_mux;

#[cfg(feature = "smux")]
pub mod smux;

#[cfg(feature = "uuid")]
pub mod uuid;

#[cfg(feature = "varint")]
pub mod varint;

#[cfg(feature = "yamux")]
pub mod yamux;
