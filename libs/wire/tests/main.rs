#[cfg(feature = "addr")]
mod addr;
#[cfg(feature = "chunked")]
mod chunked;
#[cfg(feature = "frag")]
mod frag;
#[cfg(all(
    feature = "anytls",
    feature = "cool",
    feature = "sing-mux",
    feature = "smux",
    feature = "yamux"
))]
mod frames;
#[path = "vectors/harness.rs"]
mod harness;
#[cfg(feature = "addr")]
mod text;
#[cfg(feature = "uuid")]
mod uuid;
#[cfg(feature = "varint")]
mod varint;
