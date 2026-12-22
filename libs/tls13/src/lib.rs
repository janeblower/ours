//! TLS of its own where rustls will not do: a TLS 1.3 client that sends the ClientHello of a
//! browser (uTLS fingerprints) and REALITY's, a REALITY server, connections whose records the
//! kernel encrypts (kTLS), ClientHello fragmentation, and the certificate checks they share.

#[cfg(feature = "implementation")]
mod relay;

#[cfg(feature = "implementation")]
mod codec;
#[cfg(feature = "implementation")]
mod conn;
#[cfg(all(feature = "implementation", any(test, feature = "fixtures")))]
pub mod fixtures;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
#[cfg(feature = "implementation")]
mod handshake;
#[cfg(feature = "implementation")]
mod hello;
/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
#[cfg(feature = "implementation")]
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(all(test, feature = "implementation"))]
mod hostile;
#[cfg(feature = "implementation")]
mod kx;
#[cfg(feature = "implementation")]
mod presets;
#[cfg(feature = "implementation")]
mod reality;
#[cfg(feature = "implementation")]
mod record;
#[cfg(feature = "implementation")]
mod schedule;
#[cfg(feature = "implementation")]
mod server;
#[cfg(feature = "implementation")]
mod session;

#[cfg(feature = "implementation")]
pub mod fragment;
#[cfg(feature = "implementation")]
pub mod keypair;
#[cfg(feature = "implementation")]
pub mod ktls;
#[cfg(feature = "implementation")]
pub mod verify;

#[cfg(feature = "implementation")]
pub use conn::TlsStream;
#[cfg(feature = "unstable-ktls")]
#[cfg(feature = "implementation")]
pub use conn::{Kernel, KernelOps};
#[cfg(feature = "implementation")]
pub use handshake::SessionId;
#[cfg(feature = "implementation")]
pub use handshake::{Config, REALITY_UNAUTHENTICATED, RealityClient, connect, quic};
#[cfg(feature = "implementation")]
pub use ktls::KernelStream;
#[cfg(feature = "implementation")]
pub use kx::{RUSTLS_X25519MLKEM768, ring_provider};
#[cfg(feature = "implementation")]
pub use presets::by_name as preset;
#[cfg(feature = "implementation")]
pub use reality::{Mldsa65Key, Mldsa65Verify, browse, mldsa65_key, mldsa65_verify};
#[cfg(feature = "implementation")]
pub use record::{Keys, MAX_PLAINTEXT};
#[cfg(feature = "implementation")]
pub use schedule::Suite;
#[cfg(feature = "implementation")]
pub use server::{Accepted, Dial, RealityServer, Site};
#[cfg(feature = "implementation")]
pub use session::Sessions;

mod stub;
#[cfg(not(feature = "implementation"))]
pub use stub::KernelStream;
pub use stub::NoTlsStream;

pub type BoxFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>;
