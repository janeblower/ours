//! What quinn lacks for the QUIC proxy protocols (hysteria, hysteria2, tuic): datagram
//! obfuscation and port hopping under an endpoint, congestion control that can be told a rate,
//! and as much HTTP/3 as Hysteria2's authentication takes.

pub mod congestion;
pub mod h3;
pub mod obfs;
pub mod stream;
pub mod varint;

pub use obfs::{Gecko, Hop, Obfs, ObfsSocket, Salamander, XPlus};
pub use stream::BiStream;

/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
