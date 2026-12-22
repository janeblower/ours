//! State kept on disk as an append-only journal of checksummed records, and the encoding the
//! records are written in; and files that hold one download whole.

pub mod codec;
pub mod journal;
pub mod saved;

pub use codec::{Decoder, Encoder};
pub use journal::{Journal, Kind};

/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
