//! State kept on disk as an append-only journal of checksummed records, and the encoding the
//! records are written in.

pub mod codec;
pub mod journal;

pub use codec::{Decoder, Encoder};
pub use journal::{Journal, Kind, Snapshot};
