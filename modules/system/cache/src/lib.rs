//! Cache API with optional persistent storage.
mod module;
mod options;
pub use module::MODULE;
#[cfg(feature = "persistence")]
mod enabled;
#[cfg(feature = "persistence")]
pub use enabled::*;
#[cfg(not(feature = "persistence"))]
mod disabled;
#[cfg(not(feature = "persistence"))]
pub use disabled::*;
