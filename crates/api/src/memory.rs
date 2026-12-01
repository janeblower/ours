//! Freed memory handed back to the kernel. The allocator is the binary's choice, so the binary
//! installs its purge with [`set_purge`] and a component that has just freed a lot calls
//! [`purge`].

use std::sync::OnceLock;

static PURGE: OnceLock<fn()> = OnceLock::new();

/// Makes `purge` what [`purge`] calls; only the first call counts.
pub fn set_purge(purge: fn()) {
    let _ = PURGE.set(purge);
}

/// Returns the pages freed so far to the kernel now; nothing until [`set_purge`] was called.
pub fn purge() {
    if let Some(purge) = PURGE.get() {
        purge();
    }
}
