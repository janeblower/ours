//! A 64-bit counter on every target: the standard atomic where the target has one, a lock on
//! 32-bit MIPS (MT7621), which has no 64-bit atomics.

#[cfg(target_has_atomic = "64")]
pub use std::sync::atomic::AtomicU64;

#[cfg(not(target_has_atomic = "64"))]
pub use fallback::AtomicU64;

#[cfg(not(target_has_atomic = "64"))]
mod fallback {
    use std::sync::Mutex;
    use std::sync::atomic::Ordering;

    /// The part of `std::sync::atomic::AtomicU64` this runtime uses; the ordering is that of
    /// the lock.
    #[derive(Debug, Default)]
    pub struct AtomicU64(Mutex<u64>);

    impl AtomicU64 {
        pub const fn new(value: u64) -> AtomicU64 {
            AtomicU64(Mutex::new(value))
        }

        fn lock(&self) -> std::sync::MutexGuard<'_, u64> {
            self.0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        }

        pub fn load(&self, _: Ordering) -> u64 {
            *self.lock()
        }

        pub fn store(&self, value: u64, _: Ordering) {
            *self.lock() = value;
        }

        pub fn fetch_add(&self, value: u64, _: Ordering) -> u64 {
            let mut current = self.lock();
            let previous = *current;
            *current = previous.wrapping_add(value);
            previous
        }
    }
}
