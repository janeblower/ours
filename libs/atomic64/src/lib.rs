//! A 64-bit counter on every target: the standard atomic where the target has one, a lock on
//! 32-bit MIPS (MT7621), which has no 64-bit atomics.

#[cfg(target_has_atomic = "64")]
pub use std::sync::atomic::AtomicU64;

#[cfg(not(target_has_atomic = "64"))]
pub use fallback::AtomicU64;

#[cfg(any(test, not(target_has_atomic = "64")))]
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

        pub fn swap(&self, value: u64, _: Ordering) -> u64 {
            std::mem::replace(&mut *self.lock(), value)
        }

        pub fn compare_exchange(
            &self,
            current: u64,
            new: u64,
            _: Ordering,
            _: Ordering,
        ) -> Result<u64, u64> {
            let mut value = self.lock();
            if *value == current {
                *value = new;
                Ok(current)
            } else {
                Err(*value)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering::Relaxed;

    macro_rules! counts_as_std {
        ($counter:ty) => {
            let counter = <$counter>::new(u64::MAX);
            assert_eq!(counter.fetch_add(2, Relaxed), u64::MAX);
            assert_eq!(counter.swap(7, Relaxed), 1);
            assert_eq!(counter.compare_exchange(0, 9, Relaxed, Relaxed), Err(7));
            assert_eq!(counter.load(Relaxed), 7);
            assert_eq!(counter.compare_exchange(7, 9, Relaxed, Relaxed), Ok(7));
            assert_eq!(counter.load(Relaxed), 9);
            counter.store(1 << 40, Relaxed);
            assert_eq!(counter.load(Relaxed), 1 << 40);
        };
    }

    #[test]
    fn matches_std_semantics() {
        counts_as_std!(super::AtomicU64);
        counts_as_std!(super::fallback::AtomicU64);
    }
}
