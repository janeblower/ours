//! The global allocator of the `ours` binary, picked by features.
//!
//! `jemalloc` (the default) on x86_64 and aarch64; on other targets, or without it, the system
//! allocator.

#[cfg(all(
    feature = "jemalloc",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// jemalloc's built-in options; `_RJEM_MALLOC_CONF` in the environment still overrides them.
///
/// jemalloc merges a freed large block with the free ones around it, and by default will not
/// carve a request out of a free range more than 64 times its size. A multiplexed connection
/// frees bursts of 16 KiB frames: the merged ranges then serve no frame, the heap grows into
/// fresh pages, and ranges past 8 MiB (`oversize_threshold`) go back to the kernel at once, so
/// each frame paid for page faults. 2^9 times the smallest large size class is 8 MiB: any free
/// range jemalloc keeps can serve one.
///
/// One arena for all threads: with one per thread, pages a thread freed stay with its arena,
/// unused by the others until it allocates again, so a load that moves between threads, as a
/// QUIC connection's from its relays to its endpoint does, holds the peak of each at once. The
/// pools keep the data path out of the allocator, so there is little contention to spread.
#[cfg(all(
    feature = "jemalloc",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[unsafe(export_name = "_rjem_malloc_conf")]
static MALLOC_CONF: &u8 = &b"lg_extent_max_active_fit:9,narenas:1\0"[0];

/// Hands the pages freed since the last purge back to the kernel now, rather than over
/// jemalloc's decay time: a rule-set build frees tens of MiB of scratch in one go, which would
/// otherwise stay with the process until it decays. Nothing on other allocators.
pub fn purge() {
    #[cfg(all(
        feature = "jemalloc",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    // SAFETY: `arena.<i>.purge` takes and returns nothing; 4096 is `MALLCTL_ARENAS_ALL`.
    unsafe {
        tikv_jemalloc_sys::mallctl(
            c"arena.4096.purge".as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        );
    }
}

#[cfg(all(
    test,
    feature = "jemalloc",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    /// jemalloc reads the options above only under the symbol name its build expects.
    #[test]
    fn jemalloc_runs_with_its_options() {
        let mut arenas: u32 = 0;
        let mut size = size_of::<u32>();
        // SAFETY: `opt.narenas` is an `unsigned`, written into `arenas` of `size` bytes.
        let read = unsafe {
            tikv_jemalloc_sys::mallctl(
                c"opt.narenas".as_ptr(),
                (&raw mut arenas).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        assert_eq!((read, arenas), (0, 1));
    }
}
