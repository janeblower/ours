//! The global allocator of the `ours` binary, picked by features.
//!
//! `jemalloc` (the default) on x86_64 and aarch64, `mimalloc` in its place when that feature is
//! on too; on other targets, or with neither, the system allocator.

#[cfg(all(
    feature = "jemalloc",
    not(feature = "mimalloc"),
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
#[cfg(all(
    feature = "jemalloc",
    not(feature = "mimalloc"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[unsafe(export_name = "_rjem_malloc_conf")]
static MALLOC_CONF: &u8 = &b"lg_extent_max_active_fit:9\0"[0];

#[cfg(all(
    feature = "mimalloc",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Hands the pages freed since the last purge back to the kernel now, rather than over
/// jemalloc's decay time: a rule-set build frees tens of MiB of scratch in one go, much of it in
/// arenas of threads that build nothing else. Nothing on other allocators.
pub fn purge() {
    #[cfg(all(
        feature = "jemalloc",
        not(feature = "mimalloc"),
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
