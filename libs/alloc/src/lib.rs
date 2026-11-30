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
