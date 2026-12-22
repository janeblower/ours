English | [Русский](../../ru/architecture/libs/alloc.md)

# ours-alloc

`libs/alloc` — the global allocator of the binary, picked by features.

## Design

- With the `jemalloc` feature (in the binary's `default`) on x86_64 and aarch64, jemalloc is the
  `#[global_allocator]`; without it, or on other targets (MIPS, PowerPC), the system allocator.
- jemalloc's built-in options are an exported `_rjem_malloc_conf`: one arena for all threads, and
  `lg_extent_max_active_fit:9`, so free ranges serve the 16 KiB frames of a multiplexed connection
  instead of growing the heap. `_RJEM_MALLOC_CONF` in the environment still overrides them.
- `purge` hands the pages freed since the last purge back to the kernel now (`arena.<all>.purge`):
  a rule-set build frees tens of MiB at once. Nothing on other allocators.

## Who uses it

The binary links it and passes `purge` to `ours_api::memory::set_purge`; `app/allocs` counts
allocations with it.

## Specifics

One of the crates with `unsafe` (the exported symbol and `mallctl`), with its own `[lints]` (see
[Libraries](README.md#unsafe)). The C build of `tikv-jemalloc-sys` is most of a cold build of the
binary.

## Tests

None of its own; `app/allocs` (`allocs.toml`) holds the heap of fixed scenarios.
