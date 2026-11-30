//! What the runtime uses for fields of this implementation's extensions left unset, kept next to
//! the options because more than one crate reads them.

/// How long given-out fake addresses wait to be written to the cache file together.
pub const FAKEIP_FLUSH_INTERVAL_SECS: u64 = 1;

/// The URL a `urltest` or `fallback` group probes.
pub const GROUP_TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub const GROUP_TEST_INTERVAL_SECS: u64 = 180;
pub const GROUP_IDLE_TIMEOUT_SECS: u64 = 1800;
/// Successful probes a failed `fallback` member needs before it is preferred again.
pub const FALLBACK_RECOVERY_SUCCESSES: u16 = 3;
pub const GROUP_TOLERANCE_MS: u16 = 50;
pub const GROUP_SAMPLES: u16 = 10;
pub const GROUP_MAX_FAILURES: u8 = 20;
pub const GROUP_STICKY_TTL_SECS: u64 = 600;

pub const XHTTP_MAX_EACH_POST_BYTES: u32 = 1_000_000;
pub const XHTTP_MAX_BUFFERED_POSTS: u32 = 30;
pub const XHTTP_MIN_POSTS_INTERVAL_MS: u32 = 30;
pub const XHTTP_PADDING_BYTES: u32 = 100;
/// `xmux` with every field unset; one with any field set is used as written.
pub const XHTTP_XMUX_MAX_CONNECTIONS: u32 = 3;
pub const XHTTP_XMUX_H_MAX_REQUEST_TIMES: u32 = 600;
pub const XHTTP_XMUX_H_MAX_REUSABLE_SECS: u32 = 1800;
