use ours_api::config::Blocks;
use ours_codec::Options;
use ours_codec::types::Duration;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct CacheFileOptions {
    /// The section is there: the cache file is on by its presence.
    #[config(skip)]
    pub enabled: bool,
    pub path: String,
    pub cache_id: String,
    pub store_fakeip: bool,
    /// Deprecated.
    pub store_rdrc: bool,
    pub rdrc_timeout: Duration,
    pub store_dns: bool,
    /// How long given-out fake addresses, and other cache records, wait to be written out
    /// together; `0` writes each as it comes. One second when unset. An extension of this
    /// implementation.
    pub fakeip_flush_interval: Option<Duration>,
}

/// The cache file a configuration asks for, read from its `cache` section: for what keeps its
/// own files beside it before any instance runs.
pub fn file_options(sections: &Blocks) -> Option<CacheFileOptions> {
    sections
        .get::<CacheFileOptions>("cache")
        .filter(|cache| cache.enabled)
        .cloned()
}
