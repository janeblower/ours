//! The `cache` section's part of the configuration's schema.

use ours_config::options::CacheFileOptions;
use ours_config::schema::{block, fields_of};

/// The section as it is written: the cache file is on when it is there.
pub fn schema(_: &ours_api::config::Decoders) -> ours_json::Value {
    ours_config::schema::replaced(
        block(fields_of::<CacheFileOptions>(&["enabled"])),
        &["store_fakeip", "store_rdrc", "store_dns"],
        "store",
        ours_config::schema::list_of(ours_config::schema::strings(&["fakeip", "rdrc", "dns"])),
    )
}
