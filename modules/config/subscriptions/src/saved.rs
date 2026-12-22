//! Subscriptions as last downloaded, kept in the cache file's directory beside what the cache
//! module keeps there: `<scope>/subscription/<name>`, where `<scope>` is `default` or
//! `id-<cache_id>`, and names are escaped to stay one file name.
//! They are read before any instance runs, so the cache module is not asked for them.

use std::time::SystemTime;

/// A subscription as last downloaded, with what a conditional request and the dashboard need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSubscription {
    pub content: Vec<u8>,
    pub updated: SystemTime,
    pub etag: String,
    pub last_modified: String,
    /// The `subscription-userinfo` header: traffic and expiry.
    pub userinfo: String,
    /// Where it was downloaded from: from another URL it is not the subscription asked for.
    pub url: String,
}

#[cfg(feature = "cache")]
pub use file::{load_subscription, save_subscription};

#[cfg(feature = "cache")]
mod file {
    use std::path::PathBuf;

    use ours_config::options::CacheFileOptions;
    use ours_journal::Encoder;
    use ours_journal::saved::{self, file_name};

    use super::SavedSubscription;

    const MAGIC: [u8; 4] = *b"SBCS";

    /// Where the cache file of `options` keeps subscription `name`.
    pub(super) fn path(options: &CacheFileOptions, name: &str) -> Result<PathBuf, String> {
        let (_, scope) = saved::directory(&options.path, &options.cache_id)?;
        Ok(scope.join("subscription").join(file_name(name)))
    }

    /// The subscription as the cache file of `options` saved it.
    pub fn load_subscription(options: &CacheFileOptions, name: &str) -> Option<SavedSubscription> {
        saved::load(&path(options, name).ok()?, MAGIC, |fields| {
            Some(SavedSubscription {
                updated: fields.time()?,
                etag: fields.str()?.to_string(),
                last_modified: fields.str()?.to_string(),
                userinfo: fields.str()?.to_string(),
                url: fields.str()?.to_string(),
                content: fields.bytes()?.to_vec(),
            })
        })
    }

    /// Saves a subscription in the cache file of `options`, which this process holds open.
    pub fn save_subscription(
        options: &CacheFileOptions,
        name: &str,
        saved: &SavedSubscription,
    ) -> Result<(), String> {
        let fields = Encoder::new()
            .time(saved.updated)
            .str(&saved.etag)
            .str(&saved.last_modified)
            .str(&saved.userinfo)
            .str(&saved.url)
            .bytes(&saved.content)
            .finish();
        saved::save(&path(options, name)?, MAGIC, &fields)
    }
}

#[cfg(not(feature = "cache"))]
pub fn load_subscription(
    _options: &ours_config::options::CacheFileOptions,
    _name: &str,
) -> Option<SavedSubscription> {
    None
}

#[cfg(not(feature = "cache"))]
pub fn save_subscription(
    _options: &ours_config::options::CacheFileOptions,
    _name: &str,
    _saved: &SavedSubscription,
) -> Result<(), String> {
    Err("cache file is not built in (feature `cache`)".into())
}

#[cfg(all(test, feature = "cache"))]
mod tests {
    use std::path::PathBuf;
    use std::time::{Duration, UNIX_EPOCH};

    use ours_config::options::CacheFileOptions;

    use super::*;

    /// The file of `work/x`, as the cache module wrote it before subscriptions kept their own.
    const OLD: &[u8] = b"SBCS\x01\x00\xf1Se\x00\x00\x00\x00\x05\x00\x00\x00\"old\"\x1d\x00\x00\x00Tue, 14 Nov 2023 22:13:20 GMT'\x00\x00\x00upload=1; download=2; total=3; expire=4\x19\x00\x00\x00https://panel.example/sub\x1f\x00\x00\x00vless://old@example.com:443#old\xebX\xf1:";

    fn directory(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("ours-subscriptions-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn options(root: &std::path::Path, cache_id: &str) -> CacheFileOptions {
        CacheFileOptions {
            enabled: true,
            path: root.display().to_string(),
            cache_id: cache_id.to_string(),
            ..Default::default()
        }
    }

    fn old() -> SavedSubscription {
        SavedSubscription {
            content: b"vless://old@example.com:443#old".to_vec(),
            updated: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            etag: "\"old\"".to_string(),
            last_modified: "Tue, 14 Nov 2023 22:13:20 GMT".to_string(),
            userinfo: "upload=1; download=2; total=3; expire=4".to_string(),
            url: "https://panel.example/sub".to_string(),
        }
    }

    #[test]
    fn subscriptions_round_trip() {
        let options = options(&directory("round-trip"), "");
        let saved = SavedSubscription {
            url: "https://panel.example/other".to_string(),
            ..old()
        };
        assert_eq!(load_subscription(&options, "work/x"), None);
        save_subscription(&options, "work/x", &saved).unwrap();
        assert_eq!(load_subscription(&options, "work/x"), Some(saved));
    }

    #[test]
    fn a_subscription_saved_before_is_read_where_it_was() {
        let root = directory("old");
        for (scope, cache_id) in [("default", ""), ("id-a%20b", "a b")] {
            let file = root.join(scope).join("subscription").join("work%2Fx");
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, OLD).unwrap();
            let options = options(&root, cache_id);
            assert_eq!(file::path(&options, "work/x").unwrap(), file, "{cache_id}");
            assert_eq!(
                load_subscription(&options, "work/x"),
                Some(old()),
                "{cache_id}"
            );
        }
        // An older version reads what this one writes.
        let options = options(&root, "");
        save_subscription(&options, "new", &old()).unwrap();
        let written = std::fs::read(file::path(&options, "new").unwrap()).unwrap();
        assert_eq!(written, OLD);
    }
}
