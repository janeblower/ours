//! Subscriptions as last downloaded, kept in the cache file's directory beside what the cache
//! module keeps there: `<scope>/subscription/<name>`, where `<scope>` is `default` or
//! `id-<cache_id>`, and names are escaped to stay one file name as the cache module escapes them.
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
    use std::fmt::Write as _;
    use std::fs;
    use std::io;
    use std::path::PathBuf;
    use std::time::{Duration, UNIX_EPOCH};

    use ours_config::options::CacheFileOptions;
    use ours_journal::journal;
    use ours_journal::{Decoder, Encoder};
    use tracing::warn;

    use super::SavedSubscription;

    const DEFAULT_PATH: &str = "cache.db";
    const MAGIC: &[u8; 4] = b"SBCS";
    const VERSION: u8 = 1;

    pub(super) fn encode(saved: &SavedSubscription) -> Vec<u8> {
        let updated = saved
            .updated
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs() as i64);
        let mut bytes = MAGIC.to_vec();
        bytes.push(VERSION);
        bytes.extend(
            Encoder::new()
                .i64(updated)
                .str(&saved.etag)
                .str(&saved.last_modified)
                .str(&saved.userinfo)
                .str(&saved.url)
                .bytes(&saved.content)
                .finish(),
        );
        bytes.extend_from_slice(&crc32fast::hash(&bytes).to_le_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<SavedSubscription> {
        let (body, crc) = bytes.split_last_chunk::<4>()?;
        if crc32fast::hash(body) != u32::from_le_bytes(*crc) {
            return None;
        }
        let rest = body.strip_prefix(MAGIC)?.strip_prefix(&[VERSION])?;
        let mut decoder = Decoder::new(rest);
        let updated = UNIX_EPOCH + Duration::from_secs(u64::try_from(decoder.i64()?).ok()?);
        let etag = decoder.str()?.to_string();
        let last_modified = decoder.str()?.to_string();
        let userinfo = decoder.str()?.to_string();
        let url = decoder.str()?.to_string();
        let content = decoder.bytes()?.to_vec();
        decoder.is_empty().then_some(SavedSubscription {
            content,
            updated,
            etag,
            last_modified,
            userinfo,
            url,
        })
    }

    /// `name` as one file name: letters, digits, `-`, `_` and `.` (but not first) stay, the rest
    /// become `%XX`.
    fn file_name(name: &str) -> String {
        let mut escaped = String::with_capacity(name.len());
        for (index, byte) in name.bytes().enumerate() {
            if byte.is_ascii_alphanumeric()
                || byte == b'-'
                || byte == b'_'
                || (byte == b'.' && index > 0)
            {
                escaped.push(char::from(byte));
            } else {
                let _ = write!(escaped, "%{byte:02X}");
            }
        }
        if escaped.is_empty() {
            "%".to_string()
        } else {
            escaped
        }
    }

    /// Where the cache file of `options` keeps subscription `name`.
    pub(super) fn path(options: &CacheFileOptions, name: &str) -> Result<PathBuf, String> {
        let path = if options.path.is_empty() {
            DEFAULT_PATH
        } else {
            options.path.as_str()
        };
        let root =
            std::path::absolute(path).map_err(|error| format!("cache file {path}: {error}"))?;
        let scope = if options.cache_id.is_empty() {
            "default".to_string()
        } else {
            format!("id-{}", file_name(&options.cache_id))
        };
        Ok(root.join(scope).join("subscription").join(file_name(name)))
    }

    /// The subscription as the cache file of `options` saved it. It is read without the
    /// directory's lock, as `check` does while the configuration runs.
    pub fn load_subscription(options: &CacheFileOptions, name: &str) -> Option<SavedSubscription> {
        let path = path(options, name).ok()?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
            Err(error) => {
                warn!("read {}: {error}", path.display());
                return None;
            }
        };
        let saved = decode(&bytes);
        if saved.is_none() {
            warn!("{}: damaged, ignored", path.display());
        }
        saved
    }

    /// Saves a subscription in the cache file of `options`, which this process holds open: the
    /// file is replaced whole, so a reader sees the old one or the new one.
    pub fn save_subscription(
        options: &CacheFileOptions,
        name: &str,
        saved: &SavedSubscription,
    ) -> Result<(), String> {
        let path = path(options, name)?;
        path.parent()
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|()| journal::replace(&path, &encode(saved)).map(drop))
            .map_err(|error| format!("write {}: {error}", path.display()))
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
        assert_eq!(file::encode(&old()), OLD);
    }
}
