//! Files kept in the cache directory beside the journals, each holding one download whole: four
//! bytes that say what it is, a version, its fields and the CRC of all that.

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use tracing::warn;

use crate::Decoder;

const DEFAULT_PATH: &str = "cache.db";
const VERSION: u8 = 1;

/// `name` as one file name: letters, digits, `-`, `_` and `.` (but not first) stay, the rest
/// become `%XX`.
pub fn file_name(name: &str) -> String {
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

/// The cache directory a configuration names by `path`, and what `cache_id` has of it.
pub fn directory(path: &str, cache_id: &str) -> Result<(PathBuf, PathBuf), String> {
    let path = if path.is_empty() { DEFAULT_PATH } else { path };
    let root = std::path::absolute(path).map_err(|error| format!("cache file {path}: {error}"))?;
    let scope = root.join(if cache_id.is_empty() {
        "default".to_string()
    } else {
        format!("id-{}", file_name(cache_id))
    });
    Ok((root, scope))
}

/// What `decode` makes of the fields in the file at `path`; `None` when there is no such file or
/// it is not whole. It takes no lock: `check` reads while the configuration runs.
pub fn load<T>(
    path: &Path,
    magic: [u8; 4],
    decode: impl FnOnce(&mut Decoder<'_>) -> Option<T>,
) -> Option<T> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => {
            warn!("read {}: {error}", path.display());
            return None;
        }
    };
    let saved = fields(&bytes, magic).and_then(|fields| {
        let mut decoder = Decoder::new(fields);
        decode(&mut decoder).filter(|_| decoder.is_empty())
    });
    if saved.is_none() {
        warn!("{}: damaged, ignored", path.display());
    }
    saved
}

fn fields(bytes: &[u8], magic: [u8; 4]) -> Option<&[u8]> {
    let (body, crc) = bytes.split_last_chunk::<4>()?;
    if crc32fast::hash(body) != u32::from_le_bytes(*crc) {
        return None;
    }
    body.strip_prefix(&magic)?.strip_prefix(&[VERSION])
}

/// Replaces the file at `path` whole, so a reader sees the old one or the new one.
pub fn save(path: &Path, magic: [u8; 4], fields: &[u8]) -> Result<(), String> {
    let mut bytes = magic.to_vec();
    bytes.push(VERSION);
    bytes.extend_from_slice(fields);
    bytes.extend_from_slice(&crc32fast::hash(&bytes).to_le_bytes());
    path.parent()
        .map_or(Ok(()), fs::create_dir_all)
        .and_then(|()| crate::journal::replace(path, &bytes).map(drop))
        .map_err(|error| format!("write {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_stay_one_file_name() {
        assert_eq!(file_name("geosite-cn.v2"), "geosite-cn.v2");
        assert_eq!(file_name("../a b/ü"), "%2E.%2Fa%20b%2F%C3%BC");
        assert_eq!(file_name(""), "%");
    }

    #[test]
    fn a_file_is_read_whole_or_not_at_all() {
        let path = std::env::temp_dir().join(format!("ours-saved-{}/a/b", std::process::id()));
        let read = |magic| load(&path, magic, |fields| Some(fields.str()?.to_string()));
        assert_eq!(read(*b"TEST"), None, "no file");
        save(&path, *b"TEST", &crate::Encoder::new().str("x").finish()).unwrap();
        assert_eq!(read(*b"TEST").as_deref(), Some("x"));
        assert_eq!(read(*b"ELSE"), None, "another kind");
        let good = fs::read(&path).unwrap();
        for index in 0..good.len() {
            let mut bytes = good.clone();
            bytes[index] ^= 1;
            fs::write(&path, bytes).unwrap();
            assert_eq!(read(*b"TEST"), None, "byte {index} changed");
            fs::write(&path, &good[..index]).unwrap();
            assert_eq!(read(*b"TEST"), None, "cut at {index}");
        }
        save(
            &path,
            *b"TEST",
            &crate::Encoder::new().str("x").u8(0).finish(),
        )
        .unwrap();
        assert_eq!(read(*b"TEST"), None, "more than its fields");
        fs::remove_dir_all(path.parent().unwrap().parent().unwrap()).unwrap();
    }
}
