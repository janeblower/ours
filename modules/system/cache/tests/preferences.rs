//! Cache-id scoping, live handover and crash-tail recovery for group choice and mode.
use ours_api::cache::Cache;
use ours_config::options::CacheFileOptions;
use ours_mod_cache::CacheFile;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "ours-preferences-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn options(dir: &Directory, id: &str) -> CacheFileOptions {
    CacheFileOptions {
        enabled: true,
        path: dir.0.to_string_lossy().into_owned(),
        cache_id: id.into(),
        ..Default::default()
    }
}
#[test]
fn selections_survive_restart_and_are_scoped_by_cache_id() {
    let dir = Directory::new();
    let a = options(&dir, "a");
    let b = options(&dir, "b");
    {
        let cache = CacheFile::open(&a, None).unwrap();
        cache.store_selected("group/../name", "backend-b");
        cache.flush();
    }
    {
        let cache = CacheFile::open(&b, None).unwrap();
        assert_eq!(cache.load_selected("group/../name"), None);
        cache.flush();
    }
    let cache = CacheFile::open(&a, None).unwrap();
    assert_eq!(
        cache.load_selected("group/../name").as_deref(),
        Some("backend-b")
    );
}
/// The names of a subscription's servers lost the marks that reorder text; a choice saved before
/// finds its server all the same.
#[test]
fn a_choice_of_a_server_saved_with_its_marks_is_read_without_them() {
    let dir = Directory::new();
    let options = options(&dir, "");
    {
        let cache = CacheFile::open(&options, None).unwrap();
        cache.store_selected("main", "work/\u{202e}gro.live");
        cache.store_selected("own", "\u{200e}mine");
        cache.flush();
    }
    let cache = CacheFile::open(&options, None).unwrap();
    assert_eq!(
        cache.load_selected("main").as_deref(),
        Some("work/gro.live")
    );
    assert_eq!(cache.load_selected("own").as_deref(), Some("\u{200e}mine"));
}
#[test]
fn live_handover_keeps_unflushed_state_and_updates_from_both_owners() {
    let dir = Directory::new();
    let options = options(&dir, "a");
    let old = CacheFile::open(&options, None).unwrap();
    old.store_selected("group", "first");
    let new = CacheFile::open(&options, Some(&old)).unwrap();
    assert_eq!(new.load_selected("group").as_deref(), Some("first"));
    new.store_selected("group", "second");
    assert_eq!(old.load_selected("group").as_deref(), Some("second"));
    new.flush();
    drop(old);
    drop(new);
    let cache = CacheFile::open(&options, None).unwrap();
    assert_eq!(cache.load_selected("group").as_deref(), Some("second"));
}
#[test]
fn incomplete_tail_keeps_valid_preferences() {
    use std::io::Write;
    let dir = Directory::new();
    let options = options(&dir, "");
    {
        let cache = CacheFile::open(&options, None).unwrap();
        cache.store_selected("group", "backend");
        cache.flush();
    }
    std::fs::OpenOptions::new()
        .append(true)
        .open(dir.0.join("default/preferences"))
        .unwrap()
        .write_all(b"\x04\x00\x00")
        .unwrap();
    let cache = CacheFile::open(&options, None).unwrap();
    assert_eq!(cache.load_selected("group").as_deref(), Some("backend"));
}
