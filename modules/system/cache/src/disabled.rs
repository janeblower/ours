//! Uninhabited cache handles preserve component interfaces without a storage implementation.
use ours_api::cache::{Cache, Journal, SavedRuleSet, Snapshot, Store};
use ours_config::options::CacheFileOptions;
use std::sync::{Arc, Weak};
use std::time::Duration;

pub enum CacheFile {}
impl CacheFile {
    pub fn open(
        _options: &CacheFileOptions,
        _previous: Option<&Self>,
    ) -> Result<Arc<Self>, String> {
        Err("cache file is not built in (feature `cache`)".into())
    }
    pub fn options(&self) -> &CacheFileOptions {
        match *self {}
    }
    pub fn flush(&self) {
        match *self {}
    }
    pub fn discard(&self) {
        match *self {}
    }
}
impl Cache for CacheFile {
    fn store_fakeip(&self) -> bool {
        match *self {}
    }
    fn store_dns(&self) -> bool {
        match *self {}
    }
    fn rdrc_timeout(&self) -> Option<Duration> {
        match *self {}
    }
    fn load(&self, _store: Store<'_>) -> Vec<Vec<u8>> {
        match *self {}
    }
    fn journal(
        &self,
        _store: Store<'_>,
        _records: &[Vec<u8>],
        _owner: Weak<dyn Snapshot>,
    ) -> Option<Arc<dyn Journal>> {
        match *self {}
    }
    fn load_rule_set(&self, _tag: &str) -> Option<SavedRuleSet> {
        match *self {}
    }
    fn save_rule_set(&self, _tag: &str, _saved: &SavedRuleSet) -> Result<(), String> {
        match *self {}
    }
    fn load_selected(&self, _group: &str) -> Option<String> {
        match *self {}
    }
    fn store_selected(&self, _group: &str, _selected: &str) {
        match *self {}
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn omitted_storage_refuses_an_enabled_cache() {
        let options = ours_config::options::CacheFileOptions {
            enabled: true,
            ..Default::default()
        };
        let error = super::CacheFile::open(&options, None).err().unwrap();
        assert!(error.contains("cache file is not built in"), "{error}");
    }
}
