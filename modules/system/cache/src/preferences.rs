//! Process state stored asynchronously in the cache journal, scoped by cache_id.
use super::Written;
use ours_api::cache::{Journal, Snapshot};
use ours_journal::{Decoder, Encoder};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, OnceLock},
};
#[derive(Default)]
struct State {
    selected: BTreeMap<String, String>,
}
pub(crate) struct Preferences {
    state: Mutex<State>,
    pub journal: OnceLock<Arc<Written>>,
}
impl Preferences {
    pub fn load(records: Vec<Vec<u8>>) -> Arc<Self> {
        let mut state = State::default();
        for record in records {
            let mut d = Decoder::new(&record);
            // Record 0, the persisted mode of older builds, is skipped.
            if d.u8() == Some(1)
                && let (Some(tag), Some(value)) = (d.str(), d.str())
                && d.is_empty()
            {
                state.selected.insert(tag.into(), value.into());
            }
        }
        Arc::new(Self {
            state: Mutex::new(state),
            journal: OnceLock::new(),
        })
    }
    pub fn selected(&self, tag: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .selected
            .get(tag)
            .cloned()
    }
    pub fn save_selected(&self, tag: &str, value: &str) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.selected.get(tag).is_some_and(|old| old == value) {
            return;
        }
        state.selected.insert(tag.into(), value.into());
        if let Some(journal) = self.journal.get() {
            journal.append(&Encoder::new().u8(1).str(tag).str(value).finish());
        }
    }
}
impl Snapshot for Preferences {
    fn snapshot(&self) -> Vec<Vec<u8>> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .selected
            .iter()
            .map(|(k, v)| Encoder::new().u8(1).str(k).str(v).finish())
            .collect()
    }
}
