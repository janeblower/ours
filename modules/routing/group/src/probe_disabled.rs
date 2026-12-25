//! No scheduler or network probes in a build whose groups are all chosen by hand.
use super::{Delays, Inner};
use std::sync::{Arc, Weak};
pub(crate) enum Prober {}
impl Prober {
    pub fn get() -> Result<Arc<Self>, String> {
        Err("probing is not built in (feature `group-probe`)".into())
    }
    pub fn register(&self, _group: Weak<Inner>) {
        match *self {}
    }
    pub fn wake(&self) {
        match *self {}
    }
    pub fn check(&self, _group: Weak<Inner>) -> std::future::Ready<Result<Delays, String>> {
        match *self {}
    }
}
