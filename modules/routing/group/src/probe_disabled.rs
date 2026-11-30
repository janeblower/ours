//! No scheduler or network probes in a build whose groups are all chosen by hand.
use super::{Delays, Inner};
use std::sync::Weak;
pub(crate) enum Prober {}
impl Prober {
    pub fn register(&self, _group: Weak<Inner>) {
        match *self {}
    }
    pub fn wake(&self) {
        match *self {}
    }
    pub async fn check(&self, _group: Weak<Inner>) -> Result<Delays, String> {
        match *self {}
    }
}
