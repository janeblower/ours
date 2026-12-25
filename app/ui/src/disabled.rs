//! Stand-ins for a build without the `api` feature: nothing can be listened on or served.
#![expect(
    clippy::unused_async,
    reason = "keeps the signatures of the enabled build"
)]
use std::path::PathBuf;

use ours_kernel::Instance;

use crate::{Host, Running};

pub enum Request {}
pub enum Requests {}
pub enum State {}

pub async fn listen(_: &str, _: &[crate::options::AdminUser]) -> Result<Requests, String> {
    Err("this build has no Admin API (feature `api`)".into())
}

impl Requests {
    pub async fn next(&mut self) -> Option<Request> {
        match *self {}
    }
    pub fn configure(&self, _: &[crate::options::AdminUser]) {
        match *self {}
    }
    pub async fn moved(
        &self,
        _: &str,
        _: &[crate::options::AdminUser],
    ) -> Result<Requests, String> {
        match *self {}
    }
}

impl State {
    pub fn new(_: &Running, _: Option<PathBuf>, _: &Instance) -> Result<Self, String> {
        Err("this build has no Admin API (feature `api`)".into())
    }
    pub fn reloaded(&mut self, _: Running, _: &Running) {
        match *self {}
    }
    pub fn refresh(&mut self) {
        match *self {}
    }
    pub fn on_disk(&mut self, _: &Running) -> bool {
        match *self {}
    }
    pub async fn serve(
        &mut self,
        request: Request,
        _: &mut Running,
        _: &mut Instance,
        _: &dyn Host,
    ) -> bool {
        match request {}
    }
    pub fn save_history(&self) {
        match *self {}
    }
    pub fn reload_failed(&mut self, _: &str, _: &str) {
        match *self {}
    }
    pub fn count_peers(&self, _: &Running, _: &Instance) {
        match *self {}
    }
    pub fn trial_ends(&self) -> Option<tokio::time::Instant> {
        match *self {}
    }
    pub async fn end_trial(&mut self, _: &mut Running, _: &mut Instance, _: &dyn Host) -> bool {
        match *self {}
    }
}
