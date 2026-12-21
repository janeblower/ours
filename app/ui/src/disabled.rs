//! Stand-ins for a build without the `api` feature: nothing can be listened on or served.
#![expect(
    clippy::unused_async,
    reason = "keeps the signatures of the enabled build"
)]
use std::path::PathBuf;

use ours_api::config::Config;
use ours_kernel::{Instance, Runtime};

use crate::Host;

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
}

impl State {
    pub fn new(
        _: &Config,
        _: &[Vec<u8>],
        _: Option<PathBuf>,
        _: &Instance,
    ) -> Result<Self, String> {
        Err("this build has no Admin API (feature `api`)".into())
    }
    pub fn external_reload(&mut self, _: Config, _: &[Vec<u8>]) {
        match *self {}
    }
    pub fn refresh(&mut self, _: Config) {
        match *self {}
    }
    pub fn source(&self) -> &str {
        match *self {}
    }
    pub fn on_disk(&self) -> bool {
        match *self {}
    }
    pub fn options(&self) -> &Config {
        match *self {}
    }
    pub async fn serve(&mut self, request: Request, _: &mut Instance, _: &Runtime, _: &dyn Host) {
        match request {}
    }
}
