//! No fake-address table or allocator in builds without FakeIP.
use std::{net::IpAddr, sync::Arc};
pub const TTL: u32 = 600;
pub enum FakeIp {}
pub use ours_api::dns::FakeIp as Lookup;
pub enum Hold {}
impl FakeIp {
    pub fn lookup(&self, _ip: IpAddr) -> Lookup {
        match *self {}
    }
    pub fn hold(self: &Arc<Self>, _ip: IpAddr) -> Option<Hold> {
        match **self {}
    }
    pub fn answer_ptr(&self, _query: &crate::message::Message) -> Option<crate::message::Message> {
        match *self {}
    }
    pub fn contains(&self, _ip: IpAddr) -> bool {
        match *self {}
    }
    pub fn create(&self, _domain: &str, _v6: bool) -> Result<IpAddr, String> {
        match *self {}
    }
    pub fn attach(self: &Arc<Self>, _tag: &str, _cache: Option<&Arc<dyn ours_api::cache::Cache>>) {
        match **self {}
    }
}
