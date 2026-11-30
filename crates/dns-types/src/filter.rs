//! What a module that filters client queries gives the DNS router: a [`Filter`] it publishes as
//! a [`Hook`] service, and the options at the point [`POINT`] that keep queries from it.
//!
//! The router asks the filter once it knows the upstream a query goes to, before the cache;
//! then hands it the answer, from the cache or the upstream, before the client gets it. The
//! cache holds what upstreams answered: a filter that changes only changes what clients see.

use std::any::Any;
use std::sync::Arc;
use std::time::Duration;

use ours_api::Metadata;

use crate::message::Message;

/// The point a filter module extends with the name of a boolean option of upstreams and of
/// rules sending queries to one (`to: {upstream: x, <name>: true}`): set, their queries skip
/// the filters. The value is a [`Skip`].
pub const POINT: &str = "dns_filter";

/// The value of an extension at [`POINT`]: what its option does, for the schema.
pub struct Skip {
    pub description: &'static str,
}

/// The filter of the running configuration, which the DNS takes from the services.
pub struct Hook(pub Arc<dyn Filter>);

/// A client's query as the router is about to send it on.
pub struct Asked<'a> {
    pub message: &'a Message,
    pub metadata: Option<&'a Metadata>,
    /// The upstream the rules picked; empty when the rules answered themselves.
    pub upstream: &'a str,
    /// The upstream or the rule has the filter skipped.
    pub skipped: bool,
}

/// What the filter said before the query went on.
#[derive(Default)]
pub struct Checked {
    /// The answer the client gets instead: the upstream is not asked.
    pub answer: Option<Message>,
    /// What the filter keeps of the query until it is answered.
    pub note: Option<Box<dyn Any + Send>>,
}

/// How a query was answered.
pub struct Answered<'a> {
    pub elapsed: Duration,
    pub cached: bool,
    pub error: Option<&'a str>,
}

pub trait Filter: Send + Sync {
    fn check(&self, asked: &Asked<'_>) -> Checked;

    /// Sees the response the client is about to get, and may change it; `None` when there is
    /// none: the query failed or is dropped.
    fn answered(
        &self,
        asked: &Asked<'_>,
        checked: Checked,
        response: Option<&mut Message>,
        how: &Answered<'_>,
    );
}
