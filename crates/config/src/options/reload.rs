//! What a reload does to live connections. Not in sing-box: an extension of this implementation.

use ours_codec::Options;

use ours_api::options::ReloadPolicy;

/// The top-level `reload` section.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct ReloadOptions {
    /// For connections whose inbound, outbound and rule set none of their own.
    pub connections: ReloadPolicy,
}
