//! The `ntp` section and its part of the configuration's schema.

use ours_codec::Options;
use ours_codec::types::Duration;
use ours_config::options::{DialerOptions, ServerOptions};
use ours_config::schema::{fields_of, reference, with};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct NTPOptions {
    pub enabled: bool,
    pub interval: Duration,
    pub write_to_system: bool,
    #[config(flatten)]
    pub server: ServerOptions,
    #[config(flatten)]
    pub dialer: DialerOptions,
}

/// The section as it is written: the server as an address, the dialer members in `dial`.
pub fn schema(_: &ours_api::config::Decoders) -> ours_json::Value {
    let dialer = fields_of::<DialerOptions>(&[]);
    let mut without: Vec<&str> = vec!["enabled", "server_port"];
    without.extend(dialer.iter().map(String::as_str));
    with(
        fields_of::<NTPOptions>(&without),
        &[("dial", reference("dial"))],
    )
}
