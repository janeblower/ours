//! The `log` section.

use ours_codec::Options;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct LogOptions {
    pub disabled: bool,
    pub level: String,
    pub output: String,
    /// Text by default, or one JSON object per tracing event.
    pub format: String,
    /// Unset: on, except on a stderr that systemd's journal reads, which stamps lines itself.
    pub timestamp: Option<bool>,
}
