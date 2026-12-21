use ours_codec::Options;
use ours_codec::types::{Duration, MemoryBytes};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct HTTP2Options {
    pub idle_timeout: Duration,
    pub keep_alive_period: Duration,
    pub stream_receive_window: Option<MemoryBytes>,
    pub connection_receive_window: Option<MemoryBytes>,
    pub max_concurrent_streams: i64,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct QUICOptions {
    #[config(flatten)]
    pub http2: HTTP2Options,
    pub initial_packet_size: i64,
    pub disable_path_mtu_discovery: bool,
}
