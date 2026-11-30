use ours_codec::Options;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct InboundMultiplexOptions {
    pub enabled: bool,
    pub padding: bool,
    pub brutal: Option<BrutalOptions>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct OutboundMultiplexOptions {
    pub enabled: bool,
    pub protocol: String,
    pub max_connections: i64,
    pub min_streams: i64,
    pub max_streams: i64,
    pub padding: bool,
    pub brutal: Option<BrutalOptions>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct BrutalOptions {
    pub enabled: bool,
    pub up_mbps: i64,
    pub down_mbps: i64,
}
