use ours_json::{Node, Value};

use ours_codec::types::{Duration, HttpHeader, Listable, Prefixable};
use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct, encode_struct, goany, typed};

/// `V2RayTransportOptions`: the options of the transport its `type` names, in the same object.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct V2RayTransportOptions {
    #[config(rename = "type", always)]
    pub type_name: String,
    #[config(skip)]
    pub http_options: V2RayHTTPOptions,
    #[config(skip)]
    pub xhttp_options: V2RayXHTTPOptions,
    #[config(skip)]
    pub websocket_options: V2RayWebsocketOptions,
    #[config(skip)]
    pub quic_options: V2RayQUICOptions,
    #[config(skip)]
    pub grpc_options: V2RayGRPCOptions,
    #[config(skip)]
    pub http_upgrade_options: V2RayHTTPUpgradeOptions,
}

impl Decode for V2RayTransportOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        match self.type_name.as_str() {
            "xhttp" => typed::decode_excluded::<Self, _>(&mut self.xhttp_options, node, cx),
            "http" => typed::decode_excluded::<Self, _>(&mut self.http_options, node, cx),
            "ws" => typed::decode_excluded::<Self, _>(&mut self.websocket_options, node, cx),
            "quic" => typed::decode_excluded::<Self, _>(&mut self.quic_options, node, cx),
            "grpc" => typed::decode_excluded::<Self, _>(&mut self.grpc_options, node, cx),
            "httpupgrade" => {
                typed::decode_excluded::<Self, _>(&mut self.http_upgrade_options, node, cx)
            }
            other => Err(cx.error(node, format_args!("unknown transport type: {other}"))),
        }
    }
}

impl Encode for V2RayTransportOptions {
    fn encode(&self) -> Value {
        let options = match self.type_name.as_str() {
            "xhttp" => self.xhttp_options.encode(),
            "http" => self.http_options.encode(),
            "ws" => self.websocket_options.encode(),
            "quic" => self.quic_options.encode(),
            "grpc" => self.grpc_options.encode(),
            "httpupgrade" => self.http_upgrade_options.encode(),
            _ => Value::Object(Vec::new()),
        };
        goany::merge([encode_struct(self), options])
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct V2RayHTTPOptions {
    pub host: Listable<String>,
    pub path: String,
    pub method: String,
    pub headers: HttpHeader,
    pub idle_timeout: Duration,
    pub ping_timeout: Duration,
    /// An extension to the sing-box schema: how the client spreads streams over HTTP/2
    /// sessions: `per_shard`, `shared` or `per_stream`.
    pub session_mode: String,
    /// Deprecated: `session_mode: per_shard`.
    pub session_per_shard: bool,
    /// Deprecated: `session_mode: shared`.
    pub share_session: bool,
    /// The peers whose `X-Forwarded-For` names the client; loopback when empty.
    pub trusted_proxies: Listable<Prefixable>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct V2RayWebsocketOptions {
    pub path: String,
    pub headers: HttpHeader,
    pub max_early_data: u32,
    pub early_data_header_name: String,
    /// The peers whose `X-Forwarded-For` names the client; loopback when empty.
    pub trusted_proxies: Listable<Prefixable>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct V2RayQUICOptions {}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct V2RayGRPCOptions {
    pub service_name: String,
    pub idle_timeout: Duration,
    pub ping_timeout: Duration,
    pub permit_without_stream: bool,
    /// An extension to the sing-box schema, as for the HTTP transport.
    pub session_mode: String,
    /// Deprecated: `session_mode: per_shard`.
    pub session_per_shard: bool,
    /// Deprecated: `session_mode: shared`.
    pub share_session: bool,
    /// The peers whose `X-Forwarded-For` names the client; loopback when empty.
    pub trusted_proxies: Listable<Prefixable>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct V2RayHTTPUpgradeOptions {
    pub host: String,
    pub path: String,
    pub headers: HttpHeader,
    /// The peers whose `X-Forwarded-For` names the client; loopback when empty.
    pub trusted_proxies: Listable<Prefixable>,
}

/// XHTTP is an extension to the sing-box schema. Limits are scalar values.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct V2RayXHTTPOptions {
    pub host: String,
    pub path: String,
    pub headers: HttpHeader,
    pub mode: String,
    pub http_version: String,
    pub xmux: XHTTPMuxOptions,
    pub sc_max_each_post_bytes: u32,
    pub sc_max_buffered_posts: u32,
    pub sc_min_posts_interval_ms: u32,
    pub x_padding_bytes: u32,
}
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct XHTTPMuxOptions {
    pub max_concurrency: u32,
    pub max_connections: u32,
    pub c_max_reuse_times: u32,
    pub h_keep_alive_period: u32,
    pub h_max_request_times: u32,
    pub h_max_reusable_secs: u32,
}
