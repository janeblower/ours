//! Xray split HTTP transport (HTTP/1.1 and HTTP/2).
#![forbid(unsafe_code)]
mod client;
mod h3;
mod http1;
mod meta;
mod server;
mod split;
pub use client::Client;
use ours_config::defaults;
use ours_transport_api::Setup;
pub use server::Server;
use std::{io, sync::Arc};
/// The `transport.xhttp` block as configured: an extension to the sing-box schema. Limits are
/// scalar values.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
pub struct Config {
    pub host: String,
    pub path: String,
    pub headers: ours_codec::types::HttpHeader,
    pub mode: String,
    pub http_version: String,
    pub xmux: MuxConfig,
    pub posts: Posts,
    #[config(rename = "padding")]
    pub x_padding_bytes: u32,
    pub padding_obfs: PaddingObfs,
    pub uplink: Uplink,
    pub session: Session,
    pub seq: Seq,
    pub no_grpc_header: bool,
    pub no_sse_header: bool,
    #[config(rename = "h2")]
    pub h2_params: H2Params,
    /// The peers whose `X-Forwarded-For` names the client; loopback when empty.
    pub trusted_proxies: ours_codec::types::Listable<ours_codec::types::Prefixable>,
    /// A [`Download`] as written, read when a client is built.
    pub download: ours_codec::types::RawJson,
}

/// Packet-up's posts: how large, how many a server buffers, and how often a client sends them,
/// in milliseconds.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Posts {
    pub max_bytes: u32,
    pub max_buffered: u32,
    pub min_interval: u32,
}

/// Xray's padding obfuscation: on when the block is there.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct PaddingObfs {
    #[config(skip)]
    pub on: bool,
    pub key: String,
    pub header: String,
    pub placement: String,
    pub method: String,
}

impl ours_codec::Decode for PaddingObfs {
    fn decode(
        &mut self,
        node: &ours_json::Node,
        cx: &mut ours_codec::Cx,
    ) -> ours_codec::Result<()> {
        self.on = true;
        ours_codec::decode_struct(self, node, cx)
    }
}

impl ours_codec::Encode for PaddingObfs {
    fn encode(&self) -> ours_json::Value {
        ours_codec::encode_struct(self)
    }

    fn is_empty_value(&self) -> bool {
        !self.on
    }
}

/// How a client's upload goes: the method, and where its data is.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Uplink {
    pub method: String,
    pub data_placement: String,
    pub data_key: String,
    pub chunk_size: u32,
}

/// Where a request carries its session id, and how the id is made.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Session {
    pub placement: String,
    pub key: String,
    pub table: String,
    pub length: u32,
}

/// Where a request carries its sequence number.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Seq {
    pub placement: String,
    pub key: String,
}

/// `download`: where a split session's downlink comes from instead (Xray's
/// `downloadSettings`), and how it is asked for.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
pub struct Download {
    pub server: String,
    pub server_port: u16,
    pub tls: Option<ours_tls_options::OutboundTLSOptions>,
    #[config(flatten)]
    pub xhttp: Config,
}

/// A server's HTTP/2 settings (Xray's `h2Params`); 0 keeps ours.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
pub struct H2Params {
    pub max_concurrent_streams: u32,
    pub stream_window: u32,
    pub connection_window: u32,
    pub max_frame_size: u32,
}

/// `xmux`: how connections are shared between streams.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
pub struct MuxConfig {
    pub max_concurrency: u32,
    pub max_connections: u32,
    pub c_max_reuse_times: u32,
    pub h_keep_alive_period: u32,
    pub h_max_request_times: u32,
    pub h_max_reusable_secs: u32,
}

/// HTTP/2 settings as for the other HTTP/2 transports; a server takes at most 128 streams at
/// once, as Xray's does.
fn h2_config() -> ours_h2::Config {
    ours_h2::Config {
        stream_window: 2 * 1024 * 1024,
        connection_window: 16 * 1024 * 1024,
        max_concurrent_streams: 128,
        ..ours_h2::Config::default()
    }
}

/// What a client's requests of one connection share.
struct Origin {
    host: String,
}

/// A request's header list as HTTP/2 sends it; a packet's bytes are taken from `data` when
/// headers or cookies carry them.
fn request_fields(
    o: &Options,
    origin: &Origin,
    method: &str,
    id: &str,
    seq: Option<u64>,
    data: &mut Option<Vec<u8>>,
) -> ours_h2::Fields {
    let head = o.shape.request(&o.base(origin), method, id, seq, data);
    let mut fields = ours_h2::Fields::new()
        .with(":method", method)
        .with(":scheme", o.scheme())
        .with(":authority", &origin.host)
        .with(":path", &head.target);
    // What the request places replaces a configured header of its name.
    for (name, value) in o
        .headers
        .iter()
        .filter(|(name, _)| !head.headers.iter().any(|(n, _)| n == name.as_str()))
    {
        fields.push(name.as_str().as_bytes(), value.as_bytes());
    }
    for (name, value) in &head.headers {
        fields.push(name.as_bytes(), value.as_bytes());
    }
    fields
}

/// The response that opens a download or a stream.
fn stream_response(o: &Options, extra: &[(String, String)]) -> ours_h2::Fields {
    let mut headers = extra.to_vec();
    headers.extend([
        ("cache-control".into(), "no-store".into()),
        ("x-accel-buffering".into(), "no".into()),
    ]);
    if o.shape.sse() {
        headers.push(("content-type".into(), "text/event-stream".into()));
    }
    go_fields(200, headers, &[], &o.setup.clock())
}

/// An answer with an empty body.
fn status(code: u16, extra: &[(String, String)], clock: &ours_clock::Clock) -> ours_h2::Fields {
    go_fields(code, extra.to_vec(), &[("content-length", "0")], clock)
}

/// Fields as Go's HTTP/2 server writes them: the handler's headers by name, then the ones it
/// adds itself and `date`.
fn go_fields(
    code: u16,
    mut headers: Vec<(String, String)>,
    own: &[(&str, &str)],
    clock: &ours_clock::Clock,
) -> ours_h2::Fields {
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    let mut fields = ours_h2::Fields::new().with(":status", &code.to_string());
    for (name, value) in &headers {
        fields.push(name.as_bytes(), value.as_bytes());
    }
    for (name, value) in own {
        fields.push(name.as_bytes(), value.as_bytes());
    }
    fields.push(b"date", ours_proto::http1::date(clock).as_bytes());
    fields
}

/// What a server's request asks for.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Call {
    /// A browser's CORS preflight.
    Preflight,
    One,
    Down,
    Up,
    Packet(u64),
}

fn bad(s: &str) -> io::Error {
    ours_proto::http1::bad(s)
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Auto,
    Packet,
    Up,
    One,
}
#[derive(Clone)]
struct Options {
    mode: Mode,
    /// What a client in `auto` mode opens: `stream-one` under REALITY, `packet-up` otherwise.
    auto: Mode,
    h2: bool,
    /// HTTP/3 over QUIC.
    h3: bool,
    detect: bool,
    path: String,
    query: String,
    host: String,
    headers: http::HeaderMap,
    post: usize,
    buffered: usize,
    interval: std::time::Duration,
    /// The interval was configured, so it holds even between full requests.
    interval_set: bool,
    shape: meta::Shape,
    xmux: MuxConfig,
    h2_params: H2Params,
    trusted: Vec<ours_codec::types::Prefixable>,
    setup: Setup,
}
impl Options {
    fn new(o: &Config, s: &Setup) -> Result<Arc<Self>, String> {
        let mode = match o.mode.as_str() {
            "" | "auto" => Mode::Auto,
            "packet-up" => Mode::Packet,
            "stream-up" => Mode::Up,
            "stream-one" => Mode::One,
            _ => return Err("invalid XHTTP mode".into()),
        };
        // `auto` picks by the ALPN as Xray does; REALITY is HTTP/2.
        let alpn: Vec<&str> = s.alpn.iter().map(String::as_str).collect();
        let (h2, h3) = match o.http_version.as_str() {
            "" | "auto" if !s.tls => (false, false),
            "" | "auto" if s.reality => (true, false),
            "" | "auto" => (alpn != ["http/1.1"] && alpn != ["h3"], alpn == ["h3"]),
            "1.1" => (false, false),
            "2" => (true, false),
            "3" if !s.tls || s.reality => {
                return Err("XHTTP HTTP/3 needs TLS other than REALITY".into());
            }
            "3" => (false, true),
            _ => return Err("invalid XHTTP HTTP version".into()),
        };
        let (base, query) = o.path.split_once('?').unwrap_or((&o.path, ""));
        if query.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err("invalid XHTTP path query".into());
        }
        let padding = if o.x_padding_bytes == 0 {
            defaults::XHTTP_PADDING_BYTES as usize
        } else {
            o.x_padding_bytes as usize
        };
        let shape = meta::Shape::new(o, o.mode == "packet-up", padding)?;
        let mut path = ours_proto::http1::target(base)?;
        if shape.in_path() && !path.ends_with('/') {
            path.push('/');
        }
        if !o.host.is_empty() {
            http::uri::Authority::try_from(o.host.as_str()).map_err(|e| e.to_string())?;
            if !ours_proto::http1::valid_host(o.host.as_bytes()) {
                return Err(format!("XHTTP invalid host: {:?}", o.host));
            }
        }
        let headers = ours_proto::http1::headers(&o.headers)?;
        for name in [
            "content-length",
            "transfer-encoding",
            "connection",
            "host",
            "content-type",
        ] {
            if headers.contains_key(name) {
                return Err(format!("XHTTP reserved header: {name}"));
            }
        }
        let post = if o.posts.max_bytes == 0 {
            defaults::XHTTP_MAX_EACH_POST_BYTES as usize
        } else {
            o.posts.max_bytes as usize
        };
        let buffered = if o.posts.max_buffered == 0 {
            defaults::XHTTP_MAX_BUFFERED_POSTS as usize
        } else {
            o.posts.max_buffered as usize
        };
        if post > 16 * 1024 * 1024
            || buffered > 1024
            || post.saturating_mul(buffered) > 64 * 1024 * 1024
            || o.x_padding_bytes > 8192
        {
            return Err("XHTTP buffering/header limits exceeded".into());
        }
        if o.xmux.max_concurrency > 0 && o.xmux.max_connections > 0 {
            return Err("max_connections and max_concurrency are mutually exclusive".into());
        }
        if o.xmux.max_concurrency > 65535 || o.xmux.max_connections > 1024 {
            return Err("XHTTP xmux limits exceeded".into());
        }
        let mut xmux = o.xmux.clone();
        if xmux == Default::default() {
            xmux.max_connections = defaults::XHTTP_XMUX_MAX_CONNECTIONS;
            xmux.h_max_request_times = defaults::XHTTP_XMUX_H_MAX_REQUEST_TIMES;
            xmux.h_max_reusable_secs = defaults::XHTTP_XMUX_H_MAX_REUSABLE_SECS;
        }
        Ok(Arc::new(Self {
            mode,
            auto: if s.reality { Mode::One } else { Mode::Packet },
            h2,
            h3,
            detect: !h3 && (o.http_version.is_empty() || o.http_version == "auto"),
            path,
            query: query.into(),
            host: o.host.clone(),
            headers,
            post,
            buffered,
            interval: std::time::Duration::from_millis(if o.posts.min_interval == 0 {
                defaults::XHTTP_MIN_POSTS_INTERVAL_MS.into()
            } else {
                o.posts.min_interval as u64
            }),
            interval_set: o.posts.min_interval != 0,
            shape,
            xmux,
            h2_params: o.h2_params.clone(),
            trusted: o.trusted_proxies.to_vec(),
            setup: s.clone(),
        }))
    }
    fn host(&self, r: &ours_transport_api::Request) -> String {
        if !self.host.is_empty() {
            self.host.clone()
        } else if !self.setup.server_name.is_empty() {
            self.setup.server_name.clone()
        } else {
            r.server.to_string()
        }
    }
    fn origin(&self, r: &ours_transport_api::Request) -> Origin {
        Origin { host: self.host(r) }
    }
    fn scheme(&self) -> &'static str {
        if self.setup.tls { "https" } else { "http" }
    }
    /// The ALPN a client offers.
    fn alpn(&self) -> &'static [&'static str] {
        match (self.h2, self.h3) {
            (_, true) => &["h3"],
            (true, _) => &["h2"],
            _ => &["http/1.1"],
        }
    }
    fn base<'a>(&'a self, origin: &'a Origin) -> meta::Base<'a> {
        meta::Base {
            scheme: self.scheme(),
            host: &origin.host,
            path: &self.path,
            query: &self.query,
        }
    }
    /// A server's HTTP/2 settings: ours, with what `h2_params` sets.
    fn h2_server(&self) -> ours_h2::Config {
        let mut config = h2_config();
        let p = &self.h2_params;
        for (value, field) in [
            (p.max_concurrent_streams, &mut config.max_concurrent_streams),
            (p.stream_window, &mut config.stream_window),
            (p.connection_window, &mut config.connection_window),
            (p.max_frame_size, &mut config.max_frame_size),
        ] {
            if value > 0 {
                *field = value;
            }
        }
        config
    }
    /// What a server's request asks for and of which session, as Xray's server tells, or the
    /// status to refuse it with.
    fn classify(&self, view: &meta::View<'_>, host: &str) -> Result<(Call, String), u16> {
        if !self.host.is_empty() && host != self.host {
            return Err(404);
        }
        let tail = view.path().strip_prefix(self.path.as_str()).ok_or(404u16)?;
        if view.method == "OPTIONS" && view.header("access-control-request-method").is_some() {
            return Ok((Call::Preflight, String::new()));
        }
        if !self.shape.padded(view) {
            return Err(400);
        }
        let (id, seq) = self.shape.meta(view, tail);
        if id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"/?#;,\\\"".contains(&b))
        {
            return Err(400);
        }
        let seq = seq
            .map(|seq| seq.parse::<u64>())
            .transpose()
            .map_err(|_| 400u16)?;
        let call = if id.is_empty() {
            if view.method == "GET"
                || seq.is_some()
                || ![Mode::Auto, Mode::One, Mode::Up].contains(&self.mode)
            {
                return Err(400);
            }
            Call::One
        } else if view.method != "GET" || seq.is_some() {
            match seq {
                None if [Mode::Auto, Mode::Up].contains(&self.mode) => Call::Up,
                Some(seq) if [Mode::Auto, Mode::Packet].contains(&self.mode) => Call::Packet(seq),
                _ => return Err(400),
            }
        } else if self.mode == Mode::One {
            return Err(400);
        } else {
            Call::Down
        };
        Ok((call, id.into_owned()))
    }
}
const KIND: ours_transport_api::Kind<Config> = ours_transport_api::Kind {
    name: "xhttp",
    gives: ours_transport_api::Caps::STREAM,
    client: |o, s| Ok(std::sync::Arc::new(Client::new(o, s)?)),
    server: |o, s| Ok(std::sync::Arc::new(Server::new(o, s)?)),
};

/// `posts` of packet-up, `padding` and `xmux` as the native configuration writes them: Xray's
/// prefixes become blocks, and its intervals in milliseconds or seconds are durations.
const POSTS: &[(&str, &str)] = &[
    ("max_bytes", "sc_max_each_post_bytes"),
    ("max_buffered", "sc_max_buffered_posts"),
    ("min_interval", "sc_min_posts_interval_ms"),
];
const PADDING_OBFS: &[(&str, &str)] = &[
    ("key", "x_padding_key"),
    ("header", "x_padding_header"),
    ("placement", "x_padding_placement"),
    ("method", "x_padding_method"),
];
const UPLINK: &[(&str, &str)] = &[
    ("method", "uplink_http_method"),
    ("data_placement", "uplink_data_placement"),
    ("data_key", "uplink_data_key"),
    ("chunk_size", "uplink_chunk_size"),
];
const SESSION: &[(&str, &str)] = &[
    ("placement", "session_id_placement"),
    ("key", "session_id_key"),
    ("table", "session_id_table"),
    ("length", "session_id_length"),
];
const SEQ: &[(&str, &str)] = &[("placement", "seq_placement"), ("key", "seq_key")];
const XMUX: &[(&str, &str)] = &[
    ("max_concurrency", "max_concurrency"),
    ("max_connections", "max_connections"),
    ("max_reuse_times", "c_max_reuse_times"),
    ("max_request_times", "h_max_request_times"),
    ("max_reusable", "h_max_reusable_secs"),
    ("keep_alive_period", "h_keep_alive_period"),
];

/// The `download` block as [`Download`] reads it: `server: host:port` apart, the `tls` block
/// in sing-box's shape, the rest as this transport's.
fn download(node: &ours_json::Node) -> ours_codec::Result<ours_json::Node> {
    use ours_config::{error, members, split_address};
    use ours_json::{Node, Value};
    let mut fields = members(node, "download")?;
    if let Some(member) = fields.iter().find(|member| member.key == "download") {
        return Err(error(
            member.key_span,
            "download: a download has no download of its own",
        ));
    }
    split_address(&mut fields, "server", "server_port", false)?;
    if !fields.iter().any(|member| member.key == "server") {
        return Err(error(node.span, "download: `server` is required"));
    }
    let (own, rest): (Vec<_>, Vec<_>) = fields
        .into_iter()
        .partition(|member| ["server", "server_port", "tls"].contains(&member.key.as_str()));
    let mut out = Vec::with_capacity(own.len() + rest.len());
    for mut member in own {
        if member.key == "tls" {
            member.value = ours_tls_options::block::checked(&member.value, false)?;
        }
        out.push(member);
    }
    let Value::Object(rest) = native(&Node {
        value: Value::Object(rest),
        span: node.span,
    })?
    .value
    else {
        unreachable!("native gives an object")
    };
    out.extend(rest);
    Ok(Node {
        value: Value::Object(out),
        span: node.span,
    })
}

/// The block in the shape of the option type.
fn native(node: &ours_json::Node) -> ours_codec::Result<ours_json::Node> {
    use ours_config::{error, flat, members, nested};
    use ours_json::{Member, Node, Value};
    let mut fields = members(node, "xhttp")?;
    if let Some(member) = fields.iter_mut().find(|member| member.key == "download") {
        member.value = download(&member.value)?;
    }
    flat(
        &fields,
        &[
            ("x_padding_bytes", "`padding` here"),
            ("h2_params", "`h2` here"),
            ("x_padding_obfs_mode", "the `padding_obfs` block"),
        ],
    )?;
    for (block, names) in [
        ("posts", POSTS),
        ("padding_obfs", PADDING_OBFS),
        ("uplink", UPLINK),
        ("session", SESSION),
        ("seq", SEQ),
    ] {
        nested(&fields, block, names)?;
    }
    // A duration in the unit Xray counts it in.
    let unit = |member: &mut Member, nanos: i64| -> ours_codec::Result<()> {
        let Value::String(text) = &member.value.value else {
            return Err(error(
                member.value.span,
                format!("{}: a duration, as `30s`", member.key),
            ));
        };
        let parsed = ours_codec::types::Duration::parse(text)
            .map_err(|message| error(member.value.span, message))?;
        let count = u64::try_from(parsed.as_nanos() / nanos)
            .map_err(|_| error(member.value.span, "a positive duration"))?;
        member.value.value = Value::Number(ours_json::Number::from(count));
        Ok(())
    };
    if let Some(member) = fields.iter_mut().find(|member| member.key == "posts")
        && let Value::Object(posts) = &mut member.value.value
        && let Some(field) = posts.iter_mut().find(|field| field.key == "min_interval")
    {
        unit(field, 1_000_000)?;
    }
    if let Some(member) = fields.iter_mut().find(|member| member.key == "xmux") {
        let mut xmux = members(&member.value, "xmux")?;
        if let Some(field) = xmux.iter().find(|field| {
            XMUX.iter()
                .any(|(key, name)| *name == field.key && key != name)
        }) {
            let (key, _) = XMUX
                .iter()
                .find(|(_, name)| *name == field.key)
                .expect("found");
            return Err(error(
                field.key_span,
                format!("xmux: `{}` is `{key}`", field.key),
            ));
        }
        for field in &mut xmux {
            let Some((_, name)) = XMUX.iter().find(|(key, _)| *key == field.key) else {
                let expected: Vec<&str> = XMUX.iter().map(|(key, _)| *key).collect();
                return Err(error(
                    field.key_span,
                    ours_codec::suggest::unknown_field("xmux", &field.key, &expected),
                ));
            };
            field.key = name.to_string();
            if field.key == "h_max_reusable_secs" || field.key == "h_keep_alive_period" {
                unit(field, 1_000_000_000)?;
            }
        }
        member.value = Node {
            value: Value::Object(xmux),
            span: member.value.span,
        };
    }
    Ok(Node {
        value: Value::Object(fields),
        span: node.span,
    })
}

fn schema() -> ours_json::Value {
    use ours_config::schema::{block, fields_of, replaced};
    let names = |pairs: &[(&str, &str)]| pairs.iter().map(|(key, _)| key.to_string()).collect();
    let mut part = block(fields_of::<Config>(&[]));
    for (name, fields) in [
        ("posts", fields_of::<Posts>(&[])),
        ("padding_obfs", fields_of::<PaddingObfs>(&[])),
        ("uplink", fields_of::<Uplink>(&[])),
        ("session", fields_of::<Session>(&[])),
        ("seq", fields_of::<Seq>(&[])),
    ] {
        part = replaced(part, &[], name, block(fields));
    }
    let part = replaced(part, &[], "padding", ours_config::schema::any());
    let part = replaced(part, &[], "h2", block(fields_of::<H2Params>(&[])));
    let part = replaced(part, &[], "download", ours_config::schema::any());
    replaced(part, &[], "xmux", block(names(XMUX)))
}

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "transport-xhttp",
    requires: &["transport", "tls"],
    provides: &[
        ours_api::Provide::Block {
            block: "transport",
            key: "xhttp",
            decode: |node| ours_transport_api::variant::decode(&native(node)?, &KIND),
        },
        ours_api::Provide::Schema {
            name: "transport.xhttp",
            schema: |_| schema(),
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    /// A client in `auto` mode opens one stream under REALITY and uploads in packets otherwise,
    /// as Xray's client picks.
    #[test]
    fn auto_follows_reality() {
        let reality = Setup {
            tls: true,
            reality: true,
            ..Setup::default()
        };
        assert_eq!(
            Options::new(&Config::default(), &reality).unwrap().auto,
            Mode::One
        );
        assert_eq!(
            Options::new(&Config::default(), &Setup::default())
                .unwrap()
                .auto,
            Mode::Packet
        );
    }

    #[test]
    fn hosts_the_server_would_refuse_are_refused() {
        for (host, ok) in [("cdn.example:443", true), ("a@b", false), ("a\"b", false)] {
            let config = Config {
                host: host.into(),
                ..Config::default()
            };
            assert_eq!(
                Options::new(&config, &Setup::default()).is_ok(),
                ok,
                "{host:?}"
            );
        }
    }

    /// The native blocks become Xray's settings, and the flat names point at their blocks.
    #[test]
    fn native_blocks_set_the_request_shape() {
        let node = ours_json::parse(br#"{"mode": "packet-up", "padding_obfs": {"placement": "header", "method": "tokenish"}, "uplink": {"method": "put", "data_placement": "cookie"}, "session": {"placement": "header", "key": "S"}, "seq": {"placement": "query"}, "h2": {"max_concurrent_streams": 7}}"#).unwrap();
        let decoded = ours_api::config::Decoded::of::<Config>(&native(&node).unwrap()).unwrap();
        let config: std::sync::Arc<Config> = decoded.value.downcast().unwrap();
        assert!(config.padding_obfs.on);
        assert_eq!(
            (
                config.padding_obfs.placement.as_str(),
                config.uplink.method.as_str(),
                config.session.key.as_str()
            ),
            ("header", "put", "S")
        );
        assert_eq!(config.h2_params.max_concurrent_streams, 7);
        let options = Options::new(&config, &Setup::default()).unwrap();
        assert_eq!(
            (
                options.shape.method.as_str(),
                options.h2_server().max_concurrent_streams
            ),
            ("PUT", 7)
        );
        for flat in [
            r#"{"uplink_http_method": "PUT"}"#,
            r#"{"x_padding_obfs_mode": true}"#,
            r#"{"h2_params": {}}"#,
        ] {
            assert!(
                native(&ours_json::parse(flat.as_bytes()).unwrap()).is_err(),
                "{flat}"
            );
        }
    }
}
