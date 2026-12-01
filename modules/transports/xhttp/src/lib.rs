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
    pub sc_max_each_post_bytes: u32,
    pub sc_max_buffered_posts: u32,
    pub sc_min_posts_interval_ms: u32,
    pub x_padding_bytes: u32,
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub uplink_http_method: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub uplink_chunk_size: u32,
    pub session_id_placement: String,
    pub session_id_key: String,
    pub session_id_table: String,
    pub session_id_length: u32,
    pub seq_placement: String,
    pub seq_key: String,
    pub no_grpc_header: bool,
    pub no_sse_header: bool,
    pub h2_params: H2Params,
    /// A [`Download`] as written, read when a client is built.
    pub download: ours_codec::types::RawJson,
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
        let post = if o.sc_max_each_post_bytes == 0 {
            defaults::XHTTP_MAX_EACH_POST_BYTES as usize
        } else {
            o.sc_max_each_post_bytes as usize
        };
        let buffered = if o.sc_max_buffered_posts == 0 {
            defaults::XHTTP_MAX_BUFFERED_POSTS as usize
        } else {
            o.sc_max_buffered_posts as usize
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
            interval: std::time::Duration::from_millis(if o.sc_min_posts_interval_ms == 0 {
                defaults::XHTTP_MIN_POSTS_INTERVAL_MS.into()
            } else {
                o.sc_min_posts_interval_ms as u64
            }),
            interval_set: o.sc_min_posts_interval_ms != 0,
            shape,
            xmux,
            h2_params: o.h2_params.clone(),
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
            member.value = ours_tls_options::block::lowered(&member.value, false)?;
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
    use ours_config::{error, members, rename, ungroup};
    use ours_json::{Member, Node, Value};
    let mut fields = members(node, "xhttp")?;
    if let Some(member) = fields.iter_mut().find(|member| member.key == "download") {
        member.value = download(&member.value)?;
    }
    rename(
        &mut fields,
        &[("padding", "x_padding_bytes"), ("h2", "h2_params")],
    )?;
    ungroup(&mut fields, "posts", POSTS, None)?;
    if let Some(at) = fields
        .iter()
        .position(|member| member.key == "x_padding_obfs_mode")
    {
        return Err(error(
            fields[at].key_span,
            "`x_padding_obfs_mode` is the `padding_obfs` block",
        ));
    }
    if fields.iter().any(|member| member.key == "padding_obfs") {
        fields.push(Member::new("x_padding_obfs_mode", Value::Bool(true)));
    }
    ungroup(&mut fields, "padding_obfs", PADDING_OBFS, None)?;
    ungroup(&mut fields, "uplink", UPLINK, None)?;
    ungroup(&mut fields, "session", SESSION, None)?;
    ungroup(&mut fields, "seq", SEQ, None)?;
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
    if let Some(member) = fields
        .iter_mut()
        .find(|member| member.key == "sc_min_posts_interval_ms")
    {
        unit(member, 1_000_000)?;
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
    use ours_config::schema::{block, fields_of, grouped, replaced};
    let names = |pairs: &[(&str, &str)]| pairs.iter().map(|(key, _)| key.to_string()).collect();
    let mut part = grouped(
        block(fields_of::<Config>(&["x_padding_obfs_mode"])),
        "posts",
        POSTS,
        false,
    );
    for (name, fields) in [
        ("padding_obfs", PADDING_OBFS),
        ("uplink", UPLINK),
        ("session", SESSION),
        ("seq", SEQ),
    ] {
        part = grouped(part, name, fields, false);
    }
    let part = replaced(
        part,
        &["x_padding_bytes"],
        "padding",
        ours_config::schema::any(),
    );
    let part = replaced(
        part,
        &["h2_params"],
        "h2",
        block(fields_of::<H2Params>(&[])),
    );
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
        assert!(config.x_padding_obfs_mode);
        assert_eq!(
            (
                config.x_padding_placement.as_str(),
                config.uplink_http_method.as_str(),
                config.session_id_key.as_str()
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
