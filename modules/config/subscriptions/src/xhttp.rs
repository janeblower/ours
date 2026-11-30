//! XHTTP settings as Xray writes them: its `xhttpSettings`, and a share link's `extra`. The
//! client must ask for exactly what the server serves, so a setting that changes the request and
//! has no counterpart here leaves the server out.

use ours_json::{Member, Value};

use crate::json::{Object, Transport};

/// Xray's request settings and where they go here: a block and its member, or a member of the
/// transport itself when the block is empty.
const REQUEST_SETTINGS: &[(&str, &str, &str)] = &[
    ("uplinkHTTPMethod", "uplink", "method"),
    ("uplinkDataPlacement", "uplink", "data_placement"),
    ("uplinkDataKey", "uplink", "data_key"),
    ("sessionIDPlacement", "session", "placement"),
    ("sessionPlacement", "session", "placement"),
    ("sessionIDKey", "session", "key"),
    ("sessionKey", "session", "key"),
    ("sessionIDTable", "session", "table"),
    ("seqPlacement", "seq", "placement"),
    ("seqKey", "seq", "key"),
];

/// The padding's settings in obfuscation mode; without it Xray ignores them.
const PADDING_SETTINGS: &[(&str, &str)] = &[
    ("xPaddingKey", "key"),
    ("xPaddingHeader", "header"),
    ("xPaddingPlacement", "placement"),
    ("xPaddingMethod", "method"),
];

/// Settings of the server, or of a client's QUIC, which do not change what is asked for.
const IGNORED: &[&str] = &[
    "scStreamUpServerSecs",
    "serverMaxHeaderBytes",
    "maxHeaderBytes",
    "trustedXForwardedFor",
    "congestionController",
    "cwnd",
    "h2Params",
];

/// One leg's XHTTP settings.
#[derive(Clone, Debug, Default)]
pub struct Settings {
    pub host: String,
    pub path: String,
    pub mode: String,
    members: Vec<Member>,
}

impl Settings {
    /// Xray's `xhttpSettings`: when `extra` is there it replaces everything but the host, the
    /// path and the mode.
    #[cfg(any(feature = "xray", feature = "clash"))]
    pub fn from_object(value: &Value) -> Result<Settings, String> {
        let mut settings = Settings::read(value)?;
        if let Some(extra) = settings.take("extra") {
            let extra = match extra {
                // A share link carries the same object as a string.
                Value::String(text) => {
                    ours_json::parse(text.as_bytes())
                        .map_err(|error| format!("invalid XHTTP extra: {}", error.message))?
                        .value
                }
                other => other,
            };
            let mut replaced =
                Settings::read(&extra).map_err(|error| format!("invalid XHTTP extra: {error}"))?;
            replaced.take("extra");
            replaced.host = settings.host;
            replaced.path = settings.path;
            replaced.mode = settings.mode;
            settings = replaced;
        }
        Ok(settings)
    }

    /// A share link's settings: its host, path and mode, and the rest from `extra`, verbatim,
    /// in base64 or as a JSON string.
    #[cfg(feature = "links")]
    pub fn from_link(host: &str, path: &str, mode: &str, extra: &str) -> Result<Settings, String> {
        let mut content = extra.trim().to_string();
        if let Ok(node) = ours_json::parse(content.as_bytes())
            && let Value::String(quoted) = node.value
        {
            content = quoted.trim().to_string();
        }
        if content.starts_with('%')
            && let Some(unescaped) = crate::url::query_unescape(&content)
        {
            // Escaped twice by some generators.
            content = unescaped.trim().to_string();
        }
        if let Some(decoded) = crate::decode_base64(&content) {
            content = String::from_utf8_lossy(&decoded).into_owned();
        }
        let mut settings = if content.is_empty() {
            Settings::default()
        } else {
            let value = ours_json::parse(content.as_bytes())
                .map_err(|error| format!("invalid XHTTP extra: {}", error.message))?
                .value;
            Settings::read(&value).map_err(|error| format!("invalid XHTTP extra: {error}"))?
        };
        settings.take("extra");
        settings.host = host.to_string();
        settings.path = path.to_string();
        settings.mode = mode.to_string();
        Ok(settings)
    }

    fn read(value: &Value) -> Result<Settings, String> {
        let Value::Object(members) = value else {
            return Err("expected an object".to_string());
        };
        let mut settings = Settings {
            members: members.clone(),
            ..Settings::default()
        };
        settings.host = settings.take_string("host");
        settings.path = settings.take_string("path");
        settings.mode = settings.take_string("mode");
        Ok(settings)
    }

    fn take(&mut self, key: &str) -> Option<Value> {
        let index = self.members.iter().position(|member| member.key == key)?;
        Some(self.members.remove(index).value.value)
    }

    fn take_string(&mut self, key: &str) -> String {
        match self.take(key) {
            Some(Value::String(text)) => text,
            _ => String::new(),
        }
    }

    /// The transport of these settings.
    pub fn transport(mut self) -> Result<Transport, String> {
        let download = match self.take("downloadSettings") {
            Some(download) if !is_empty(&download) => Some(download_settings(&download)?),
            _ => None,
        };
        let mut blocks: Vec<(&str, Object)> = vec![
            ("uplink", Object::new()),
            ("session", Object::new()),
            ("seq", Object::new()),
        ];
        for (key, block, member) in REQUEST_SETTINGS {
            if let Some(value) = self.take(key) {
                let (_, object) = blocks
                    .iter_mut()
                    .find(|(name, _)| name == block)
                    .expect("a known block");
                *object = std::mem::take(object).string(member, &scalar(&value));
            }
        }
        if let Some(value) = self.take("uplinkChunkSize") {
            let (_, uplink) = &mut blocks[0];
            *uplink = std::mem::take(uplink).number("chunk_size", range_start(&value)?);
        }
        if let Some(value) = self.take("sessionIDLength") {
            // The longest IDs: the table must leave enough of them.
            let (_, session) = &mut blocks[1];
            *session = std::mem::take(session).number("length", range_end(&value)?);
        }
        let obfs = self
            .take("xPaddingObfsMode")
            .is_some_and(|value| truthy(&value));
        let mut padding = Object::new();
        for (key, member) in PADDING_SETTINGS {
            if let Some(value) = self.take(key) {
                padding = padding.string(member, &scalar(&value));
            }
        }
        let no_grpc = self
            .take("noGRPCHeader")
            .is_some_and(|value| truthy(&value));
        let no_sse = self.take("noSSEHeader").is_some_and(|value| truthy(&value));
        for key in IGNORED {
            self.take(key);
        }
        // v2rayA writes the modes with `_`.
        let mode = self.mode.to_lowercase().replace('_', "-");
        let mut transport = Object::new()
            .string("host", &self.host)
            .string("path", &self.path)
            .string("mode", &mode)
            .flag("no_grpc_header", no_grpc)
            .flag("no_sse_header", no_sse);
        if obfs {
            transport = transport.block("padding_obfs", Some(padding));
        }
        for (name, block) in blocks {
            if !block.is_empty() {
                transport = transport.object(name, Some(block));
            }
        }
        if let Some(Value::Object(headers)) = self.take("headers")
            && !headers.is_empty()
        {
            let headers: Vec<Member> = headers
                .into_iter()
                .map(|header| Member::new(header.key, Value::String(scalar(&header.value.value))))
                .collect();
            transport.insert("headers", Value::Object(headers));
        }
        let mut posts = Object::new();
        if let Some(value) = self.take("scMaxEachPostBytes") {
            posts = posts.number("max_bytes", range_start(&value)?);
        }
        if let Some(value) = self.take("scMinPostsIntervalMs") {
            let millis = range_start(&value)?;
            if millis != 0 {
                posts = posts.string("min_interval", &format!("{millis}ms"));
            }
        }
        if let Some(value) = self.take("xPaddingBytes") {
            transport = transport.number("padding", range_start(&value)?);
        }
        let buffered = [
            self.take("scMaxBufferedPosts"),
            self.take("scMaxConcurrentPosts"),
        ];
        let mut limit = 0;
        for value in buffered.iter().flatten() {
            let value = range_start(value)?;
            if value != 0 && limit != 0 && value != limit {
                return Err("conflicting XHTTP buffered post limit".to_string());
            }
            if value != 0 {
                limit = value;
            }
        }
        posts = posts.number("max_buffered", limit);
        if !posts.is_empty() {
            transport = transport.object("posts", Some(posts));
        }
        if let Some(xmux) = self.take("xmux") {
            let Value::Object(fields) = xmux else {
                return Err("XHTTP xmux: expected an object".to_string());
            };
            let mut options = Object::new();
            for field in fields {
                let value = range_start(&field.value.value)?;
                options = match field.key.as_str() {
                    "maxConcurrency" => options.number("max_concurrency", value),
                    "maxConnections" => options.number("max_connections", value),
                    "cMaxReuseTimes" => options.number("max_reuse_times", value),
                    "hMaxRequestTimes" => options.number("max_request_times", value),
                    "hMaxReusableSecs" if value != 0 => {
                        options.string("max_reusable", &format!("{value}s"))
                    }
                    "hKeepAlivePeriod" if value != 0 => {
                        options.string("keep_alive_period", &format!("{value}s"))
                    }
                    _ => continue,
                };
            }
            if !options.is_empty() {
                transport = transport.object("xmux", Some(options));
            }
        }
        if let Some(member) = self.members.first() {
            return Err(format!("XHTTP {} is not supported", member.key));
        }
        Ok(Transport::new(
            "xhttp",
            transport.object("download", download),
        ))
    }
}

/// `downloadSettings`, a stream of its own: the server and its TLS, and its XHTTP settings.
#[cfg(feature = "xray")]
fn download_settings(stream: &Value) -> Result<Object, String> {
    let get = |key: &str| match stream {
        Value::Object(members) => members
            .iter()
            .find(|member| member.key == key)
            .map(|member| &member.value.value),
        _ => None,
    };
    let network = get("network")
        .map(scalar)
        .unwrap_or_default()
        .to_lowercase();
    if !["", "xhttp", "splithttp"].contains(&network.as_str()) {
        return Err(format!("XHTTP download over {network} is not supported"));
    }
    let address = get("address").map(scalar).unwrap_or_default();
    let port = get("port").map(scalar).unwrap_or_default();
    if address.is_empty() || port.parse::<u16>().is_err() {
        return Err("XHTTP download settings without an address and a port".to_string());
    }
    let server = if address.contains(':') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    };
    let mut download = Object::new().string("server", &server);
    if let Some(mut tls) = crate::xray::tls(stream)? {
        let h3 = matches!(tls.get("alpn"), Some(Value::Array(items)) if matches!(items.as_slice(), [only] if matches!(&only.value, Value::String(protocol) if protocol == "h3")));
        // uTLS shapes TLS over TCP; Xray's HTTP/3 does without it.
        if h3 && tls.get("reality").is_none() {
            tls.remove("utls");
        }
        download = download.object("tls", Some(tls));
    }
    let settings = get("xhttpSettings")
        .or_else(|| get("splithttpSettings"))
        .cloned()
        .unwrap_or(Value::Object(Vec::new()));
    let leg = Settings::from_object(&settings)?.transport()?;
    if leg.options.get("download").is_some() {
        return Err("XHTTP download settings of a download".to_string());
    }
    let Value::Object(members) = leg.options.into_value() else {
        unreachable!("an object")
    };
    for member in members {
        download.insert(&member.key, member.value.value);
    }
    Ok(download)
}

#[cfg(not(feature = "xray"))]
fn download_settings(_stream: &Value) -> Result<Object, String> {
    Err("XHTTP download settings need the Xray format".to_string())
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.trim().to_string(),
        Value::Number(number) => number.as_str().to_string(),
        Value::Bool(flag) => flag.to_string(),
        _ => String::new(),
    }
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Bool(flag) => *flag,
        Value::String(text) => matches!(
            text.trim().to_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Value::Number(number) => number.as_str() != "0",
        _ => false,
    }
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Object(members) => members.is_empty(),
        Value::String(text) => text.is_empty(),
        _ => false,
    }
}

/// A limit Xray writes as a number, `"from-to"` or `{from, to}`; the limits here are one value,
/// and the lower end is one the server accepts.
fn range_start(value: &Value) -> Result<i64, String> {
    range_part(value, false)
}

/// The upper end of a range Xray writes.
fn range_end(value: &Value) -> Result<i64, String> {
    range_part(value, true)
}

fn range_part(value: &Value, end: bool) -> Result<i64, String> {
    let text = match value {
        Value::Number(number) => number.as_str().to_string(),
        Value::String(text) => {
            let mut parts = text.split('-');
            let first = parts.next().unwrap_or("");
            if end {
                parts.next().unwrap_or(first)
            } else {
                first
            }
            .trim()
            .to_string()
        }
        Value::Object(members) => {
            let find = |key: &str| {
                members
                    .iter()
                    .find(|member| member.key == key)
                    .map(|member| scalar(&member.value.value))
            };
            if end {
                find("to")
                    .filter(|to| !to.is_empty() && to != "0")
                    .or_else(|| find("from"))
            } else {
                find("from")
            }
            .unwrap_or_default()
        }
        Value::Null => return Ok(0),
        _ => return Err("invalid XHTTP range".to_string()),
    };
    if text.is_empty() {
        return Ok(0);
    }
    text.parse::<f64>()
        .ok()
        .filter(|number| *number >= 0.0 && number.fract() == 0.0)
        .map(|number| number as i64)
        .ok_or_else(|| format!("invalid XHTTP range: {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "xray", feature = "clash"))]
    #[test]
    fn extra_replaces_all_but_host_path_and_mode() {
        let value = ours_json::parse(br#"{"host":"h","path":"/p","mode":"packet_up","scMaxEachPostBytes":100,"extra":{"xPaddingBytes":"100-1000","host":"ignored"}}"#).unwrap().value;
        let transport = Settings::from_object(&value).unwrap().transport().unwrap();
        assert_eq!(transport.options.get_str("mode"), Some("packet-up"));
        assert_eq!(transport.options.get_str("host"), Some("h"));
        assert!(transport.options.get("posts").is_none());
        assert!(transport.options.get("padding").is_some());
    }

    #[cfg(feature = "links")]
    #[test]
    fn request_settings_become_their_blocks() {
        let extra = r#"{"xPaddingObfsMode":true,"xPaddingKey":"_dc","xPaddingMethod":"tokenish","uplinkHTTPMethod":"PUT","uplinkDataPlacement":"header","uplinkChunkSize":"100-200","sessionIDPlacement":"query","sessionIDTable":"hex","sessionIDLength":"8-12","seqKey":"n","noGRPCHeader":true,"h2Params":{"MaxConcurrentStreams":9}}"#;
        let transport = Settings::from_link("", "/", "packet-up", extra)
            .unwrap()
            .transport()
            .unwrap();
        let block = |name: &str| match transport.options.get(name) {
            Some(Value::Object(members)) => members
                .iter()
                .map(|m| format!("{}={}", m.key, scalar(&m.value.value)))
                .collect::<Vec<_>>()
                .join(","),
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(block("padding_obfs"), "key=_dc,method=tokenish");
        assert_eq!(
            block("uplink"),
            "method=PUT,data_placement=header,chunk_size=100"
        );
        assert_eq!(block("session"), "placement=query,table=hex,length=12");
        assert_eq!(block("seq"), "key=n");
        assert_eq!(
            transport.options.get("no_grpc_header"),
            Some(&Value::Bool(true))
        );
        let plain = Settings::from_link(
            "",
            "/",
            "auto",
            r#"{"xPaddingKey":"_dc","noGRPCHeader":false}"#,
        )
        .unwrap()
        .transport()
        .unwrap();
        assert!(
            plain.options.get("padding_obfs").is_none()
                && plain.options.get("no_grpc_header").is_none()
        );
    }

    #[cfg(feature = "xray")]
    #[test]
    fn download_settings_become_the_download_block() {
        let value = ours_json::parse(br#"{"path":"/up","mode":"packet-up","downloadSettings":{"address":"cdn.example.test","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"cdn.example.test","alpn":["h3"],"fingerprint":"chrome"},"xhttpSettings":{"path":"/down","xPaddingBytes":"200-300"}}}"#).unwrap().value;
        let transport = Settings::from_object(&value).unwrap().transport().unwrap();
        let Some(Value::Object(download)) = transport.options.get("download") else {
            panic!("{:?}", transport.options)
        };
        let member = |key: &str| {
            download
                .iter()
                .find(|m| m.key == key)
                .map(|m| m.value.value.clone())
        };
        assert_eq!(
            member("server"),
            Some(Value::String("cdn.example.test:443".into()))
        );
        assert_eq!(member("path"), Some(Value::String("/down".into())));
        let Some(Value::Object(tls)) = member("tls") else {
            panic!("{download:?}")
        };
        assert!(
            tls.iter().any(|m| m.key == "sni") && !tls.iter().any(|m| m.key == "utls"),
            "{tls:?}"
        );
        let refused =
            ours_json::parse(br#"{"downloadSettings":{"address":"a","port":1,"network":"ws"}}"#)
                .unwrap()
                .value;
        assert!(
            Settings::from_object(&refused)
                .unwrap()
                .transport()
                .is_err()
        );
    }
}
