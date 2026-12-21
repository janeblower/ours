use ours_json::{Member, Node, Value};

use ours_codec::types::{Duration, HttpHeader, IpAddr, Listable};
use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct, encode_struct, goany, typed};
use ours_config::options::{
    DialerOptions, DomainResolveOptions, ListenOptions, NetworkList, QUICOptions, ServerOptions,
};
use ours_http_config::HTTPClientOptions;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Hysteria2InboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub up_mbps: i64,
    pub down_mbps: i64,
    pub obfs: Hysteria2Obfs,
    pub users: Vec<Hysteria2User>,
    pub ignore_client_bandwidth: bool,
    pub quic: QUICOptions,
    pub masquerade: Option<Hysteria2Masquerade>,
    pub bbr_profile: String,
    pub brutal_debug: bool,
    pub realm: Option<Hysteria2InboundRealm>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Hysteria2Realm {
    #[config(always)]
    pub server_url: String,
    pub token: String,
    #[config(always)]
    pub realm_id: String,
    #[config(always)]
    pub stun_servers: Listable<String>,
    pub ip_version: i64,
    pub port_mapping: Option<Hysteria2RealmPortMapping>,
    pub http_client: Option<HTTPClientOptions>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Hysteria2RealmPortMapping {
    pub enabled: bool,
    pub timeout: Duration,
    pub lifetime: Duration,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Hysteria2InboundRealm {
    #[config(flatten)]
    pub realm: Hysteria2Realm,
    pub stun_domain_resolver: Option<DomainResolveOptions>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Hysteria2ObfsGecko {
    pub min_packet_size: i64,
    pub max_packet_size: i64,
}

/// What salamander has beside its password: nothing, so any other key is a typo.
#[derive(Options, Default)]
struct NoOptions {}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct Hysteria2Obfs {
    #[config(rename = "type")]
    pub type_name: String,
    pub password: String,
    #[config(skip)]
    pub gecko_options: Hysteria2ObfsGecko,
}

impl Decode for Hysteria2Obfs {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let node = &typed_by_key(node)?;
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        match self.type_name.as_str() {
            "salamander" => typed::decode_excluded::<Hysteria2Obfs, _>(&mut NoOptions {}, node, cx),
            "gecko" => {
                typed::decode_excluded::<Hysteria2Obfs, _>(&mut self.gecko_options, node, cx)
            }
            other => Err(cx.error(node, format_args!("unknown obfs type: {other}"))),
        }
    }
}

/// `{<kind>: {…}}`, the kind written as the key as everywhere else, as `{type: <kind>, …}`.
fn typed_by_key(node: &Node) -> Result<Node> {
    use ours_config::{error, members};
    let no_type = |fields: &[Member]| match fields.iter().find(|field| field.key == "type") {
        Some(field) => Err(error(
            field.key_span,
            "obfs: the kind is the key, no `type`",
        )),
        None => Ok(()),
    };
    let written = members(node, "obfs")?;
    no_type(&written)?;
    let [kind] = written
        .try_into()
        .map_err(|_| error(node.span, "obfs: one kind expected, as `obfs: {<kind>: …}`"))?;
    let mut fields = members(&kind.value, &kind.key)?;
    no_type(&fields)?;
    fields.insert(
        0,
        Member {
            key: "type".to_string(),
            key_span: kind.key_span,
            value: Node {
                value: Value::String(kind.key.clone()),
                span: kind.key_span,
            },
        },
    );
    Ok(Node {
        value: Value::Object(fields),
        span: node.span,
    })
}

impl Encode for Hysteria2Obfs {
    fn encode(&self) -> Value {
        let mut fields = match encode_struct(self) {
            Value::Object(fields) => fields,
            _ => Vec::new(),
        };
        fields.retain(|field| field.key != "type");
        if self.type_name == "gecko"
            && let Value::Object(gecko) = self.gecko_options.encode()
        {
            fields.extend(gecko);
        }
        Value::Object(vec![Member::new(&self.type_name, Value::Object(fields))])
    }

    fn is_empty_value(&self) -> bool {
        self.type_name.is_empty()
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Hysteria2User {
    pub name: String,
    pub password: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct Hysteria2Masquerade {
    #[config(rename = "type")]
    pub type_name: String,
    #[config(skip)]
    pub file_options: Hysteria2MasqueradeFile,
    #[config(skip)]
    pub proxy_options: Hysteria2MasqueradeProxy,
    #[config(skip)]
    pub string_options: Hysteria2MasqueradeString,
}

impl Decode for Hysteria2Masquerade {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        if let Value::String(text) = &node.value {
            let (scheme, path) = parse_url(text).map_err(|message| {
                cx.error(node, format_args!("invalid masquerade URL: {message}"))
            })?;
            match scheme.as_str() {
                "file" => {
                    self.type_name = "file".to_string();
                    self.file_options.directory = path;
                }
                "http" | "https" => {
                    self.type_name = "proxy".to_string();
                    self.proxy_options.url = text.clone();
                }
                _ => {
                    return Err(cx.error(
                        node,
                        format_args!("unknown masquerade URL scheme: {scheme}"),
                    ));
                }
            }
            return Ok(());
        }
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        match self.type_name.as_str() {
            "file" => {
                typed::decode_excluded::<Hysteria2Masquerade, _>(&mut self.file_options, node, cx)
            }
            "proxy" => {
                typed::decode_excluded::<Hysteria2Masquerade, _>(&mut self.proxy_options, node, cx)
            }
            "string" => {
                typed::decode_excluded::<Hysteria2Masquerade, _>(&mut self.string_options, node, cx)
            }
            other => Err(cx.error(node, format_args!("unknown masquerade type: {other}"))),
        }
    }
}

impl Encode for Hysteria2Masquerade {
    fn encode(&self) -> Value {
        let options = match self.type_name.as_str() {
            "file" => self.file_options.encode(),
            "proxy" => self.proxy_options.encode(),
            "string" => self.string_options.encode(),
            _ => return encode_struct(self),
        };
        goany::merge([encode_struct(self), options])
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Hysteria2MasqueradeFile {
    #[config(always)]
    pub directory: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Hysteria2MasqueradeProxy {
    #[config(always)]
    pub url: String,
    pub rewrite_host: bool,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Hysteria2MasqueradeString {
    pub status_code: i64,
    pub headers: HttpHeader,
    #[config(always)]
    pub content: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Hysteria2OutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    pub hop: Hop,
    pub up_mbps: i64,
    pub down_mbps: i64,
    pub obfs: Hysteria2Obfs,
    pub password: String,
    pub network: NetworkList,
    pub quic: QUICOptions,
    pub bbr_profile: String,
    pub brutal_debug: bool,
    pub disable_chrome_parrot: bool,
    pub realm: Option<Hysteria2Realm>,
}

/// The scheme and unescaped path Go's `url.Parse` finds in `raw`, or its error.
fn parse_url(raw: &str) -> Result<(String, String), String> {
    let prefix = |text: &str| format!("parse {}: ", quote(text));
    let (url, fragment) = raw
        .split_once('#')
        .map_or((raw, None), |(url, fragment)| (url, Some(fragment)));
    let (scheme, path) = parse_url_part(url).map_err(|message| prefix(url) + &message)?;
    if let Some(fragment) = fragment {
        unescape(fragment, Encoding::Fragment).map_err(|message| prefix(raw) + &message)?;
    }
    Ok((scheme, path))
}

fn parse_url_part(raw: &str) -> Result<(String, String), String> {
    if raw.bytes().any(|b| b < b' ' || b == 0x7f) {
        return Err("net/url: invalid control character in URL".to_string());
    }
    if raw == "*" {
        return Ok((String::new(), "*".to_string()));
    }
    let (scheme, rest) = get_scheme(raw)?;
    let scheme = scheme.to_ascii_lowercase();
    let mut rest = if rest.ends_with('?') && rest.matches('?').count() == 1 {
        &rest[..rest.len() - 1]
    } else {
        rest.split_once('?').map_or(rest, |(rest, _)| rest)
    };
    if !rest.starts_with('/') {
        if !scheme.is_empty() {
            return Ok((scheme, String::new()));
        }
        if rest
            .split('/')
            .next()
            .is_some_and(|segment| segment.contains(':'))
        {
            return Err("first path segment in URL cannot contain colon".to_string());
        }
    }
    if (!scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
        let authority = &rest[2..];
        let (authority, path) = authority
            .find('/')
            .map_or((authority, ""), |index| authority.split_at(index));
        parse_authority(authority)?;
        rest = path;
    }
    let path = unescape(rest, Encoding::Path)?;
    Ok((scheme, path))
}

fn get_scheme(raw: &str) -> Result<(&str, &str), String> {
    for (index, c) in raw.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if index > 0 => {}
            b':' if index == 0 => return Err("missing protocol scheme".to_string()),
            b':' => return Ok((&raw[..index], &raw[index + 1..])),
            _ => return Ok(("", raw)),
        }
    }
    Ok(("", raw))
}

fn parse_authority(authority: &str) -> Result<(), String> {
    let at = authority.rfind('@');
    parse_host(at.map_or(authority, |index| &authority[index + 1..]))?;
    let Some(index) = at else { return Ok(()) };
    let userinfo = &authority[..index];
    let valid = userinfo
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-._:~!$&'()*+,;=%@".contains(c));
    if !valid {
        return Err("net/url: invalid userinfo".to_string());
    }
    for part in userinfo.splitn(2, ':') {
        unescape(part, Encoding::UserPassword)?;
    }
    Ok(())
}

fn parse_host(host: &str) -> Result<(), String> {
    if let Some(open) = host.rfind('[') {
        let close = host.rfind(']').ok_or("missing ']' in host")?;
        let colon_port = &host[close + 1..];
        if !valid_optional_port(colon_port) {
            return Err(format!("invalid port {} after host", quote(colon_port)));
        }
        unescape(colon_port, Encoding::Host)?;
        let hostname = host.get(open + 1..close).unwrap_or("");
        let unescaped = match hostname.find("%25") {
            Some(zone) => {
                unescape(&hostname[..zone], Encoding::Host)?
                    + &unescape(&hostname[zone..], Encoding::Zone)?
            }
            None => unescape(hostname, Encoding::Host)?,
        };
        let addr =
            IpAddr::parse(&unescaped).map_err(|message| format!("invalid host: {message}"))?;
        if addr.bit_len() == 32 {
            return Err("invalid IP-literal".to_string());
        }
        return Ok(());
    }
    if let Some(index) = host.rfind(':') {
        let colon_port = &host[index..];
        if !valid_optional_port(colon_port) {
            return Err(format!("invalid port {} after host", quote(colon_port)));
        }
    }
    unescape(host, Encoding::Host)?;
    Ok(())
}

fn valid_optional_port(port: &str) -> bool {
    port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Path,
    Host,
    Zone,
    UserPassword,
    Fragment,
}

fn should_escape(c: u8, mode: Encoding) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    if matches!(mode, Encoding::Host | Encoding::Zone) && b"!$&'()*+,;=:[]<>\"".contains(&c) {
        return false;
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => return false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
            Encoding::Path => return c == b'?',
            Encoding::UserPassword => return matches!(c, b'@' | b'/' | b'?' | b':'),
            Encoding::Fragment => return false,
            Encoding::Host | Encoding::Zone => {}
        },
        _ => {}
    }
    !(mode == Encoding::Fragment && matches!(c, b'!' | b'(' | b')' | b'*'))
}

fn unhex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|digit| digit as u8)
}

fn unescape(s: &str, mode: Encoding) -> Result<String, String> {
    let bytes = s.as_bytes();
    let escape_error = |text: &[u8]| {
        format!(
            "invalid URL escape {}",
            quote(&String::from_utf8_lossy(text))
        )
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'%' {
            let (Some(high), Some(low)) = (
                bytes.get(i + 1).copied().and_then(unhex),
                bytes.get(i + 2).copied().and_then(unhex),
            ) else {
                return Err(escape_error(&bytes[i..bytes.len().min(i + 3)]));
            };
            let escape = &bytes[i..i + 3];
            if mode == Encoding::Host && high < 8 && escape != b"%25" {
                return Err(escape_error(escape));
            }
            let value = (high << 4) | low;
            if mode == Encoding::Zone
                && escape != b"%25"
                && value != b' '
                && should_escape(value, Encoding::Host)
            {
                return Err(escape_error(escape));
            }
            out.push(value);
            i += 3;
            continue;
        }
        if matches!(mode, Encoding::Host | Encoding::Zone) && c < 0x80 && should_escape(c, mode) {
            return Err(format!(
                "invalid character {} in host name",
                quote(&(c as char).to_string())
            ));
        }
        out.push(c);
        i += 1;
    }
    Ok(String::from_utf8_lossy_owned(out))
}

/// Go's `strconv.Quote` for ASCII; other runes are kept as they are.
fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            '\0'..='\u{1f}' | '\u{7f}' => out.push_str(&format!("\\x{:02x}", c as u32)),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Port hopping: the ports to hop over and how often, between `interval` and `interval_max`.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Hop {
    pub ports: Listable<String>,
    pub interval: Duration,
    pub interval_max: Duration,
}
