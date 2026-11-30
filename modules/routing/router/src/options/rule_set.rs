use ours_json::{Node, Value};

use ours_api::options::{DNSQueryType, InterfaceType};
use ours_codec::types::{Duration, Listable, Prefixable, RawJson, TypedMap};
use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct, encode_struct, goany, typed};
use ours_http_config::HTTPClientOptions;

const RULE_SET_TAG_PLACEHOLDER: &str = "{tag}";

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct RuleSet {
    #[config(rename = "type")]
    pub type_name: String,
    #[config(always)]
    pub tag: Listable<String>,
    pub format: String,
    /// The codes a `dat` file's rules are taken from, as Xray writes them after `geosite:` and
    /// `geoip:`.
    pub category: Listable<String>,
    #[config(skip)]
    pub inline_options: PlainRuleSet,
    #[config(skip)]
    pub local_options: LocalRuleSet,
    #[config(skip)]
    pub remote_options: RemoteRuleSet,
}

impl Decode for RuleSet {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        if self.tag.is_empty() || self.tag.iter().any(String::is_empty) {
            return Err(cx.error(node, "missing tag"));
        }
        match self.type_name.as_str() {
            "" | "inline" => {
                self.type_name = "inline".to_string();
                typed::decode_excluded::<RuleSet, _>(&mut self.inline_options, node, cx)?;
            }
            "local" => typed::decode_excluded::<RuleSet, _>(&mut self.local_options, node, cx)?,
            "remote" => typed::decode_excluded::<RuleSet, _>(&mut self.remote_options, node, cx)?,
            other => return Err(cx.error(node, format_args!("unknown rule-set type: {other}"))),
        }
        if self.type_name != "inline" {
            if self.format.is_empty() {
                self.format = self.default_format().to_string();
            }
            match self.format.as_str() {
                "" => return Err(cx.error(node, "missing format")),
                "source" | "binary" => {}
                "dat" if self.category.is_empty() => {
                    return Err(cx.error(node, "a dat rule-set needs `category`"));
                }
                "dat" => {}
                other => {
                    return Err(cx.error(node, format_args!("unknown rule-set format: {other}")));
                }
            }
        } else {
            self.format.clear();
        }
        if !self.category.is_empty() && self.format != "dat" {
            return Err(cx.error(node, "`category` is for the dat format"));
        }
        if self.tag.len() > 1 {
            let missing = |what: &str| {
                Err(cx.error(
                    node,
                    format_args!("missing {RULE_SET_TAG_PLACEHOLDER} placeholder in {what}"),
                ))
            };
            match self.type_name.as_str() {
                "inline" => {
                    return Err(cx.error(node, "inline rule-set does not support multiple tags"));
                }
                "local" if !self.local_options.path.contains(RULE_SET_TAG_PLACEHOLDER) => {
                    return missing("path");
                }
                "remote" => {
                    let remote = &self.remote_options;
                    if !remote.url.contains(RULE_SET_TAG_PLACEHOLDER) {
                        return missing("url");
                    }
                    if !remote.initial_path.is_empty()
                        && !remote.initial_path.contains(RULE_SET_TAG_PLACEHOLDER)
                    {
                        return missing("initial_path");
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl RuleSet {
    fn default_format(&self) -> &'static str {
        match self.type_name.as_str() {
            "local" => rule_set_default_format(&self.local_options.path),
            "remote" => rule_set_default_format(&self.remote_options.url),
            _ => "",
        }
    }
}

impl Encode for RuleSet {
    fn encode(&self) -> Value {
        let mut base = self.clone();
        if base.type_name != "inline" && base.format == self.default_format() {
            base.format.clear();
        }
        let options = match self.type_name.as_str() {
            "" | "inline" => {
                base.type_name.clear();
                self.inline_options.encode()
            }
            "local" => self.local_options.encode(),
            "remote" => self.remote_options.encode(),
            _ => return encode_struct(&base),
        };
        goany::merge([encode_struct(&base), options])
    }
}

/// `ruleSetDefaultFormat`: the format a rule-set file's extension implies.
fn rule_set_default_format(path: &str) -> &'static str {
    let path = url_path(path).unwrap_or_else(|| path.to_string());
    let name = path.rsplit('/').next().unwrap_or_default();
    match name.rfind('.').map(|index| &name[index..]) {
        Some(".json") => "source",
        Some(".srs") => "binary",
        Some(".dat") => "dat",
        _ => "",
    }
}

/// The path Go's `url.Parse` finds in a reference, `None` when it fails to parse. Authority
/// checks are left out: they only matter for references that are not rule-set locations.
fn url_path(text: &str) -> Option<String> {
    if text.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return None;
    }
    let (rest, fragment) = text.split_once('#').unwrap_or((text, ""));
    unescape(fragment)?;
    let scheme_end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || "+-.".contains(c)));
    let (scheme, rest) = match scheme_end {
        Some(0) if rest.starts_with(':') => return None,
        Some(index)
            if rest.as_bytes()[index] == b':' && rest.as_bytes()[0].is_ascii_alphabetic() =>
        {
            (&rest[..index], &rest[index + 1..])
        }
        _ => ("", rest),
    };
    let rest = rest.split_once('?').map_or(rest, |(rest, _)| rest);
    if !rest.starts_with('/') {
        if !scheme.is_empty() {
            return Some(String::new());
        }
        if rest
            .split('/')
            .next()
            .is_some_and(|segment| segment.contains(':'))
        {
            return None;
        }
    }
    let path = match rest.strip_prefix("//") {
        Some(authority) if !scheme.is_empty() || !rest.starts_with("///") => {
            authority.find('/').map_or("", |index| &authority[index..])
        }
        _ => rest,
    };
    unescape(path)
}

fn unescape(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = text.get(index + 1..index + 3)?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .ok()
                    .filter(|_| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))?,
            );
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct LocalRuleSet {
    pub path: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RemoteRuleSet {
    #[config(always)]
    pub url: String,
    pub initial_path: String,
    pub http_client: Option<HTTPClientOptions>,
    pub update_interval: Duration,
    /// Deprecated: use `http_client`.
    #[config(reference = "outbound")]
    pub download_detour: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct HeadlessRule {
    #[config(rename = "type")]
    pub type_name: String,
    #[config(skip)]
    pub default_options: DefaultHeadlessRule,
    #[config(skip)]
    pub logical_options: LogicalHeadlessRule,
}

impl Decode for HeadlessRule {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        match self.type_name.as_str() {
            "" | "default" => {
                self.type_name = "default".to_string();
                typed::decode_excluded::<HeadlessRule, _>(&mut self.default_options, node, cx)
            }
            "logical" => {
                typed::decode_excluded::<HeadlessRule, _>(&mut self.logical_options, node, cx)
            }
            other => Err(cx.error(node, format_args!("unknown rule type: {other}"))),
        }
    }
}

impl Encode for HeadlessRule {
    fn encode(&self) -> Value {
        match self.type_name.as_str() {
            "default" => goany::merge([Value::Object(Vec::new()), self.default_options.encode()]),
            "logical" => goany::merge([encode_struct(self), self.logical_options.encode()]),
            _ => encode_struct(self),
        }
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct DefaultHeadlessRule {
    pub query_type: Listable<DNSQueryType>,
    pub network: Listable<String>,
    pub domain: Listable<String>,
    pub domain_suffix: Listable<String>,
    pub domain_keyword: Listable<String>,
    pub domain_regex: Listable<String>,
    pub source_ip_cidr: Listable<String>,
    pub ip_cidr: Listable<String>,
    pub source_port: Listable<u16>,
    pub source_port_range: Listable<String>,
    pub port: Listable<u16>,
    pub port_range: Listable<String>,
    pub process_name: Listable<String>,
    pub process_path: Listable<String>,
    pub process_path_regex: Listable<String>,
    pub package_name: Listable<String>,
    pub package_name_regex: Listable<String>,
    pub network_type: Listable<InterfaceType>,
    pub network_is_expensive: bool,
    pub network_is_constrained: bool,
    pub wifi_ssid: Listable<String>,
    pub wifi_bssid: Listable<String>,
    pub network_interface_address: Option<TypedMap<InterfaceType, Listable<Option<Prefixable>>>>,
    pub default_interface_address: Listable<Option<Prefixable>>,
    pub invert: bool,
    /// Filled from binary rule-sets only.
    #[config(skip)]
    pub adguard_domain: Listable<String>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct LogicalHeadlessRule {
    #[config(always)]
    pub mode: String,
    pub rules: Vec<HeadlessRule>,
    pub invert: bool,
}

/// A source rule-set file: the rules and the version of the format.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct PlainRuleSetCompat {
    #[config(always)]
    pub version: u8,
    #[config(skip)]
    pub options: PlainRuleSet,
    #[config(skip)]
    pub raw_message: RawJson,
}

impl Decode for PlainRuleSetCompat {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        match self.version {
            1..=5 => {}
            0 => return Err(cx.error(node, "missing rule-set version")),
            version => {
                return Err(cx.error(node, format_args!("unknown rule-set version: {version}")));
            }
        }
        typed::decode_excluded::<PlainRuleSetCompat, _>(&mut self.options, node, cx)?;
        self.raw_message = RawJson(Some(node.clone()));
        Ok(())
    }
}

impl Encode for PlainRuleSetCompat {
    fn encode(&self) -> Value {
        match self.version {
            1..=5 => goany::merge([encode_struct(self), self.options.encode()]),
            _ => encode_struct(self),
        }
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct PlainRuleSet {
    pub rules: Vec<HeadlessRule>,
}

/// Decodes a source rule-set file, as sing-box decodes one: like a configuration.
pub fn parse_rule_set(source: &[u8]) -> Result<PlainRuleSetCompat> {
    let node = ours_json::parse(source).map_err(|error| ours_codec::Error {
        path: String::new(),
        offset: Some(error.offset),
        message: error.message,
    })?;
    ours_codec::decode_new(&node, &mut Cx::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_formats() {
        let cases = [
            ("rules.json", "source"),
            ("/etc/rules.srs", "binary"),
            ("https://example.com/geosite.dat", "dat"),
            ("https://example.com/geo/rules.srs?token=a.json", "binary"),
            ("https://example.com/rules.json#x.srs", "source"),
            ("https://example.com/rules%2Ejson", "source"),
            ("https://example.com", ""),
            ("rules.txt", ""),
            ("dir.json/rules", ""),
            ("mailto:rules.json", ""),
            ("a:b/rules.json", ""),
        ];
        for (path, format) in cases {
            assert_eq!(rule_set_default_format(path), format, "{path}");
        }
    }
}
