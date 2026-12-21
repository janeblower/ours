//! Configuration types for named and inline HTTP clients.

use std::ops::{Deref, DerefMut};

use ours_json::{Node, Value};

use ours_codec::types::HttpHeader;
use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct, encode_struct, goany, typed};
use ours_codec::{RefKind, Reference, References};
use ours_config::options::{HTTP2Options, QUICOptions};
use ours_tls_options::OutboundTLSOptions;

/// An entry of `http_clients`: the client options with the options of its HTTP version in the
/// same object.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct HTTPClient {
    pub tag: String,
    pub engine: String,
    pub version: i64,
    pub disable_version_fallback: bool,
    pub headers: HttpHeader,
    #[config(skip)]
    pub http2_options: HTTP2Options,
    #[config(skip)]
    pub http3_options: QUICOptions,
    pub tls: Option<OutboundTLSOptions>,
    /// The outbound the requests go through; no other dial option is implemented.
    #[config(reference = "outbound")]
    pub detour: String,
}

impl HTTPClient {
    pub fn options(&self) -> HTTPClientOptions {
        let mut options = HTTPClientOptions(self.clone());
        options.tag.clear();
        options
    }

    fn version_options(&self) -> Option<Value> {
        match self.version {
            0 | 2 => Some(self.http2_options.encode()),
            3 => Some(self.http3_options.encode()),
            _ => None,
        }
    }
}

impl Decode for HTTPClient {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        check_tls(node)?;
        cx.with_disallow(false, |cx| decode_struct(self, node, cx))?;
        decode_version_options(self, node, cx)
    }
}

impl Encode for HTTPClient {
    fn encode(&self) -> Value {
        match self.version_options() {
            Some(options) => goany::merge([encode_struct(self), options]),
            None => encode_struct(self),
        }
    }
}

/// The `tls` block as an outbound's: sing-box's flat names are refused rather than ignored.
fn check_tls(node: &Node) -> Result<()> {
    if let Value::Object(members) = &node.value
        && let Some(tls) = members.iter().find(|member| member.key == "tls")
    {
        ours_tls_options::block::checked(&tls.value, false)?;
    }
    Ok(())
}

fn decode_version_options(options: &mut HTTPClient, node: &Node, cx: &mut Cx) -> Result<()> {
    match options.version {
        1 => cx.with_disallow(true, |cx| decode_struct(options, node, cx)),
        0 | 2 => {
            options.version = 2;
            typed::decode_excluded::<HTTPClient, _>(&mut options.http2_options, node, cx)
        }
        3 => typed::decode_excluded::<HTTPClient, _>(&mut options.http3_options, node, cx),
        version => Err(cx.error(node, format_args!("unknown HTTP version: {version}"))),
    }
}

/// `HTTPClientOptions`: the tag of an HTTP client, or the options of one written in place.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HTTPClientOptions(pub HTTPClient);

impl HTTPClientOptions {
    pub fn is_empty(&self) -> bool {
        if !self.tag.is_empty() {
            return false;
        }
        self.0 == HTTPClient::default()
    }
}

impl Deref for HTTPClientOptions {
    type Target = HTTPClient;

    fn deref(&self) -> &HTTPClient {
        &self.0
    }
}

impl DerefMut for HTTPClientOptions {
    fn deref_mut(&mut self) -> &mut HTTPClient {
        &mut self.0
    }
}

impl Decode for HTTPClientOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        if let Value::String(_) = node.value {
            *self = HTTPClientOptions::default();
            return self.0.tag.decode(node, cx);
        }
        let mut options = HTTPClient::default();
        check_tls(node)?;
        cx.with_disallow(false, |cx| decode_struct(&mut options, node, cx))?;
        decode_version_options(&mut options, node, cx)?;
        options.tag.clear();
        self.0 = options;
        Ok(())
    }
}

impl Encode for HTTPClientOptions {
    fn encode(&self) -> Value {
        if self.tag.is_empty() {
            self.0.encode()
        } else {
            Value::String(self.tag.clone())
        }
    }
}

// A tag names one of the top-level `http_clients`; otherwise the options are the client itself.
impl References for HTTPClientOptions {
    fn references(&self, out: &mut Vec<Reference>) {
        if self.tag.is_empty() {
            self.0.references(out);
        } else {
            out.push(Reference {
                kind: RefKind::HttpClient,
                tag: self.tag.clone(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_codec::decode_new;

    fn options(text: &str) -> Result<HTTPClientOptions> {
        decode_new(&ours_json::parse(text.as_bytes()).unwrap(), &mut Cx::new())
    }

    #[test]
    fn reference_or_inline() {
        let reference = options(r#""client""#).unwrap();
        assert_eq!(reference.tag, "client");
        assert_eq!(reference.encode(), Value::String("client".into()));
        let inline =
            options(r#"{"tag": "ignored", "version": 3, "initial_packet_size": 1200}"#).unwrap();
        assert_eq!(inline.tag, "");
        assert_eq!(inline.http3_options.initial_packet_size, 1200);
        assert!(!inline.is_empty());
        let empty = options("{}").unwrap();
        assert_eq!(empty.version, 2);
        assert!(!empty.is_empty());
        assert!(HTTPClientOptions::default().is_empty());
        assert!(options(r#"{"version": 2, "initial_packet_size": 1}"#).is_err());
        assert!(options("null").is_err());
    }
}
