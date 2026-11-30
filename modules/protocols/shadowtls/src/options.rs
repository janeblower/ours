use ours_json::{Node, Value};

use ours_codec::types::TypedMap;
use ours_codec::{Cx, Decode, Encode, Options, Result};
use ours_config::options::{DialerOptions, ListenOptions, ServerOptions};
use ours_tls_options::OutboundTLSOptionsContainer;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct ShadowTLSInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub version: i64,
    pub password: String,
    pub users: Vec<ShadowTLSUser>,
    pub handshake: ShadowTLSHandshakeOptions,
    pub handshake_for_server_name: Option<TypedMap<String, ShadowTLSHandshakeOptions>>,
    pub strict_mode: bool,
    pub wildcard_sni: WildcardSNI,
}

/// `WildcardSNI`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum WildcardSNI {
    #[default]
    Off,
    Authed,
    All,
}

impl WildcardSNI {
    pub fn as_str(&self) -> &'static str {
        match self {
            WildcardSNI::Off => "off",
            WildcardSNI::Authed => "authed",
            WildcardSNI::All => "all",
        }
    }
}

impl Decode for WildcardSNI {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut text = String::new();
        text.decode(node, cx)?;
        *self = match text.as_str() {
            "off" | "" => WildcardSNI::Off,
            "authed" => WildcardSNI::Authed,
            "all" => WildcardSNI::All,
            _ => return Err(cx.error(node, format_args!("unknown wildcard SNI value: {text}"))),
        };
        Ok(())
    }
}

impl Encode for WildcardSNI {
    fn encode(&self) -> Value {
        Value::String(self.as_str().to_string())
    }

    fn is_empty_value(&self) -> bool {
        *self == WildcardSNI::Off
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct ShadowTLSUser {
    pub name: String,
    pub password: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct ShadowTLSHandshakeOptions {
    #[config(flatten)]
    pub server: ServerOptions,
    #[config(flatten)]
    pub dialer: DialerOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct ShadowTLSOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    pub version: i64,
    pub password: String,
    #[config(flatten)]
    pub tls: OutboundTLSOptionsContainer,
}

impl ours_codec::References for WildcardSNI {}
