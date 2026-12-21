pub mod block;
mod factory;

pub use factory::{SessionIdSeal, Tls, TlsFactory};

use ours_json::{Node, Value};

use ours_codec::types::{ByteSlice, Duration, Listable};
use ours_codec::{Cx, Decode, Encode, Options, Result};
use ours_config::options::{DialerOptions, ServerOptions};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct InboundTLSOptions {
    #[config(rename = "sni")]
    pub server_name: String,
    pub insecure: bool,
    pub alpn: Listable<String>,
    pub min_version: String,
    pub max_version: String,
    pub cipher_suites: Listable<String>,
    pub curve_preferences: Listable<CurvePreference>,
    pub certificate: Listable<String>,
    pub certificate_path: String,
    pub client_auth: ClientAuth,
    pub key: Listable<String>,
    pub key_path: String,
    pub ktls: Ktls,
    pub handshake_timeout: Duration,
    pub ech: Option<InboundECHOptions>,
    pub reality: Option<InboundRealityOptions>,
}

/// The certificates a server asks its clients for.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct ClientAuth {
    pub mode: ClientAuthType,
    pub certificate: Listable<String>,
    pub certificate_path: Listable<String>,
    pub public_key_sha256: Listable<ByteSlice>,
}

/// Records sealed and opened by the kernel.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Ktls {
    pub tx: bool,
    pub rx: bool,
}

/// `ClientAuthType`, Go's `tls.ClientAuthType`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ClientAuthType {
    #[default]
    NoClientCert,
    RequestClientCert,
    RequireAnyClientCert,
    VerifyClientCertIfGiven,
    RequireAndVerifyClientCert,
}

impl ClientAuthType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ClientAuthType::NoClientCert => "no",
            ClientAuthType::RequestClientCert => "request",
            ClientAuthType::RequireAnyClientCert => "require-any",
            ClientAuthType::VerifyClientCertIfGiven => "verify-if-given",
            ClientAuthType::RequireAndVerifyClientCert => "require-and-verify",
        }
    }
}

impl Decode for ClientAuthType {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut text = String::new();
        text.decode(node, cx)?;
        *self = match text.as_str() {
            "no" => ClientAuthType::NoClientCert,
            "request" => ClientAuthType::RequestClientCert,
            "require-any" => ClientAuthType::RequireAnyClientCert,
            "verify-if-given" => ClientAuthType::VerifyClientCertIfGiven,
            "require-and-verify" => ClientAuthType::RequireAndVerifyClientCert,
            _ => {
                return Err(cx.error(
                    node,
                    format_args!("unknown client authentication type: {text}"),
                ));
            }
        };
        Ok(())
    }
}

impl Encode for ClientAuthType {
    fn encode(&self) -> Value {
        Value::String(self.as_str().to_string())
    }

    fn is_empty_value(&self) -> bool {
        *self == ClientAuthType::NoClientCert
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct OutboundTLSOptions {
    pub engine: String,
    pub disable_sni: bool,
    #[config(rename = "sni")]
    pub server_name: String,
    pub insecure: bool,
    /// The names the server's certificate may be for, in place of `server_name`: Xray's
    /// `verifyPeerCertByName`. Not in sing-box.
    pub verify_names: Listable<String>,
    /// The SHA-256 of a certificate the server shows, in hex: the leaf is then trusted as it is,
    /// an issuer in its chain takes the place of the roots. Xray's `pinnedPeerCertSha256`. Not
    /// in sing-box.
    pub certificate_sha256: Listable<String>,
    pub alpn: Listable<String>,
    pub min_version: String,
    pub max_version: String,
    pub cipher_suites: Listable<String>,
    pub curve_preferences: Listable<CurvePreference>,
    pub certificate: Listable<String>,
    pub certificate_path: String,
    pub certificate_public_key_sha256: Listable<ByteSlice>,
    pub client: ClientCertificate,
    pub fragment: Fragment,
    pub spoof: Spoof,
    pub ktls: Ktls,
    pub handshake_timeout: Duration,
    pub ech: Option<OutboundECHOptions>,
    pub utls: Option<OutboundUTLSOptions>,
    pub reality: Option<OutboundRealityOptions>,
}

/// The certificate a client shows a server that asks for one.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct ClientCertificate {
    pub certificate: Listable<String>,
    pub certificate_path: String,
    pub key: Listable<String>,
    pub key_path: String,
}

/// The ClientHello split over TCP segments (`packet`) or TLS records (`record`).
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Fragment {
    pub packet: bool,
    pub record: bool,
    pub fallback_delay: Duration,
}

/// A ClientHello for `sni` sent ahead of the real one.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Spoof {
    pub sni: String,
    pub method: String,
}

/// `CurvePreference`, Go's `tls.CurveID` for the curves sing-box accepts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CurvePreference {
    #[default]
    P256,
    P384,
    P521,
    X25519,
    X25519MLKEM768,
}

impl CurvePreference {
    pub fn id(&self) -> u16 {
        match self {
            CurvePreference::P256 => 23,
            CurvePreference::P384 => 24,
            CurvePreference::P521 => 25,
            CurvePreference::X25519 => 29,
            CurvePreference::X25519MLKEM768 => 4588,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            CurvePreference::P256 => "P256",
            CurvePreference::P384 => "P384",
            CurvePreference::P521 => "P521",
            CurvePreference::X25519 => "X25519",
            CurvePreference::X25519MLKEM768 => "X25519MLKEM768",
        }
    }
}

impl Decode for CurvePreference {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut text = String::new();
        text.decode(node, cx)?;
        // Go's `strings.ToUpper`; Rust's differs only for runes that cannot spell a curve name.
        *self = match text.to_uppercase().as_str() {
            "P256" => CurvePreference::P256,
            "P384" => CurvePreference::P384,
            "P521" => CurvePreference::P521,
            "X25519" => CurvePreference::X25519,
            "X25519MLKEM768" => CurvePreference::X25519MLKEM768,
            _ => return Err(cx.error(node, format_args!("unknown curve name: {text}"))),
        };
        Ok(())
    }
}

impl Encode for CurvePreference {
    fn encode(&self) -> Value {
        Value::String(self.as_str().to_string())
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct InboundRealityOptions {
    pub handshake: InboundRealityHandshakeOptions,
    pub private_key: String,
    pub short_id: Listable<String>,
    pub max_time_difference: Duration,
    /// The seed of an ML-DSA-65 key that signs each handshake, base64url: Xray's `mldsa65Seed`.
    /// Not in sing-box.
    pub mldsa65_seed: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct InboundRealityHandshakeOptions {
    #[config(flatten)]
    pub server: ServerOptions,
    #[config(flatten)]
    pub dialer: DialerOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct InboundECHOptions {
    pub key: Listable<String>,
    pub key_path: String,
    /// Deprecated: not supported by stdlib.
    pub pq_signature_schemes_enabled: bool,
    /// Deprecated: added by fault.
    pub dynamic_record_sizing_disabled: bool,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct OutboundECHOptions {
    pub config: Listable<String>,
    pub config_path: String,
    pub query_server_name: String,
    /// Deprecated: not supported by stdlib.
    pub pq_signature_schemes_enabled: bool,
    /// Deprecated: added by fault.
    pub dynamic_record_sizing_disabled: bool,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct OutboundUTLSOptions {
    pub fingerprint: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct OutboundRealityOptions {
    pub public_key: String,
    pub short_id: String,
    /// The server's ML-DSA-65 public key, base64url: the server must then sign the handshake
    /// with it. Xray's `mldsa65Verify`. Not in sing-box.
    pub mldsa65_verify: String,
}

impl ours_codec::References for ClientAuthType {}
impl ours_codec::References for CurvePreference {}
