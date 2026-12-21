use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct, encode_struct};
use ours_config::options::{
    DialerOptions, InboundMultiplexOptions, ListenOptions, NetworkList, OutboundMultiplexOptions,
    ServerOptions,
};
use ours_json::{Node, Value};
use ours_transport_api::options::V2RayTransportOptions;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct VLESSInboundOptions {
    pub decryption: String,
    #[config(flatten)]
    pub listen: ListenOptions,
    pub users: Vec<VLESSUser>,
    pub multiplex: Option<InboundMultiplexOptions>,
    pub transport: Option<V2RayTransportOptions>,
    /// Ours: Xray's `fallbacks`, by server name, ALPN and path.
    pub fallbacks: Vec<ours_proto::fallback::FallbackOptions>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct VLESSUser {
    pub name: String,
    #[config(always)]
    pub uuid: String,
    pub flow: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct VLESSOutboundOptions {
    pub encryption: Encryption,
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    #[config(always)]
    pub uuid: String,
    pub flow: String,
    pub network: NetworkList,
    pub multiplex: Option<OutboundMultiplexOptions>,
    pub transport: Option<V2RayTransportOptions>,
    pub packet_encoding: Option<String>,
}

/// VLESS Encryption: `<key>`, or `{key, cipher}`; the cipher means something only with a key.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct Encryption {
    pub key: String,
    pub cipher: String,
}

impl Decode for Encryption {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match node.value {
            Value::Object(_) | Value::Null => decode_struct(self, node, cx),
            _ => self.key.decode(node, cx),
        }
    }
}

impl Encode for Encryption {
    fn encode(&self) -> Value {
        if self.cipher.is_empty() {
            self.key.encode()
        } else {
            encode_struct(self)
        }
    }

    fn is_empty_value(&self) -> bool {
        *self == Encryption::default()
    }
}
