use ours_codec::{Cx, Decode, Encode, Options, Result};
use ours_config::options::{DialerOptions, NetworkList, ServerOptions, UDPOverTCPOptions};
use ours_json::{Node, Value};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct SOCKSOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    pub version: SocksVersion,
    pub username: String,
    pub password: String,
    pub network: NetworkList,
    pub udp_over_tcp: Option<UDPOverTCPOptions>,
}

/// `version`: `4`, `4a` or `5`. YAML reads a bare `4` or `5` as a number, so a number is taken too.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SocksVersion(pub String);

impl Decode for SocksVersion {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match &node.value {
            Value::Number(number) => {
                self.0 = number.as_str().to_string();
                Ok(())
            }
            _ => self.0.decode(node, cx),
        }
    }
}

impl Encode for SocksVersion {
    fn encode(&self) -> Value {
        Value::String(self.0.clone())
    }

    fn is_empty_value(&self) -> bool {
        self.0.is_empty()
    }
}

impl ours_codec::References for SocksVersion {}
