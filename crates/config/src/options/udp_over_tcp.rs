use ours_json::{Node, Value};

use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct, encode_struct};

// `uot.Version`.
const UOT_VERSION: u8 = 2;

/// `UDPOverTCPOptions`: a bool, or an object when the version is not the default one.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct UDPOverTCPOptions {
    pub enabled: bool,
    pub version: u8,
}

impl Decode for UDPOverTCPOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut enabled = self.enabled;
        if enabled.decode(node, cx).is_ok() {
            self.enabled = enabled;
            return Ok(());
        }
        cx.with_disallow(true, |cx| decode_struct(self, node, cx))
    }
}

impl Encode for UDPOverTCPOptions {
    fn encode(&self) -> Value {
        match self.version {
            0 | UOT_VERSION => self.enabled.encode(),
            _ => encode_struct(self),
        }
    }
}
