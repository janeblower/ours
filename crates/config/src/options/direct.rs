use ours_json::Node;

use crate::options::{DialerOptions, ListenOptions, NetworkList};
use ours_codec::{Cx, Decode, Options, Result, decode_struct};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct DirectInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub network: NetworkList,
    pub override_address: String,
    pub override_port: u16,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode)]
pub struct DirectOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    /// Deprecated: use route actions.
    pub override_address: String,
    /// Deprecated: use route actions.
    pub override_port: u16,
    /// Deprecated: removed.
    pub proxy_protocol: u8,
}

impl Decode for DirectOutboundOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        cx.with_disallow(true, |cx| decode_struct(self, node, cx))?;
        if !self.override_address.is_empty() || self.override_port != 0 {
            return Err(cx.error(node, "destination override fields in direct outbound are no longer supported, use route options instead"));
        }
        Ok(())
    }
}
