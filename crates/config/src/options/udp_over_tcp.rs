use ours_json::{Node, Value};

use ours_codec::{Cx, Decode, Encode, Options, Result, decode_struct, encode_struct};

// `uot.Version`.
const UOT_VERSION: u8 = 2;

/// `udp_over_tcp: {version}`: on by its presence, the version when not the default one.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct UDPOverTCPOptions {
    #[config(skip)]
    pub enabled: bool,
    pub version: u8,
}

impl Decode for UDPOverTCPOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match &node.value {
            Value::Object(fields) => {
                if let Some(field) = fields.iter().find(|field| field.key == "enabled") {
                    return Err(crate::error(
                        field.key_span,
                        "udp_over_tcp: no `enabled` here: the block's presence turns it on",
                    ));
                }
            }
            Value::Null => {}
            other => {
                return Err(crate::error(
                    node.span,
                    format!(
                        "udp_over_tcp: expected a mapping, not {}",
                        crate::kind_of(other)
                    ),
                ));
            }
        }
        self.enabled = true;
        decode_struct(self, node, cx)
    }
}

impl Encode for UDPOverTCPOptions {
    fn encode(&self) -> Value {
        match self.version {
            0 | UOT_VERSION => Value::Object(Vec::new()),
            _ => encode_struct(self),
        }
    }

    fn is_empty_value(&self) -> bool {
        !self.enabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_block_turns_it_on() {
        let decode = |text: &str| {
            ours_codec::decode_new::<UDPOverTCPOptions>(
                &ours_json::parse(text.as_bytes()).unwrap(),
                &mut Cx::new(),
            )
        };
        assert_eq!(
            decode("null").unwrap(),
            UDPOverTCPOptions {
                enabled: true,
                version: 0
            }
        );
        assert_eq!(decode(r#"{"version": 1}"#).unwrap().version, 1);
        assert!(decode(r#"{"enabled": true}"#).is_err());
        assert!(decode("true").is_err());
    }
}
