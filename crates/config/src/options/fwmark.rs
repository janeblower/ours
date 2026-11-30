use ours_json::{Node, Value};

use ours_codec::{Cx, Decode, Encode, Result, strconv};

/// A firewall mark: a number, or a string in any base Go's `strconv.ParseUint` accepts.
/// It always encodes as hexadecimal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FwMark(pub u32);

impl Decode for FwMark {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let text = match &node.value {
            Value::String(text) => text.as_str(),
            // `null` unmarshals into the empty string, which is not a number.
            Value::Null => "",
            _ => {
                let mut raw: u32 = 0;
                return match raw.decode(node, cx) {
                    Ok(()) => {
                        self.0 = raw;
                        Ok(())
                    }
                    Err(_) if matches!(node.value, Value::Number(_)) => {
                        Err(cx.error(node, "a mark is 0 to 4294967295 (0xffffffff)"))
                    }
                    Err(_) => Err(cx.error(
                        node,
                        format_args!(
                            "a mark is a number or a string, not {}",
                            ours_codec::value_word(&node.value)
                        ),
                    )),
                };
            }
        };
        let value = strconv::parse_uint(text, 0, 32).map_err(|message| cx.error(node, message))?;
        self.0 = value as u32;
        Ok(())
    }
}

impl Encode for FwMark {
    fn encode(&self) -> Value {
        Value::String(format!("0x{:x}", self.0))
    }

    fn is_empty_value(&self) -> bool {
        self.0 == 0
    }
}

impl ours_codec::References for FwMark {}

/// The own mark of the instance whose configuration `services` belong to; a fresh one, which
/// stays zero, outside an instance.
pub fn own_mark(services: &ours_api::Services) -> ours_net_sys::OwnMark {
    services
        .get::<ours_net_sys::OwnMark>()
        .map(|mark| ours_net_sys::OwnMark::clone(&mark))
        .unwrap_or_default()
}
