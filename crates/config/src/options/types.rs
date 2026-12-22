use ours_json::{Node, Value};

use ours_codec::{Cx, Decode, Encode, Result};

/// A network list: `"tcp"`, `"udp"` or a list of them. Go keeps it as the names joined by a
/// newline and encodes that string as is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkList(pub String);

impl NetworkList {
    /// Whether `network` is in the list; an empty list has both.
    pub fn supports(&self, network: &str) -> bool {
        self.0.is_empty() || self.0.split('\n').any(|named| named == network)
    }
}

impl Decode for NetworkList {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut list: Vec<String> = Vec::new();
        if list.decode(node, cx).is_err() {
            let mut item = String::new();
            item.decode(node, cx)?;
            list = vec![item];
        }
        for name in &list {
            if name != "tcp" && name != "udp" {
                return Err(cx.error(node, format_args!("unknown network: {name}")));
            }
        }
        self.0 = list.join("\n");
        Ok(())
    }
}

impl Encode for NetworkList {
    fn encode(&self) -> Value {
        Value::String(self.0.clone())
    }

    fn is_empty_value(&self) -> bool {
        self.0.is_empty()
    }
}

impl ours_codec::References for NetworkList {}
