//! What a build without the `records` feature does with the records of a `dns` section.

use ours_codec::{Cx, Decode, Encode, Result};
use ours_json::{Node, Value};

/// A DNS record that this build cannot read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DNSRecordOptions;

impl Decode for DNSRecordOptions {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        Err(cx.error(node, "DNS records need the feature `records`"))
    }
}

impl Encode for DNSRecordOptions {
    fn encode(&self) -> Value {
        Value::String(String::new())
    }
}

impl ours_codec::References for DNSRecordOptions {}

#[cfg(test)]
mod tests {
    use ours_codec::decode_new;

    use super::*;

    #[test]
    fn a_record_is_refused_with_the_feature_named() {
        let node = Node::new(Value::String("a.example. 60 IN A 192.0.2.1".to_string()));
        let error = decode_new::<DNSRecordOptions>(&node, &mut Cx::new()).unwrap_err();
        assert!(error.message.contains("records"), "{}", error.message);
    }
}
