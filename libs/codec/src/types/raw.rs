use ours_json::{Member, Node, Value};

use crate::{Cx, Decode, Encode, Result, goany};

/// Go's `json.RawMessage`: the value as written. `null` is kept as a `null` value.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RawJson(pub Option<Node>);

impl Decode for RawJson {
    fn decode(&mut self, node: &Node, _cx: &mut Cx) -> Result<()> {
        self.0 = Some(node.clone());
        Ok(())
    }
}

impl Encode for RawJson {
    fn encode(&self) -> Value {
        self.0
            .as_ref()
            .map_or(Value::Null, |node| node.value.clone())
    }

    fn is_empty_value(&self) -> bool {
        self.0.is_none()
    }
}

/// Go's `any`: numbers become float64 and objects become maps, which encode with sorted keys.
#[derive(Clone, Debug, PartialEq)]
pub struct AnyValue(pub Value);

impl Default for AnyValue {
    fn default() -> Self {
        AnyValue(Value::Null)
    }
}

impl Decode for AnyValue {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        self.0 = sort_keys(goany::round_trip(node, cx)?.value);
        Ok(())
    }
}

impl Encode for AnyValue {
    fn encode(&self) -> Value {
        self.0.clone()
    }

    fn is_empty_value(&self) -> bool {
        self.0 == Value::Null
    }
}

fn sort_keys(value: Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| Node {
                    value: sort_keys(item.value),
                    span: item.span,
                })
                .collect(),
        ),
        Value::Object(members) => {
            let mut members: Vec<Member> = members
                .into_iter()
                .map(|member| Member {
                    value: Node {
                        value: sort_keys(member.value.value),
                        span: member.value.span,
                    },
                    ..member
                })
                .collect();
            members.sort_by(|a, b| a.key.as_bytes().cmp(b.key.as_bytes()));
            Value::Object(members)
        }
        other => other,
    }
}
