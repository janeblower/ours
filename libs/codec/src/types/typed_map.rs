use ours_json::{Member, Node, Value};

use crate::{Cx, Decode, Encode, Error, Result, decode_new};

/// `badjson.TypedMap[K, V]`: an object whose keys keep the order they were written in. A key
/// written again replaces the value in its first place.
#[derive(Clone, Debug, PartialEq)]
pub struct TypedMap<K, V>(pub Vec<(K, V)>);

impl<K, V> Default for TypedMap<K, V> {
    fn default() -> Self {
        TypedMap(Vec::new())
    }
}

impl<K: PartialEq, V> TypedMap<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        self.0
            .iter()
            .find(|(entry, _)| entry == key)
            .map(|(_, value)| value)
    }

    pub fn put(&mut self, key: K, value: V) {
        match self.0.iter_mut().find(|(entry, _)| *entry == key) {
            Some(entry) => entry.1 = value,
            None => self.0.push((key, value)),
        }
    }
}

impl<K: Default + Decode + PartialEq, V: Default + Decode> Decode for TypedMap<K, V> {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        self.0.clear();
        if let Value::Object(members) = &node.value {
            return self.decode_entries(members, cx);
        }
        Err(cx.type_error(node, "map"))
    }
}

impl<K: Default + Decode + PartialEq, V: Default + Decode> TypedMap<K, V> {
    // Entries are read by a fresh `json.Decoder`: it allows unknown fields, does not know which
    // key it is under, and its errors are wrapped as "decode json object content".
    fn decode_entries(&mut self, members: &[Member], cx: &mut Cx) -> Result<()> {
        let base = cx.path();
        cx.with_disallow(false, |cx| {
            for member in members {
                let key_node = Node {
                    value: Value::String(member.key.clone()),
                    span: member.key_span,
                };
                let entry = decode_new::<K>(&key_node, cx)
                    .and_then(|key| Ok((key, decode_new::<V>(&member.value, cx)?)));
                let (key, value) = entry.map_err(|error| {
                    let relative = error
                        .path
                        .strip_prefix(base.as_str())
                        .unwrap_or(&error.path)
                        .trim_start_matches('.');
                    let message = if relative.is_empty() {
                        format!("decode json object content: {}", error.message)
                    } else {
                        format!("decode json object content: {relative}: {}", error.message)
                    };
                    Error {
                        path: base.clone(),
                        message,
                        ..error
                    }
                })?;
                self.put(key, value);
            }
            Ok(())
        })
    }
}

impl<K: Encode, V: Encode> Encode for TypedMap<K, V> {
    fn encode(&self) -> Value {
        let members = self
            .0
            .iter()
            .map(|(key, value)| {
                let key = match key.encode() {
                    Value::String(key) => key,
                    other => ours_json::to_string_pretty(&other).trim().to_string(),
                };
                Member::new(key, value.encode())
            })
            .collect();
        Value::Object(members)
    }
}
