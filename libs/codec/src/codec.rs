use std::collections::BTreeMap;

use ours_json::{Member, Node, Number, Value};

use crate::{Cx, Result};

/// Decodes a JSON value into an existing value, the way Go's `encoding/json` does.
///
/// Decoding into an existing value matters: Go merges a repeated key into what the earlier
/// occurrence produced, and `null` leaves most values untouched.
pub trait Decode {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()>;

    /// Whether the Go type is of kind uint8: Go decodes a JSON string into a slice of such a
    /// type as base64, each byte becoming one element through [`Decode::from_go_uint8`].
    const GO_UINT8_KIND: bool = false;

    fn from_go_uint8(_value: u8) -> Result<Self, String>
    where
        Self: Sized,
    {
        Err(String::new())
    }
}

/// Encodes a value the way Go's `json.Marshal` does.
pub trait Encode {
    fn encode(&self) -> Value;

    /// Go's notion of an empty value for `omitempty`; structs are never empty.
    fn is_empty_value(&self) -> bool {
        false
    }
}

pub fn decode_new<T: Default + Decode>(node: &Node, cx: &mut Cx) -> Result<T> {
    let mut value = T::default();
    value.decode(node, cx)?;
    Ok(value)
}

impl Decode for bool {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match &node.value {
            Value::Null => Ok(()),
            Value::Bool(value) => {
                *self = *value;
                Ok(())
            }
            _ => Err(cx.type_error(node, "bool")),
        }
    }
}

impl Encode for bool {
    fn encode(&self) -> Value {
        Value::Bool(*self)
    }

    fn is_empty_value(&self) -> bool {
        !*self
    }
}

impl Decode for String {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match &node.value {
            Value::Null => Ok(()),
            Value::String(value) => {
                value.clone_into(self);
                Ok(())
            }
            _ => Err(cx.type_error(node, "string")),
        }
    }
}

impl Encode for String {
    fn encode(&self) -> Value {
        Value::String(self.clone())
    }

    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
}

macro_rules! integer {
    ($($ty:ty => $wide:ty, $go:literal $({ $($extra:tt)* })?;)*) => {$(
        impl Decode for $ty {
            fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
                match &node.value {
                    Value::Null => Ok(()),
                    // Go parses the literal itself, so `1.0` and `1e2` are not integers.
                    Value::Number(number) => {
                        let value = number
                            .as_str()
                            .parse::<$wide>()
                            .ok()
                            .and_then(|value| <$ty>::try_from(value).ok())
                            .ok_or_else(|| {
                                cx.error(node, format_args!(
                                    "{} is out of range: {} to {}",
                                    number.as_str(),
                                    <$ty>::MIN,
                                    <$ty>::MAX
                                ))
                            })?;
                        *self = value;
                        Ok(())
                    }
                    _ => Err(cx.type_error(node, $go)),
                }
            }

            $($($extra)*)?
        }

        impl Encode for $ty {
            fn encode(&self) -> Value {
                Value::Number(Number::from_literal(self.to_string()))
            }

            fn is_empty_value(&self) -> bool {
                *self == 0
            }
        }
    )*};
}

integer! {
    u8 => u64, "uint8" {
        const GO_UINT8_KIND: bool = true;

        fn from_go_uint8(value: u8) -> Result<Self, String> {
            Ok(value)
        }
    };
    u16 => u64, "uint16";
    u32 => u64, "uint32";
    u64 => u64, "uint64";
    i8 => i64, "int8";
    i16 => i64, "int16";
    i32 => i64, "int32";
    i64 => i64, "int64";
}

impl<T: Default + Decode> Decode for Option<T> {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        if node.value == Value::Null {
            *self = None;
            return Ok(());
        }
        // A pointer that is already set is decoded into, as Go does.
        self.get_or_insert_with(T::default).decode(node, cx)
    }
}

impl<T: Encode> Encode for Option<T> {
    fn encode(&self) -> Value {
        match self {
            Some(value) => value.encode(),
            None => Value::Null,
        }
    }

    fn is_empty_value(&self) -> bool {
        self.is_none()
    }
}

impl<T: Default + Decode> Decode for Box<T> {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        (**self).decode(node, cx)
    }
}

impl<T: Encode> Encode for Box<T> {
    fn encode(&self) -> Value {
        (**self).encode()
    }

    fn is_empty_value(&self) -> bool {
        (**self).is_empty_value()
    }
}

impl<T: Default + Decode> Decode for Vec<T> {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match &node.value {
            Value::Null => {
                self.clear();
                Ok(())
            }
            Value::Array(items) => decode_array(self, items, cx),
            Value::String(text) if T::GO_UINT8_KIND => {
                let bytes = crate::types::base64_decode(text).map_err(|offset| {
                    cx.error(
                        node,
                        format_args!("not base64: a bad character at byte {offset}"),
                    )
                })?;
                *self = bytes
                    .into_iter()
                    .map(T::from_go_uint8)
                    .collect::<Result<_, _>>()
                    .map_err(|message| cx.error(node, message))?;
                Ok(())
            }
            _ => Err(cx.type_error(node, "slice")),
        }
    }
}

/// Go decodes array elements into the elements a slice already has, then truncates it.
pub fn decode_array<T: Default + Decode>(
    target: &mut Vec<T>,
    items: &[Node],
    cx: &mut Cx,
) -> Result<()> {
    for (index, item) in items.iter().enumerate() {
        if index == target.len() {
            target.push(T::default());
        }
        cx.with_index(index, |cx| target[index].decode(item, cx))?;
    }
    target.truncate(items.len());
    Ok(())
}

impl<T: Encode> Encode for Vec<T> {
    // An empty slice encodes as `null`: Go only writes `[]` for a non-nil empty slice, and
    // without omitempty a field that was never set is nil.
    fn encode(&self) -> Value {
        if self.is_empty() {
            return Value::Null;
        }
        Value::Array(self.iter().map(|item| Node::new(item.encode())).collect())
    }

    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
}

impl<T: Default + Decode> Decode for BTreeMap<String, T> {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match &node.value {
            Value::Null => {
                self.clear();
                Ok(())
            }
            // Every key gets a fresh value: Go does not merge into existing map entries.
            Value::Object(members) => {
                for member in members {
                    let value = cx.with_key(&member.key, |cx| decode_new(&member.value, cx))?;
                    self.insert(member.key.clone(), value);
                }
                Ok(())
            }
            _ => Err(cx.type_error(node, "map")),
        }
    }
}

impl<T: Encode> Encode for BTreeMap<String, T> {
    // Go writes map keys sorted by their bytes, which is the order of a `BTreeMap<String, _>`.
    fn encode(&self) -> Value {
        if self.is_empty() {
            return Value::Null;
        }
        Value::Object(
            self.iter()
                .map(|(key, value)| Member::new(key.clone(), value.encode()))
                .collect(),
        )
    }

    fn is_empty_value(&self) -> bool {
        self.is_empty()
    }
}
