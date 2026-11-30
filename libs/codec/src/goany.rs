//! What a JSON value becomes after Go decodes it into `any` and encodes it again.
//!
//! sing-box passes the options of inbounds, outbounds and the other typed objects through such a
//! round trip (`badjson.UnmarshallExcluded`). Numbers come back as float64, so `5.0` and `5e0`
//! decode as the integer `5` there, and integers beyond 2^53 lose precision.

use ours_json::{Member, Node, Number, Value};

use crate::{Cx, Result};

/// Rebuilds `node` through the round trip. Duplicate keys collapse into the first key's place
/// with the last value. Spans are kept so errors still point into the source.
pub fn round_trip(node: &Node, cx: &mut Cx) -> Result<Node> {
    let value = match &node.value {
        Value::Number(number) => Value::Number(round_trip_number(number).ok_or_else(|| {
            cx.error(
                node,
                format_args!(
                    "{} is not a number this configuration can hold",
                    number.as_str()
                ),
            )
        })?),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                out.push(cx.with_index(index, |cx| round_trip(item, cx))?);
            }
            Value::Array(out)
        }
        Value::Object(members) => {
            let mut out: Vec<Member> = Vec::with_capacity(members.len());
            for member in members {
                let value = cx.with_key(&member.key, |cx| round_trip(&member.value, cx))?;
                match out.iter_mut().find(|existing| existing.key == member.key) {
                    Some(existing) => existing.value = value,
                    None => out.push(Member {
                        key: member.key.clone(),
                        key_span: member.key_span,
                        value,
                    }),
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    };
    Ok(Node {
        value,
        span: node.span,
    })
}

/// What `badjson` does to a document it decodes and encodes again: [`round_trip`], and object
/// members whose value is empty are dropped. An object or array is empty when all its values are
/// empty objects or arrays; elements of an array are never dropped, but an empty array is a nil
/// slice there and comes back as `null`.
pub fn badjson(node: &Node, cx: &mut Cx) -> Result<Node> {
    let mut node = round_trip(node, cx)?;
    prune(&mut node.value);
    Ok(node)
}

fn prune(value: &mut Value) {
    match value {
        Value::Array(items) if items.is_empty() => *value = Value::Null,
        Value::Array(items) => items.iter_mut().for_each(|item| prune(&mut item.value)),
        Value::Object(members) => {
            members.retain(|member| !is_empty(&member.value.value));
            members
                .iter_mut()
                .for_each(|member| prune(&mut member.value.value));
        }
        _ => {}
    }
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().all(|item| is_empty(&item.value)),
        Value::Object(members) => members.iter().all(|member| is_empty(&member.value.value)),
        _ => false,
    }
}

/// `badjson.MarshallObjects` for two or more objects: their members in one object, a later object
/// replacing the value of a key an earlier one has, passed through [`badjson`] as Go does.
pub fn merge(objects: impl IntoIterator<Item = Value>) -> Value {
    let mut out: Vec<Member> = Vec::new();
    for object in objects {
        let Value::Object(members) = object else {
            continue;
        };
        for member in members {
            match out.iter_mut().find(|existing| existing.key == member.key) {
                Some(existing) => existing.value = member.value,
                None => out.push(member),
            }
        }
    }
    let mut value = Value::Object(out);
    normalize_numbers(&mut value);
    prune(&mut value);
    value
}

// Encoded values only hold finite numbers, so this cannot fail.
fn normalize_numbers(value: &mut Value) {
    match value {
        Value::Number(number) => {
            if let Some(normalized) = round_trip_number(number) {
                *number = normalized;
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| normalize_numbers(&mut item.value)),
        Value::Object(members) => members
            .iter_mut()
            .for_each(|member| normalize_numbers(&mut member.value.value)),
        _ => {}
    }
}

fn round_trip_number(number: &Number) -> Option<Number> {
    let value: f64 = number.as_str().parse().ok()?;
    value
        .is_finite()
        .then(|| Number::from_literal(format_float(value)))
}

/// Formats a float64 like Go's JSON encoder: shortest round-trip digits, exponent form only
/// below 1e-6 and from 1e21 up, written as `1e+21` and `1e-7`.
pub fn format_float(value: f64) -> String {
    let abs = value.abs();
    if abs != 0.0 && !(1e-6..1e21).contains(&abs) {
        let text = format!("{value:e}");
        match text.split_once('e') {
            Some((mantissa, exponent)) if !exponent.starts_with('-') => {
                format!("{mantissa}e+{exponent}")
            }
            _ => text,
        }
    } else {
        format!("{value}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_format_like_go() {
        let cases = [
            (5.0, "5"),
            (-0.0, "-0"),
            (0.5, "0.5"),
            (100.0, "100"),
            (18446744073709551615.0, "18446744073709552000"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (1.5e300, "1.5e+300"),
            (0.000001, "0.000001"),
            (1e-7, "1e-7"),
            (1.25e-10, "1.25e-10"),
        ];
        for (value, expected) in cases {
            assert_eq!(format_float(value), expected, "{value}");
        }
    }

    #[test]
    fn round_trip_normalizes() {
        let node =
            ours_json::parse(br#"{"a": 5.0, "b": [1e2, "x"], "a": 0.5e1, "c": -0}"#).unwrap();
        let out = round_trip(&node, &mut Cx::new()).unwrap();
        assert_eq!(
            ours_json::to_string_pretty(&out.value),
            "{\n  \"a\": 5,\n  \"b\": [\n    100,\n    \"x\"\n  ],\n  \"c\": -0\n}\n"
        );
        let overflow = ours_json::parse(b"[1e400]").unwrap();
        assert!(round_trip(&overflow, &mut Cx::new()).is_err());
    }
}
