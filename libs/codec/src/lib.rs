//! Decoding and encoding of configuration values: the traits a configuration type implements,
//! their derive, and the value types configurations share — durations, lists, addresses.
//!
//! Decoding follows Go's `encoding/json` as sing-box uses it, quirks included: case-insensitive
//! keys, repeated keys merging, `null` as "leave unchanged"; a context may ask for exact names
//! instead, as the native configuration does.

// The derive macro names this crate by its absolute path, also from inside it.
extern crate self as ours_codec;

mod codec;
mod error;
mod fields;
pub mod goany;
mod refs;
pub mod strconv;
pub mod suggest;
pub mod typed;
pub mod types;

pub use codec::{Decode, Encode, decode_array, decode_new};
pub use error::{Cx, Error, Result, value_word};
pub use fields::{FieldEntry, FieldTable, Fields, decode_struct, encode_struct, fold_name};
pub use ours_codec_derive::Options;
pub use refs::{RefKind, RefTarget, Reference, References};

#[doc(hidden)]
pub mod __private {
    pub use ours_json::{Node, Value};
}

use ours_json::Value;

/// Decodes one member of a document written as sing-box writes it: `outbounds`, `route`, `dns`.
/// A member the document lacks is the type's default.
pub fn section<T: Decode + Default>(source: &[u8], key: &str) -> Result<T> {
    let node = ours_json::parse(source).map_err(|error| Error {
        path: String::new(),
        offset: Some(error.offset),
        message: error.message,
    })?;
    let Value::Object(members) = node.value else {
        return Err(Error {
            path: String::new(),
            offset: None,
            message: "not an object".into(),
        });
    };
    match members.into_iter().find(|member| member.key == key) {
        Some(member) => decode_new(&member.value, &mut Cx::new()),
        None => Ok(T::default()),
    }
}

/// The entities of a section written as sing-box writes them, each decoded as `T` without its
/// `type` and `tag`: for a test of one protocol, which has no other protocol's type to decode.
pub fn entities<T: Decode + Default>(source: &[u8], key: &str) -> Result<Vec<T>> {
    let mut items: Vec<ours_json::Node> = Vec::new();
    let node = ours_json::parse(source).map_err(|error| Error {
        path: String::new(),
        offset: Some(error.offset),
        message: error.message,
    })?;
    if let Value::Object(members) = node.value
        && let Some(Value::Array(found)) = members
            .into_iter()
            .find(|member| member.key == key)
            .map(|member| member.value.value)
    {
        items = found;
    }
    items
        .into_iter()
        .map(|mut item| {
            if let Value::Object(members) = &mut item.value {
                members.retain(|member| !matches!(member.key.as_str(), "type" | "tag"));
            }
            decode_new(&item, &mut Cx::new())
        })
        .collect()
}
