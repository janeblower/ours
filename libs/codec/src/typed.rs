//! Objects whose options depend on a `type` field: inbounds, outbounds, endpoints, DNS servers,
//! services, rule actions and the like.
//!
//! sing-box decodes them in two passes. The base fields (`type`, `tag`) are decoded with the plain
//! `json.Unmarshal`, so unknown keys are ignored there and keys match case-insensitively. Then
//! `badjson.UnmarshallExcluded` passes the object through `badjson` ([`goany::badjson`]), removes
//! the keys of the base struct by exact name and decodes the rest into the options of that type
//! with unknown fields disallowed.

use ours_json::{Node, Value};

use crate::{Cx, Decode, Fields, Result, goany};

/// `badjson.UnmarshallExcludedContext(ctx, content, parent, target)`.
pub fn decode_excluded<P: Fields, T: Decode>(
    target: &mut T,
    node: &Node,
    cx: &mut Cx,
) -> Result<()> {
    let content = excluded::<P>(node, cx)?;
    cx.with_disallow(true, |cx| target.decode(&content, cx))
}

/// The object `UnmarshallExcluded` decodes the target from.
pub fn excluded<P: Fields>(node: &Node, cx: &mut Cx) -> Result<Node> {
    let mut content = goany::badjson(node, cx)?;
    let Value::Object(members) = &mut content.value else {
        return Err(cx.type_error(node, "object"));
    };
    let parent = P::field_table();
    members.retain(|member| !parent.names().any(|name| name == member.key));
    Ok(content)
}

/// Decodes as a plain `json.Unmarshal` call: unknown keys are ignored.
pub fn decode_plain<T: Decode>(target: &mut T, node: &Node, cx: &mut Cx) -> Result<()> {
    cx.with_disallow(false, |cx| target.decode(node, cx))
}

/// Declares the options of a type registry: an enum with one variant per `type` value.
///
/// ```ignore
/// typed_options! {
///     pub enum InboundOptions {
///         "direct" => Direct(DirectInboundOptions),
///         "mixed" => Mixed(HttpMixedInboundOptions),
///     }
/// }
/// ```
#[macro_export]
macro_rules! typed_options {
    ($(#[$meta:meta])* $vis:vis enum $name:ident { $($tag:literal => $variant:ident($ty:ty),)* }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq)]
        $vis enum $name {
            $($variant($ty),)*
        }

        impl $name {
            pub const TYPES: &'static [&'static str] = &[$($tag),*];

            /// The empty options for a type, `None` when the type is unknown.
            pub fn create(type_name: &str) -> Option<Self> {
                match type_name {
                    $($tag => Some(Self::$variant(::std::default::Default::default())),)*
                    _ => None,
                }
            }

            pub fn type_name(&self) -> &'static str {
                match self {
                    $(Self::$variant(_) => $tag,)*
                }
            }

            /// The members of a type's options, as the JSON Schema of the native format lists them.
            pub fn field_table(type_name: &str) -> Option<&'static $crate::FieldTable> {
                match type_name {
                    $($tag => Some(<$ty as $crate::Fields>::field_table()),)*
                    _ => None,
                }
            }
        }

        impl $crate::Decode for $name {
            fn decode(&mut self, node: &$crate::__private::Node, cx: &mut $crate::Cx) -> $crate::Result<()> {
                match self {
                    $(Self::$variant(options) => $crate::Decode::decode(options, node, cx),)*
                }
            }
        }

        impl $crate::Encode for $name {
            fn encode(&self) -> $crate::__private::Value {
                match self {
                    $(Self::$variant(options) => $crate::Encode::encode(options),)*
                }
            }
        }

        impl $crate::References for $name {
            fn references(&self, out: &mut ::std::vec::Vec<$crate::Reference>) {
                match self {
                    $(Self::$variant(options) => $crate::References::references(options, out),)*
                }
            }
        }
    };
}
