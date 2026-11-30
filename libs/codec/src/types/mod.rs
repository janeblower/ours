//! Rust types for the value types sing-box options use.
//!
//! | Go                                 | Rust                        |
//! |------------------------------------|-----------------------------|
//! | `string`, `bool`, `uintN`, `intN`  | the same; `int` is `i64`    |
//! | `*T`                               | `Option<T>`                 |
//! | `[]T`                              | `Vec<T>`                    |
//! | `map[string]T`                     | `BTreeMap<String, T>`       |
//! | `badoption.Listable[T]`            | [`Listable<T>`]             |
//! | `badoption.Duration`               | [`Duration`]                |
//! | `badoption.Addr`                   | [`Addr`]                    |
//! | `badoption.Prefix`                 | [`Prefix`]                  |
//! | `badoption.Prefixable`             | [`Prefixable`]              |
//! | `badoption.HTTPHeader`             | [`HttpHeader`]              |
//! | `[]byte`                           | [`ByteSlice`]               |
//! | `auth.User`                        | [`User`]                    |
//! | `byteformats.Bytes`                | [`Bytes`]                   |
//! | `byteformats.MemoryBytes`          | [`MemoryBytes`]             |
//! | `byteformats.NetworkBytes`         | [`NetworkBytes`]            |
//! | `byteformats.NetworkBytesCompat`   | [`NetworkBytesCompat`]      |
//! | `netip.Addr`                       | [`IpAddr`]                  |
//! | `netip.Prefix`                     | [`IpPrefix`]                |
//! | `netip.AddrPort`                   | [`IpAddrPort`]              |
//! | `json.RawMessage`                  | [`RawJson`]                 |
//! | `any`                              | [`AnyValue`]                |
//! | `badjson.TypedMap[K, V]`           | [`TypedMap<K, V>`]          |
//!
//! The `badoption` address types implement `json.Unmarshaler`, so `null` is an error for them;
//! the `netip` types implement `encoding.TextUnmarshaler`, so `null` leaves them untouched and
//! `""` is their zero value.

mod auth;
mod byteformats;
mod bytes;
mod duration;
mod listable;
mod netip;
mod raw;
mod typed_map;

use std::collections::BTreeMap;

pub use auth::User;
pub use byteformats::{Bytes, MemoryBytes, NetworkBytes, NetworkBytesCompat, RawBytes};
pub use bytes::ByteSlice;
pub use bytes::{base64_decode, base64_encode};
pub use duration::Duration;
pub use listable::Listable;
pub use netip::{Addr, IpAddr, IpAddrPort, IpPrefix, Prefix, Prefixable};
pub use raw::{AnyValue, RawJson};
pub use typed_map::TypedMap;

pub type HttpHeader = BTreeMap<String, Listable<String>>;
