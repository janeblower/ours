use std::collections::BTreeMap;

use crate::types::{
    Addr, AnyValue, ByteSlice, Bytes, Duration, IpAddr, IpAddrPort, IpPrefix, Listable,
    MemoryBytes, NetworkBytes, NetworkBytesCompat, Prefix, Prefixable, RawBytes, RawJson, TypedMap,
};

/// The kind of component a tag names, after Go's `reference:"..."` field tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RefKind {
    Inbound,
    Outbound,
    DnsServer,
    RuleSet,
    NetworkNamespace,
    HttpClient,
}

/// A tag one part of the configuration names another component by.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Reference {
    pub kind: RefKind,
    pub tag: String,
}

/// Collects the references a value holds, at any depth.
pub trait References {
    fn references(&self, _out: &mut Vec<Reference>) {}
}

/// A field that holds tags itself.
pub trait RefTarget {
    fn push_refs(&self, kind: RefKind, out: &mut Vec<Reference>);
}

impl RefTarget for String {
    fn push_refs(&self, kind: RefKind, out: &mut Vec<Reference>) {
        if !self.is_empty() {
            out.push(Reference {
                kind,
                tag: self.clone(),
            });
        }
    }
}

impl<T: RefTarget> RefTarget for Option<T> {
    fn push_refs(&self, kind: RefKind, out: &mut Vec<Reference>) {
        if let Some(value) = self {
            value.push_refs(kind, out);
        }
    }
}

impl<T: RefTarget> RefTarget for Vec<T> {
    fn push_refs(&self, kind: RefKind, out: &mut Vec<Reference>) {
        self.iter().for_each(|value| value.push_refs(kind, out));
    }
}

impl<T: RefTarget> RefTarget for Listable<T> {
    fn push_refs(&self, kind: RefKind, out: &mut Vec<Reference>) {
        self.0.push_refs(kind, out);
    }
}

impl<T: References> References for Option<T> {
    fn references(&self, out: &mut Vec<Reference>) {
        if let Some(value) = self {
            value.references(out);
        }
    }
}

impl<T: References> References for Box<T> {
    fn references(&self, out: &mut Vec<Reference>) {
        (**self).references(out);
    }
}

impl<T: References> References for Vec<T> {
    fn references(&self, out: &mut Vec<Reference>) {
        self.iter().for_each(|value| value.references(out));
    }
}

impl<T: References> References for Listable<T> {
    fn references(&self, out: &mut Vec<Reference>) {
        self.0.references(out);
    }
}

impl<T: References> References for BTreeMap<String, T> {
    fn references(&self, out: &mut Vec<Reference>) {
        self.values().for_each(|value| value.references(out));
    }
}

impl<K, V: References> References for TypedMap<K, V> {
    fn references(&self, out: &mut Vec<Reference>) {
        self.0.iter().for_each(|(_, value)| value.references(out));
    }
}

macro_rules! no_references {
    ($($ty:ty),* $(,)?) => {$(
        impl References for $ty {}
    )*};
}

no_references!(
    bool,
    String,
    u8,
    u16,
    u32,
    u64,
    i8,
    i16,
    i32,
    i64,
    Addr,
    AnyValue,
    ByteSlice,
    Bytes,
    Duration,
    IpAddr,
    IpAddrPort,
    IpPrefix,
    MemoryBytes,
    NetworkBytes,
    NetworkBytesCompat,
    Prefix,
    Prefixable,
    RawBytes,
    RawJson,
);
