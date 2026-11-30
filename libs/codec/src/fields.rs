use std::collections::HashMap;

use ours_json::{Member, Node, Value};

use crate::{Cx, Result};

/// One JSON field of a struct, with embedded structs expanded in place.
#[derive(Clone, Debug)]
pub struct FieldEntry {
    pub name: &'static str,
    pub depth: u16,
    /// Field indexes from the outer struct down to the field.
    pub path: Box<[u16]>,
}

/// Implemented by `#[derive(Options)]`: a struct whose fields map to JSON object members.
pub trait Fields {
    fn collect_fields(out: &mut Vec<FieldEntry>, depth: u16, prefix: &mut Vec<u16>);
    fn decode_field(&mut self, path: &[u16], node: &Node, cx: &mut Cx) -> Result<()>;
    /// Returns `None` for an `omitempty` field holding an empty value.
    fn encode_field(&self, path: &[u16]) -> Option<Value>;
    fn field_table() -> &'static FieldTable;
}

/// The fields Go's `encoding/json` sees on a struct.
#[derive(Debug)]
pub struct FieldTable {
    pub list: Vec<FieldEntry>,
    exact: HashMap<&'static str, usize>,
    folded: HashMap<String, usize>,
}

impl FieldTable {
    pub fn build<T: Fields>() -> Self {
        let mut entries = Vec::new();
        T::collect_fields(&mut entries, 0, &mut Vec::new());
        FieldTable::from_entries(entries)
    }

    /// Applies Go's rule for names promoted from embedded structs: the shallowest field wins,
    /// and two fields at the same depth hide each other.
    pub fn from_entries(entries: Vec<FieldEntry>) -> Self {
        let mut shallowest: HashMap<&'static str, (u16, usize)> = HashMap::new();
        for entry in &entries {
            let slot = shallowest.entry(entry.name).or_insert((entry.depth, 0));
            if entry.depth < slot.0 {
                *slot = (entry.depth, 1);
            } else if entry.depth == slot.0 {
                slot.1 += 1;
            }
        }
        let list: Vec<FieldEntry> = entries
            .into_iter()
            .filter(|entry| shallowest[entry.name] == (entry.depth, 1))
            .collect();
        let mut exact = HashMap::new();
        let mut folded = HashMap::new();
        for (index, entry) in list.iter().enumerate() {
            exact.insert(entry.name, index);
            folded.entry(fold_name(entry.name)).or_insert(index);
        }
        FieldTable {
            list,
            exact,
            folded,
        }
    }

    /// Finds the field a key decodes into: an exact match, else the first field equal to it
    /// under Go's case folding.
    pub fn lookup(&self, key: &str) -> Option<&FieldEntry> {
        let index = match self.exact.get(key) {
            Some(&index) => index,
            None => *self.folded.get(&fold_name(key))?,
        };
        Some(&self.list[index])
    }

    /// The field `key` names under `cx`'s matching rules.
    pub fn lookup_in(&self, key: &str, cx: &Cx) -> Option<&FieldEntry> {
        self.lookup(key)
            .filter(|entry| !cx.exact_names || entry.name == key)
    }

    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.list.iter().map(|entry| entry.name)
    }
}

/// Go's `foldName`: every rune maps to the smallest rune of its case-folding orbit, so ASCII
/// letters become upper case, and `ſ` (U+017F) and the Kelvin sign (U+212A) fold to `S` and `K`.
/// No other non-ASCII rune folds to ASCII, and field names are ASCII.
pub fn fold_name(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            'a'..='z' => c.to_ascii_uppercase(),
            '\u{17F}' => 'S',
            '\u{212A}' => 'K',
            _ => c,
        })
        .collect()
}

pub fn decode_struct<T: Fields>(target: &mut T, node: &Node, cx: &mut Cx) -> Result<()> {
    match &node.value {
        Value::Null => Ok(()),
        Value::Object(members) => {
            let table = T::field_table();
            for member in members {
                match table.lookup_in(&member.key, cx) {
                    Some(entry) => cx.with_key(&member.key, |cx| {
                        target.decode_field(&entry.path, &member.value, cx)
                    })?,
                    None if cx.disallow_unknown => {
                        return Err(cx.unknown_field(member, &table.names().collect::<Vec<_>>()));
                    }
                    None => {}
                }
            }
            Ok(())
        }
        _ => Err(cx.type_error(node, "struct")),
    }
}

pub fn encode_struct<T: Fields>(source: &T) -> Value {
    let members = T::field_table()
        .list
        .iter()
        .filter_map(|entry| {
            source
                .encode_field(&entry.path)
                .map(|value| Member::new(entry.name, value))
        })
        .collect();
    Value::Object(members)
}
