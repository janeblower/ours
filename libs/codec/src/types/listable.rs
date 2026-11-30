use std::ops::{Deref, DerefMut};

use ours_json::{Node, Value};

use crate::{Cx, Decode, Encode, Error, Result};

/// `badoption.Listable[T]`: a single value or an array of values.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Listable<T>(pub Vec<T>);

impl<T> Default for Listable<T> {
    fn default() -> Self {
        Listable(Vec::new())
    }
}

impl<T> Deref for Listable<T> {
    type Target = Vec<T>;

    fn deref(&self) -> &Vec<T> {
        &self.0
    }
}

impl<T> DerefMut for Listable<T> {
    fn deref_mut(&mut self) -> &mut Vec<T> {
        &mut self.0
    }
}

impl<T> From<Vec<T>> for Listable<T> {
    fn from(items: Vec<T>) -> Self {
        Listable(items)
    }
}

// Go tries the value as one item and then as an array, both with unknown fields disallowed.
// `null` is a single nil item, which leaves the list as it was.
impl<T: Default + Decode> Decode for Listable<T> {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let single = cx.with_disallow(true, |cx| {
            let mut item: Option<T> = None;
            item.decode(node, cx).map(|()| item)
        });
        let single_error = match single {
            Ok(Some(item)) => {
                self.0 = vec![item];
                return Ok(());
            }
            Ok(None) => return Ok(()),
            Err(error) => error,
        };
        // Of the two errors, the one about what was written: a list's, or the single item's.
        if matches!(node.value, Value::Array(_)) {
            return cx.with_disallow(true, |cx| self.0.decode(node, cx));
        }
        Err(or_a_list(single_error))
    }
}

/// `expected a string, found a number` of the single item: a list of them would do too.
fn or_a_list(mut error: Error) -> Error {
    if let Some(rest) = error.message.strip_prefix("expected ")
        && let Some((expected, found)) = rest.split_once(", found ")
    {
        error.message = format!("expected {expected} or a list of them, found {found}");
    }
    error
}

impl<T: Encode> Encode for Listable<T> {
    fn encode(&self) -> Value {
        match self.0.as_slice() {
            [item] => item.encode(),
            _ => self.0.encode(),
        }
    }

    fn is_empty_value(&self) -> bool {
        self.0.is_empty()
    }
}
