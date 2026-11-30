//! The `dns` section as its types decode it: servers, rules and their actions, records.

mod action;
mod dns;
mod nested;
#[cfg(not(feature = "records"))]
mod no_record;
mod rcode;
#[cfg(feature = "records")]
mod record;
mod rule;

pub use action::*;
pub use dns::*;
pub use nested::{
    DNS_RULE_ACTION_NESTED_UNSUPPORTED_MESSAGE, decode_logical_fields, json_field_names,
    reject_nested_rule_action,
};
#[cfg(not(feature = "records"))]
pub use no_record::DNSRecordOptions;
pub use rcode::DNSRCode;
#[cfg(feature = "records")]
pub use record::*;
pub use rule::*;
