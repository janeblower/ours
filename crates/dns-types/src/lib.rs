//! DNS wire values and rule interfaces shared by the router and the optional resolver.
pub use ours_dns_wire as message;
pub mod client;
pub mod filter;
pub mod options;
pub mod response;
pub mod rules;
pub use message::{Message, Name, Question, Record};
