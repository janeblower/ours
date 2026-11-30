//! What routing does with the contract's rule types: walks the rules in order and keeps the
//! conditions of modules as a rule has them written. The contract keeps only the types its traits
//! name.

pub mod rules;
pub mod walk;
