//! `ours client` in a build without the clients module.

use std::path::Path;

use ours_api::config::Config;

pub const USAGE: &str = "       ours client ...   (feature `clients`)";

const MISSING: &str = "this build has no clients module (feature `clients`)";

pub fn run(
    _: &str,
    _: &[String],
    _: &std::collections::HashMap<String, String>,
    _: &Config,
    _: &str,
    _: Option<&Path>,
) -> Result<(), String> {
    Err(MISSING.into())
}

pub fn api(_: &str, _: &ours_json::Value, _: &Config, _: &str) -> Result<ui::Clients, String> {
    Err(MISSING.into())
}
