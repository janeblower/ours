//! The version of the format, and what brings a document written for an earlier one, or with a
//! name that has since moved, to the current one before it is read.

use ours_json::{Member, Value};

use crate::tree::Map;
use crate::{Error, Result};

/// The version of the format this build reads.
pub const CURRENT: u64 = 1;

/// What a document without `version` is: files written before the field existed are version 1,
/// and stay so after the format moves on.
const UNVERSIONED: u64 = 1;

/// What takes a document of one version to the next: `STEPS[n - 1]` reads version `n` as `n + 1`,
/// with a warning for each thing it rewrote.
type Step = fn(&mut Map, &mut Vec<String>) -> Result<()>;
const STEPS: &[Step] = &[];

const _: () = assert!(STEPS.len() as u64 == CURRENT - 1);

/// Takes `version` out of the document and brings the rest to the current version. A later
/// version is refused before anything else is read: its sections may mean something else.
pub fn migrate(root: &mut Map, warnings: &mut Vec<String>) -> Result<()> {
    let version = match root.take("version") {
        None => UNVERSIONED,
        Some(member) => version(&member)?,
    };
    for step in &STEPS[(version - 1) as usize..] {
        step(root, warnings)?;
    }
    experimental(root, warnings)
}

fn version(member: &Member) -> Result<u64> {
    let span = member.value.span;
    let Value::Number(number) = &member.value.value else {
        return Err(Error::at_span(span, "version: expected a whole number"));
    };
    let version: u64 = number
        .as_str()
        .parse()
        .map_err(|_| Error::at_span(span, "version: expected a whole number"))?;
    if version > CURRENT {
        return Err(Error::at_span(
            span,
            format!(
                "configuration format version {version} is newer than this build reads ({CURRENT}): update ours, or see {}",
                crate::MIGRATION
            ),
        ));
    }
    if version == 0 {
        return Err(Error::at_span(span, format!("version: expected {CURRENT}")));
    }
    Ok(version)
}

/// `experimental.cache_file`, the name sing-box gives it, is the section `cache`.
fn experimental(root: &mut Map, warnings: &mut Vec<String>) -> Result<()> {
    let Some(entry) = root.take("experimental") else {
        return Ok(());
    };
    let mut old = Map::new(entry.value, "experimental")?;
    for key in ["clash_api", "v2ray_api"] {
        if let Some(member) = old.take(key) {
            return Err(Error::at_span(
                member.key_span,
                format!(
                    "experimental: `{key}` is not supported: the running process has its own Admin API, see docs/usage/dashboard.md"
                ),
            ));
        }
    }
    let cache = old.take("cache_file");
    old.finish("experimental", &["cache_file"])?;
    warnings.push(format!("`experimental.cache_file` is the section `cache`: the old name is still read, write `cache:` at the top level; see {}", crate::MIGRATION));
    let Some(cache) = cache else { return Ok(()) };
    if root.contains("cache") {
        return Err(Error::at_span(
            cache.key_span,
            "`experimental.cache_file` and `cache` are one section: keep `cache`",
        ));
    }
    root.push(Member {
        key: "cache".into(),
        key_span: cache.key_span,
        value: cache.value,
    });
    Ok(())
}
