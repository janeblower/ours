//! The `awg` block in a build without AmneziaWG: only what plain WireGuard does is taken, so a
//! configuration that asks for more fails instead of running unobfuscated.

use std::sync::Arc;

use ours_net_info::wireguard::Awg as KernelAwg;
use ours_wireguard::device::Timings;
use ours_wireguard::ext::Wire;
use ours_wireguard::range::Range;

use crate::options::{self, AwgOptions};

const MISSING: &str = "this build has no AmneziaWG (cargo feature `awg`)";

#[derive(Debug, Default, PartialEq)]
pub struct Parsed {
    pub timings: Timings,
    pub kernel: Option<KernelAwg>,
    pub obstacle: Option<String>,
}

impl Parsed {
    pub fn wire(&self) -> Result<Option<Arc<dyn Wire>>, String> {
        Ok(None)
    }
}

/// A number; a range `N-M` is AmneziaWG's.
pub fn range(name: &str, value: &options::Range) -> Result<Option<Range>, String> {
    let range = Range::parse(&value.0)
        .map_err(|error| format!("{name}: {error}"))?
        .filter(|range| *range != Range::one(0));
    if range.is_some_and(|range| range.first != range.last) {
        return Err(format!("{name}: a range: {MISSING}"));
    }
    Ok(range)
}

pub fn parse(options: Option<&AwgOptions>) -> Result<Parsed, String> {
    match options {
        Some(options) if *options != AwgOptions::default() => Err(format!("awg: {MISSING}")),
        _ => Ok(Parsed::default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::Range as Text;

    #[test]
    fn awg_is_refused_and_zero_is_plain() {
        assert_eq!(parse(None), Ok(Parsed::default()));
        assert_eq!(parse(Some(&AwgOptions::default())), Ok(Parsed::default()));
        assert_eq!(
            parse(Some(&AwgOptions {
                jc: 3,
                ..AwgOptions::default()
            })),
            Err(format!("awg: {MISSING}"))
        );
        assert_eq!(
            range("keepalive", &Text("25".into())),
            Ok(Some(Range::one(25)))
        );
        assert!(
            range("keepalive", &Text("10-20".into()))
                .unwrap_err()
                .contains("cargo feature `awg`")
        );
    }
}
