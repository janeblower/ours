//! What a build without a router falls back to.

use std::collections::HashMap;
use std::sync::Arc;

pub use ours_api::adapter::*;

use ours_api::route::{Action, Rules};
use ours_api::session::Metadata;

/// No rules at all: for builds without a router. A configuration with rules fails.
pub fn no_rules(
    sections: &ours_api::config::Blocks,
    _rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
    _host: Option<&Arc<dyn ours_api::host::Host>>,
) -> Result<Arc<dyn Rules>, String> {
    if sections.canonical_of("route.rules").is_none() {
        Ok(Arc::new(NoRules))
    } else {
        Err("route rules are not built in".to_string())
    }
}

/// No rule-sets: for builds without a router.
pub fn no_rule_sets(
    _tag: &str,
    _blocks: &ours_api::config::Blocks,
    _outbounds: &Outbounds<'_>,
    _cx: &Context<'_>,
) -> Result<Arc<dyn RuleSet>, String> {
    Err("rule-sets are not built in".to_string())
}

struct NoRules;

impl Rules for NoRules {
    fn len(&self) -> usize {
        0
    }

    fn matches(&self, _index: usize, _metadata: &Metadata, _why: Option<&mut String>) -> bool {
        false
    }

    fn action(&self, _index: usize) -> &Action {
        unreachable!("there are no rules")
    }

    fn describe(&self, _index: usize) -> &str {
        unreachable!("there are no rules")
    }
}
