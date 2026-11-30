//! Rule-sets taken from V2Ray/Xray `geosite.dat` and `geoip.dat`: the entries a rule-set's
//! categories select become headless rules, matched like any other rule-set's.

use ours_codec::types::Listable;
use ours_geodat::{DomainType, Entry, Selector};

use crate::options::{DefaultHeadlessRule, HeadlessRule};

/// The rules of `categories` in a dat file: one rule with every domain and address, and one
/// inverted rule for each address entry that matches outside its prefixes. Categories that
/// select nothing leave no rules, which match nothing, as in Xray.
pub fn rules(data: &[u8], categories: &[String]) -> Result<Vec<HeadlessRule>, String> {
    if categories.is_empty() {
        return Err("a dat rule-set needs `category`".to_string());
    }
    let mut merged = DefaultHeadlessRule::default();
    let mut rules = Vec::new();
    for category in categories {
        let selector = Selector::parse(category)?;
        match ours_geodat::find(data, &selector)
            .map_err(|error| format!("category {category}: {error}"))?
        {
            Entry::Site(domains) => {
                for domain in domains {
                    let list = match domain.kind {
                        DomainType::Full => &mut merged.domain,
                        DomainType::Suffix => &mut merged.domain_suffix,
                        DomainType::Keyword => &mut merged.domain_keyword,
                        DomainType::Regex => &mut merged.domain_regex,
                    };
                    list.0.push(domain.value);
                }
            }
            Entry::Ip { cidrs, reverse } => {
                let cidrs = cidrs
                    .iter()
                    .map(|cidr| format!("{}/{}", cidr.ip, cidr.prefix));
                if reverse {
                    rules.push(default(DefaultHeadlessRule {
                        ip_cidr: Listable(cidrs.collect()),
                        invert: true,
                        ..Default::default()
                    }));
                } else {
                    merged.ip_cidr.0.extend(cidrs);
                }
            }
        }
    }
    if merged != DefaultHeadlessRule::default() {
        rules.insert(0, default(merged));
    }
    Ok(rules)
}

fn default(rule: DefaultHeadlessRule) -> HeadlessRule {
    HeadlessRule {
        type_name: "default".to_string(),
        default_options: rule,
        ..Default::default()
    }
}
