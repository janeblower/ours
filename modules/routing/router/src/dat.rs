//! Rule-sets taken from V2Ray/Xray `geosite.dat` and `geoip.dat`: the entries a rule-set's
//! categories select become the rules of a binary rule-set, built straight from the file.

use ours_geodat::{DomainType, Kind, Record, Selector};
use ours_srs::{DefaultRule, IpSet, MatcherBuilder, Rule};

/// The rules of `categories` in a dat file: one rule with every domain and address, and one
/// inverted rule for each address entry that matches outside its prefixes. Categories that
/// select nothing leave no rules, which match nothing, as in Xray.
pub fn rules(data: &[u8], categories: &[String]) -> Result<Vec<Rule>, String> {
    if categories.is_empty() {
        return Err("a dat rule-set needs `category`".to_string());
    }
    let mut merged = DefaultRule::default();
    let mut domains = MatcherBuilder::new(false);
    let mut prefixes = Vec::new();
    let mut rules = Vec::new();
    for category in categories {
        let selector = Selector::parse(category)?;
        let mut cidrs = Vec::new();
        let kind = ours_geodat::visit(data, &selector, |record| {
            match record {
                Record::Domain(DomainType::Full | DomainType::Suffix, "") => {
                    return Err("domain: empty item is not allowed".to_string());
                }
                Record::Domain(DomainType::Full, value) => domains.domain(value),
                Record::Domain(DomainType::Suffix, value) => domains.suffix(value),
                Record::Domain(DomainType::Keyword, value) => {
                    merged.domain_keyword.push(value.to_string())
                }
                Record::Domain(DomainType::Regex, value) => {
                    merged.domain_regex.push(value.to_string())
                }
                Record::Cidr(cidr) => cidrs.push((cidr.ip, cidr.prefix)),
            }
            Ok(())
        })
        .map_err(|error| format!("category {category}: {error}"))?;
        match kind {
            Kind::Ip { reverse: true } => rules.push(Rule::Default(Box::new(DefaultRule {
                ip_cidr: set(&cidrs),
                invert: true,
                ..Default::default()
            }))),
            _ => prefixes.append(&mut cidrs),
        }
    }
    merged.domain = (!domains.is_empty()).then(|| domains.build());
    merged.ip_cidr = set(&prefixes);
    if merged.domain.is_some()
        || merged.ip_cidr.is_some()
        || !merged.domain_keyword.is_empty()
        || !merged.domain_regex.is_empty()
    {
        rules.insert(0, Rule::Default(Box::new(merged)));
    }
    Ok(rules)
}

fn set(prefixes: &[(std::net::IpAddr, u8)]) -> Option<IpSet> {
    (!prefixes.is_empty()).then(|| IpSet::from_prefixes(prefixes.iter().copied()))
}
