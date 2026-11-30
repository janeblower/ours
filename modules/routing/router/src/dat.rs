//! Rule-sets taken from V2Ray/Xray `geosite.dat` and `geoip.dat`: the entries a rule-set's
//! categories select become the rules of a binary rule-set, built straight from the file.

use std::io::{BufRead, Seek};

use ours_geodat::{DomainType, Kind, Reader, Record, Selector};
use ours_srs::{DefaultRule, IpSet, MatcherBuilder, Rule};

/// What one category adds whose order shows in the rules.
#[derive(Default)]
struct Found {
    keywords: Vec<String>,
    regexes: Vec<String>,
    inverted: Option<Vec<(std::net::IpAddr, u8)>>,
}

/// The rules of `categories` in a dat file: one rule with every domain and address, and one
/// inverted rule for each address entry that matches outside its prefixes. Categories that
/// select nothing leave no rules, which match nothing, as in Xray. The file is read in one pass,
/// holding only the entry being taken.
pub fn rules(file: impl BufRead + Seek, categories: &[String]) -> Result<Vec<Rule>, String> {
    if categories.is_empty() {
        return Err("a dat rule-set needs `category`".to_string());
    }
    let selectors = categories
        .iter()
        .map(|category| Selector::parse(category))
        .collect::<Result<Vec<_>, _>>()?;
    let mut found: Vec<Option<Found>> = categories.iter().map(|_| None).collect();
    let mut domains = MatcherBuilder::new(false);
    let mut prefixes = Vec::new();
    let mut reader = Reader::new(file)?;
    while found.iter().any(Option::is_none) {
        let Some((code, entry)) = reader.next(|code| {
            selectors.iter().zip(&found).any(|(selector, found)| {
                found.is_none() && selector.code.eq_ignore_ascii_case(code)
            })
        })?
        else {
            break;
        };
        for (index, selector) in selectors.iter().enumerate() {
            if found[index].is_some() || !selector.code.eq_ignore_ascii_case(code) {
                continue;
            }
            let mut part = Found::default();
            let mut cidrs = Vec::new();
            let kind = ours_geodat::decode(entry, selector, |record| {
                match record {
                    Record::Domain(DomainType::Full | DomainType::Suffix, "") => {
                        return Err("domain: empty item is not allowed".to_string());
                    }
                    Record::Domain(DomainType::Full, value) => domains.domain(value),
                    Record::Domain(DomainType::Suffix, value) => domains.suffix(value),
                    Record::Domain(DomainType::Keyword, value) => {
                        part.keywords.push(value.to_string())
                    }
                    Record::Domain(DomainType::Regex, value) => {
                        part.regexes.push(value.to_string())
                    }
                    Record::Cidr(cidr) => cidrs.push((cidr.ip, cidr.prefix)),
                }
                Ok(())
            })
            .map_err(|error| format!("category {}: {error}", categories[index]))?;
            match kind {
                Kind::Ip { reverse: true } => part.inverted = Some(cidrs),
                _ => prefixes.append(&mut cidrs),
            }
            found[index] = Some(part);
        }
    }
    let mut merged = DefaultRule::default();
    let mut rules = Vec::new();
    for ((category, selector), part) in categories.iter().zip(&selectors).zip(found) {
        let part = part.ok_or_else(|| {
            format!(
                "category {category}: no code `{}` in the file",
                selector.code
            )
        })?;
        merged.domain_keyword.extend(part.keywords);
        merged.domain_regex.extend(part.regexes);
        if let Some(cidrs) = part.inverted {
            rules.push(Rule::Default(Box::new(DefaultRule {
                ip_cidr: set(&cidrs),
                invert: true,
                ..Default::default()
            })));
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
