//! The filter of one configuration and the lists compiled so far: which client asks, which rule
//! decides a name, the answer a blocked query gets.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ours_api::Metadata;
use ours_dns_types::message::{
    CLASS_INET, Message, Name, RCODE_NAME_ERROR, RCODE_REFUSED, RCODE_SUCCESS, Record, TYPE_A,
    TYPE_AAAA, TYPE_CNAME,
};
use ours_dns_types::response;

use crate::list::{Compiled, Found, Hit, Lookup};
use crate::rules::{self, Client, Rewrite};
use crate::syntax::{BlockResponse, Options};

/// A list as the filter uses it.
pub struct Active {
    pub name: Arc<str>,
    pub allow: bool,
    pub compiled: Arc<Compiled>,
}

pub struct Profile {
    pub name: Arc<str>,
    /// Which of the engine's lists apply, by position; all when `None`.
    lists: Option<Vec<bool>>,
    pub enabled: bool,
}

pub struct Engine {
    pub options: Arc<Options>,
    pub lists: Vec<Active>,
    disabled: HashSet<Box<str>>,
    profiles: Vec<Profile>,
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Pass,
    Allow(Hit),
    Block(Hit),
    Rewrite(Hit, Vec<Rewrite>),
}

impl Engine {
    /// The filter of `options` with `lists`, in the order of the section, the section's own
    /// rules last.
    pub fn new(options: Arc<Options>, lists: Vec<Active>) -> Engine {
        let disabled = lists
            .iter()
            .flat_map(|list| list.compiled.badfilter.iter().cloned())
            .collect();
        let profiles = options
            .clients
            .iter()
            .map(|client| Profile {
                name: client.name.as_str().into(),
                lists: client.lists.as_ref().map(|names| {
                    lists
                        .iter()
                        .map(|list| {
                            list.allow
                                || &*list.name == crate::RULES
                                || names.iter().any(|name| *name == *list.name)
                        })
                        .collect()
                }),
                enabled: client.enabled,
            })
            .collect();
        Engine {
            options,
            lists,
            disabled,
            profiles,
        }
    }

    /// The configured client a query comes from: the first whose conditions all hold.
    pub fn profile(&self, metadata: Option<&Metadata>) -> Option<&Profile> {
        let metadata = metadata?;
        let source = metadata.source.ip().to_canonical();
        let user = metadata.user();
        self.options
            .clients
            .iter()
            .position(|client| {
                (client.sources.is_empty()
                    || client
                        .sources
                        .iter()
                        .any(|(base, bits)| rules::in_network(source, *base, *bits)))
                    && (client.inbounds.is_empty()
                        || client
                            .inbounds
                            .iter()
                            .any(|inbound| **inbound == *metadata.inbound))
                    && (client.users.is_empty()
                        || user.is_some_and(|user| client.users.iter().any(|known| known == user)))
                    && !(client.sources.is_empty()
                        && client.inbounds.is_empty()
                        && client.users.is_empty())
            })
            .map(|index| &self.profiles[index])
    }

    pub fn profile_named(&self, name: &str) -> Option<&Profile> {
        self.profiles.iter().find(|profile| &*profile.name == name)
    }

    /// What the rules say of `domain` asked as `qtype`, by AdGuard's precedence: important
    /// exceptions, important blocks, exceptions, rewrites, blocks.
    pub fn verdict(
        &self,
        domain: &str,
        qtype: u16,
        address: Option<IpAddr>,
        profile: Option<&Profile>,
    ) -> Verdict {
        let client = Client {
            address,
            name: profile.map(|profile| &*profile.name),
        };
        let mut stack = [0; 256];
        let heap: Vec<u8>;
        let reversed = match stack.get_mut(..domain.len()) {
            Some(reversed) => {
                reversed
                    .iter_mut()
                    .zip(domain.bytes().rev())
                    .for_each(|(slot, byte)| *slot = byte);
                &*reversed
            }
            None => {
                heap = domain.bytes().rev().collect();
                &heap
            }
        };
        let name = Lookup {
            domain,
            reversed,
            qtype,
            client: &client,
        };
        let mut found = Found::default();
        for (index, list) in self.lists.iter().enumerate() {
            if profile
                .and_then(|profile| profile.lists.as_ref())
                .is_some_and(|applies| !applies[index])
            {
                continue;
            }
            list.compiled
                .lookup(index, &name, &self.disabled, &mut found);
        }
        if let Some(hit) = found.important_allow {
            return Verdict::Allow(hit);
        }
        if let Some(hit) = found.important_block {
            return Verdict::Block(hit);
        }
        if let Some(hit) = found.allow {
            return Verdict::Allow(hit);
        }
        if !found.rewrites.is_empty() && found.rewrites_lifted.is_none() {
            let hit = found.rewrites[0].0.clone();
            return Verdict::Rewrite(
                hit,
                found
                    .rewrites
                    .into_iter()
                    .map(|(_, rewrite)| rewrite)
                    .collect(),
            );
        }
        match found.block {
            Some(hit) => Verdict::Block(hit),
            None => Verdict::Pass,
        }
    }

    pub fn rules(&self) -> usize {
        self.lists.iter().map(|list| list.compiled.rules).sum()
    }

    pub fn heap_bytes(&self) -> usize {
        self.lists
            .iter()
            .map(|list| list.compiled.heap_bytes())
            .sum()
    }

    /// The answer to a blocked query.
    pub fn blocked(&self, query: &Message) -> Message {
        let Some(question) = query.questions.first() else {
            return response::status(query, RCODE_REFUSED);
        };
        let ttl = self.options.blocked_ttl;
        match &self.options.block_response {
            BlockResponse::NullIp => {
                let null = [
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                ];
                response::addresses(query.id, question, &null, ttl)
            }
            BlockResponse::Addresses(addresses) => {
                response::addresses(query.id, question, addresses, ttl)
            }
            BlockResponse::NxDomain => response::status(query, RCODE_NAME_ERROR),
            BlockResponse::Refused => response::status(query, RCODE_REFUSED),
        }
    }
}

/// The answer `$dnsrewrite` rules give: a code, or records of the asked type.
pub fn rewritten(query: &Message, rewrites: &[Rewrite], ttl: u32) -> Message {
    if let Some(Rewrite::Rcode(code)) = rewrites
        .iter()
        .find(|rewrite| matches!(rewrite, Rewrite::Rcode(_)))
    {
        return response::status(query, *code);
    }
    let Some(question) = query.questions.first() else {
        return response::status(query, RCODE_REFUSED);
    };
    let addresses: Vec<IpAddr> = rewrites
        .iter()
        .filter_map(|rewrite| {
            if let Rewrite::Address(address) = rewrite {
                Some(*address)
            } else {
                None
            }
        })
        .collect();
    let mut answer = response::addresses(query.id, question, &addresses, ttl);
    if answer.answers.is_empty()
        && let Some(Rewrite::Cname(target)) = rewrites
            .iter()
            .find(|rewrite| matches!(rewrite, Rewrite::Cname(_)))
        && let Ok(name) = Name::parse(target)
    {
        answer.answers.push(Record {
            name: question.name.clone(),
            rtype: TYPE_CNAME,
            class: CLASS_INET,
            ttl,
            data: name.wire().to_vec(),
        });
    }
    answer.set_rcode(RCODE_SUCCESS);
    answer
}

/// The name in a record's data, as CNAME records hold it.
pub fn data_name(data: &[u8]) -> Option<String> {
    let mut name = String::with_capacity(data.len());
    let mut at = 0;
    loop {
        let length = usize::from(*data.get(at)?);
        if length == 0 {
            break;
        }
        if at > 0 {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(data.get(at + 1..at + 1 + length)?));
        at += 1 + length;
    }
    name.make_ascii_lowercase();
    Some(name)
}

/// The names and addresses an answer leads to, beyond the question's name, with the record type
/// that names each: CNAME targets, then addresses.
pub fn answer_targets(response: &Message) -> Vec<(String, u16)> {
    let mut targets = Vec::with_capacity(response.answers.len());
    for record in &response.answers {
        match record.rtype {
            TYPE_CNAME => targets.extend(data_name(&record.data).map(|name| (name, TYPE_CNAME))),
            TYPE_A | TYPE_AAAA => targets.extend(
                record
                    .address()
                    .map(|address| (address.to_string(), record.rtype)),
            ),
            _ => {}
        }
    }
    targets
}
