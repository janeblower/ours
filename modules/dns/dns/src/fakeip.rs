//! Fake addresses (`dns/transport/fakeip` in sing-box 1.14.4): a query for a domain is answered
//! with an address of a configured range, one per domain, so a connection to it can be routed
//! by the domain. The table lives in memory; once the range is used up, addresses are given out
//! again from its start. With `store_fakeip`, the cache file writes the table down behind it, and
//! a start with the same ranges takes it back.

use ours_api::lock;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, Weak};

use ours_api::BoxFuture;
use ours_api::cache::{Cache, Journal, Snapshot, Store};
use ours_codec::types::Prefix;
use ours_dns_types::options::FakeIPDNSServerOptions;
use ours_journal::{Decoder, Encoder};
use tracing::info;

use crate::message::{
    CLASS_INET, Message, Name, RCODE_NAME_ERROR, RCODE_SUCCESS, TYPE_A, TYPE_AAAA, TYPE_PTR,
};
use crate::response;

/// sing-box's `C.DefaultDNSTTL`.
pub const TTL: u32 = 600;

/// One family's range and where giving out addresses stands in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    start: u128,
    bits: u8,
    /// The family's width: 32 or 128.
    width: u8,
    current: u128,
}

impl Range {
    fn new(prefix: &Prefix) -> Option<Range> {
        let (value, width) = match prefix.0.addr.to_std()? {
            IpAddr::V4(ip) => (u128::from(u32::from(ip)), 32),
            IpAddr::V6(ip) => (u128::from(ip), 128),
        };
        let bits = prefix.0.bits;
        if bits > width - 2 {
            return None;
        }
        Some(Range {
            start: value,
            bits,
            width,
            current: value.wrapping_add(1),
        })
    }

    fn mask(&self) -> u128 {
        let host = u32::from(self.width - self.bits);
        let all = if self.width == 128 {
            u128::MAX
        } else {
            (1u128 << self.width) - 1
        };
        if host >= 128 {
            0
        } else {
            all & !((1u128 << host) - 1)
        }
    }

    fn contains(&self, value: u128) -> bool {
        value & self.mask() == self.start & self.mask()
    }

    /// The address with every host bit set, never given out.
    fn last(&self) -> u128 {
        let all = if self.width == 128 {
            u128::MAX
        } else {
            (1u128 << self.width) - 1
        };
        self.start | (all & !self.mask())
    }

    fn next(&mut self) -> u128 {
        let mut next = self.current.wrapping_add(1);
        if next == self.last() || !self.contains(next) {
            next = (self.start & self.mask()).wrapping_add(2);
        }
        self.current = next;
        next
    }

    fn next_address(&mut self) -> IpAddr {
        let next = self.next();
        self.address(next)
    }

    fn address(&self, value: u128) -> IpAddr {
        if self.width == 32 {
            IpAddr::V4(Ipv4Addr::from(value as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(value))
        }
    }

    fn value(ip: IpAddr) -> u128 {
        match ip {
            IpAddr::V4(ip) => u128::from(u32::from(ip)),
            IpAddr::V6(ip) => u128::from(ip),
        }
    }
}

#[derive(Default)]
struct Table {
    by_address: HashMap<IpAddr, String>,
    v4: HashMap<String, IpAddr>,
    v6: HashMap<String, IpAddr>,
    /// The flows to each address that run now.
    held: HashMap<IpAddr, usize>,
}

impl Table {
    fn assign(&mut self, address: IpAddr, domain: &str) {
        let v6 = address.is_ipv6();
        if let Some(old) = self.by_address.insert(address, domain.to_string()) {
            if v6 {
                self.v6.remove(&old)
            } else {
                self.v4.remove(&old)
            };
        }
        if v6 {
            self.v6.insert(domain.to_string(), address)
        } else {
            self.v4.insert(domain.to_string(), address)
        };
    }
}

/// Where the table is written down.
struct Binding {
    /// The cache file attached last; `None` for none.
    cache: Option<Weak<dyn Cache>>,
    journal: Option<Arc<dyn Journal>>,
}

/// The table of fake addresses.
pub struct FakeIp {
    ranges: Mutex<(Option<Range>, Option<Range>)>,
    table: Mutex<Table>,
    /// `None` until first attached.
    binding: Mutex<Option<Binding>>,
}

const RECORD_ASSIGN: u8 = 0;
const RECORD_RANGES: u8 = 1;

fn encode_range(encoder: &mut Encoder, range: Option<Range>) {
    match range {
        Some(range) => encoder
            .u8(1)
            .u128(range.start)
            .u8(range.bits)
            .u128(range.current),
        None => encoder.u8(0),
    };
}

fn decode_range(decoder: &mut Decoder<'_>) -> Option<Option<(u128, u8, u128)>> {
    match decoder.u8()? {
        0 => Some(None),
        1 => Some(Some((decoder.u128()?, decoder.u8()?, decoder.u128()?))),
        _ => None,
    }
}

enum Record {
    /// An address given out: it becomes its family's current one.
    Assign {
        value: u128,
        v6: bool,
        domain: String,
    },
    /// Each family's range and its current address.
    Ranges(Option<(u128, u8, u128)>, Option<(u128, u8, u128)>),
}

impl Record {
    fn decode(bytes: &[u8]) -> Option<Record> {
        let mut decoder = Decoder::new(bytes);
        let record = match decoder.u8()? {
            RECORD_ASSIGN => {
                let value = decoder.u128()?;
                let v6 = match decoder.u8()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                Record::Assign {
                    value,
                    v6,
                    domain: decoder.str()?.to_string(),
                }
            }
            RECORD_RANGES => {
                Record::Ranges(decode_range(&mut decoder)?, decode_range(&mut decoder)?)
            }
            _ => return None,
        };
        decoder.is_empty().then_some(record)
    }
}

fn assign_record(address: IpAddr, domain: &str) -> Vec<u8> {
    Encoder::new()
        .u8(RECORD_ASSIGN)
        .u128(Range::value(address))
        .u8(u8::from(address.is_ipv6()))
        .str(domain)
        .finish()
}

pub use ours_api::dns::FakeIp as Lookup;

impl FakeIp {
    fn new(v4: Option<Range>, v6: Option<Range>) -> FakeIp {
        FakeIp {
            ranges: Mutex::new((v4, v6)),
            table: Mutex::new(Table::default()),
            binding: Mutex::new(None),
        }
    }

    /// Has `cache` write the table down, or nothing when it is `None` or does not store fake
    /// addresses. The first time, the table starts from what the cache file holds; later, a
    /// reload that changed the cache file has it start from the table.
    pub fn attach(self: &Arc<Self>, tag: &str, cache: Option<&Arc<dyn Cache>>) {
        let mut binding = lock(&self.binding);
        let first = binding.is_none();
        if let Some(bound) = binding.as_ref() {
            let same = match (&bound.cache, cache) {
                (Some(bound), Some(cache)) => std::ptr::addr_eq(bound.as_ptr(), Arc::as_ptr(cache)),
                (None, None) => true,
                _ => false,
            };
            if same {
                return;
            }
        }
        let storing = cache.filter(|cache| cache.store_fakeip());
        if first && let Some(cache) = storing {
            self.restore(tag, &cache.load(Store::FakeIp(tag)));
        }
        let owner: Weak<dyn Snapshot> = Arc::downgrade(self) as Weak<FakeIp>;
        let journal =
            storing.and_then(|cache| cache.journal(Store::FakeIp(tag), &self.snapshot(), owner));
        *binding = Some(Binding {
            cache: cache.map(Arc::downgrade),
            journal,
        });
    }

    /// Takes the table from `records` if they were written for the same ranges.
    fn restore(&self, tag: &str, records: &[Vec<u8>]) {
        let Some(records) = records
            .iter()
            .map(|record| Record::decode(record))
            .collect::<Option<Vec<_>>>()
        else {
            info!("fakeip[{tag}]: the stored table is damaged and dropped");
            return;
        };
        let mut ranges = lock(&self.ranges);
        let same = |stored: Option<(u128, u8, u128)>, range: Option<Range>| {
            stored.map(|(start, bits, _)| (start, bits))
                == range.map(|range| (range.start, range.bits))
        };
        if records.iter().any(|record| matches!(record, Record::Ranges(v4, v6) if !same(*v4, ranges.0) || !same(*v6, ranges.1))) {
            info!("fakeip[{tag}]: ranges changed, the stored table is dropped");
            return;
        }
        let mut restored = *ranges;
        let mut table = Table::default();
        for record in records {
            match record {
                Record::Ranges(v4, v6) => {
                    for (range, stored) in [(restored.0.as_mut(), v4), (restored.1.as_mut(), v6)] {
                        if let (Some(range), Some((_, _, current))) = (range, stored) {
                            range.current = current;
                        }
                    }
                }
                Record::Assign { value, v6, domain } => {
                    let range = if v6 {
                        restored.1.as_mut()
                    } else {
                        restored.0.as_mut()
                    };
                    let Some(range) = range.filter(|range| range.contains(value)) else {
                        info!("fakeip[{tag}]: the stored table is damaged and dropped");
                        return;
                    };
                    range.current = value;
                    table.assign(range.address(value), &domain);
                }
            }
        }
        *ranges = restored;
        *lock(&self.table) = table;
    }

    /// The address of `domain`, given out now if it has none.
    pub fn create(&self, domain: &str, v6: bool) -> Result<IpAddr, String> {
        if let Some(address) = self.find(domain, v6) {
            return Ok(address);
        }
        // Serialize assignments with attach so a new journal starts from a consistent table.
        let binding = lock(&self.binding);
        let mut ranges = lock(&self.ranges);
        if let Some(address) = self.find(domain, v6) {
            return Ok(address);
        }
        let range = if v6 { &mut ranges.1 } else { &mut ranges.0 };
        let Some(range) = range else {
            return Err(format!(
                "missing IPv{} fakeip address range",
                if v6 { 6 } else { 4 }
            ));
        };
        let mut table = lock(&self.table);
        // Giving out passes over the addresses of running flows, so a long session keeps its
        // domain when the range wraps; with every address held, the oldest goes anyway.
        let mut address = range.next_address();
        for _ in 0..table.held.len() {
            if !table.held.contains_key(&address) {
                break;
            }
            address = range.next_address();
        }
        table.assign(address, domain);
        drop(table);
        drop(ranges);
        if let Some(journal) = binding.as_ref().and_then(|bound| bound.journal.as_ref()) {
            journal.append(&assign_record(address, domain));
        }
        Ok(address)
    }

    fn find(&self, domain: &str, v6: bool) -> Option<IpAddr> {
        let table = lock(&self.table);
        if v6 {
            table.v6.get(domain).copied()
        } else {
            table.v4.get(domain).copied()
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ranges = lock(&self.ranges);
        let value = Range::value(ip);
        match ip {
            IpAddr::V4(_) => ranges.0.is_some_and(|range| range.contains(value)),
            IpAddr::V6(_) => ranges.1.is_some_and(|range| range.contains(value)),
        }
    }

    /// Keeps `ip` with its domain while the returned hold lives; none for an address nobody
    /// was given.
    pub fn hold(self: &Arc<Self>, ip: IpAddr) -> Option<Hold> {
        let address = ip.to_canonical();
        let mut table = lock(&self.table);
        if !table.by_address.contains_key(&address) {
            return None;
        }
        *table.held.entry(address).or_default() += 1;
        Some(Hold {
            store: Arc::downgrade(self),
            address,
        })
    }

    /// The answer to a PTR query for an address of the ranges, from the table: a fake address
    /// means nothing upstream, so it is never asked there. `None` for any other name.
    pub fn answer_ptr(&self, query: &Message) -> Option<Message> {
        let question = query
            .questions
            .first()
            .filter(|question| question.qtype == TYPE_PTR)?;
        let domain = match self.lookup(reverse_address(&question.name)?) {
            Lookup::Real => return None,
            Lookup::Missing => return Some(response::status(query, RCODE_NAME_ERROR)),
            Lookup::Domain(domain) => domain,
        };
        let mut response = response::status(query, RCODE_SUCCESS);
        let data = Name::parse(&domain).ok()?.wire().to_vec();
        response.answers.push(crate::message::Record {
            name: question.name.clone(),
            rtype: TYPE_PTR,
            class: CLASS_INET,
            ttl: TTL,
            data,
        });
        Some(response)
    }

    pub fn lookup(&self, ip: IpAddr) -> Lookup {
        let ip = ip.to_canonical();
        if !self.contains(ip) {
            return Lookup::Real;
        }
        match lock(&self.table).by_address.get(&ip) {
            Some(domain) => Lookup::Domain(domain.clone()),
            None => Lookup::Missing,
        }
    }
}

/// The address a full reverse name, `d.c.b.a.in-addr.arpa` or 32 nibbles of `ip6.arpa`,
/// stands for.
fn reverse_address(name: &Name) -> Option<IpAddr> {
    let labels: Vec<&[u8]> = name.labels().collect();
    let (address, zone) = labels.split_at(labels.len().checked_sub(2)?);
    let zone_is =
        |first: &[u8]| zone[0].eq_ignore_ascii_case(first) && zone[1].eq_ignore_ascii_case(b"arpa");
    let text = |label: &[u8]| std::str::from_utf8(label).ok().map(str::to_string);
    if zone_is(b"in-addr") && address.len() == 4 {
        let mut octets = [0u8; 4];
        for (octet, label) in octets.iter_mut().rev().zip(address) {
            let text = text(label)?;
            if text.len() > 1 && text.starts_with('0') {
                return None;
            }
            *octet = text.parse().ok()?;
        }
        return Some(IpAddr::from(octets));
    }
    if zone_is(b"ip6") && address.len() == 32 {
        let mut value = 0u128;
        for label in address.iter().rev() {
            let [digit] = label else { return None };
            value = (value << 4) | u128::from(char::from(*digit).to_digit(16)?);
        }
        return Some(IpAddr::V6(Ipv6Addr::from(value)));
    }
    None
}

/// A running flow's claim on its fake address.
pub struct Hold {
    store: Weak<FakeIp>,
    address: IpAddr,
}

impl Drop for Hold {
    fn drop(&mut self) {
        let Some(store) = self.store.upgrade() else {
            return;
        };
        let mut table = lock(&store.table);
        if let std::collections::hash_map::Entry::Occupied(mut held) =
            table.held.entry(self.address)
        {
            *held.get_mut() -= 1;
            if *held.get() == 0 {
                held.remove();
            }
        }
    }
}

impl Snapshot for FakeIp {
    /// The addresses given out, then the ranges with where giving out stands, as those set it
    /// back.
    fn snapshot(&self) -> Vec<Vec<u8>> {
        let ranges = *lock(&self.ranges);
        let table = lock(&self.table);
        let mut records: Vec<Vec<u8>> = table
            .by_address
            .iter()
            .map(|(address, domain)| assign_record(*address, domain))
            .collect();
        let mut encoder = Encoder::new();
        encoder.u8(RECORD_RANGES);
        encode_range(&mut encoder, ranges.0);
        encode_range(&mut encoder, ranges.1);
        records.push(encoder.finish());
        records
    }
}

/// The `fakeip` server.
pub struct Transport {
    tag: String,
    store: Arc<FakeIp>,
    v4: bool,
    v6: bool,
}

impl Transport {
    pub fn new(tag: &str, options: &FakeIPDNSServerOptions) -> Result<Transport, String> {
        let range = |prefix: Option<&Prefix>, field| {
            prefix
                .map(|prefix| {
                    Range::new(prefix).ok_or_else(|| {
                        format!("{field}: fakeip range needs at least two host bits")
                    })
                })
                .transpose()
        };
        let v4 = range(options.inet4_range.as_ref(), "inet4_range")?;
        let v6 = range(options.inet6_range.as_ref(), "inet6_range")?;
        if v4.is_none() && v6.is_none() {
            return Err("at least one of inet4_range or inet6_range must be set".to_string());
        }
        Ok(Transport {
            tag: tag.to_string(),
            store: Arc::new(FakeIp::new(v4, v6)),
            v4: v4.is_some(),
            v6: v6.is_some(),
        })
    }

    fn answer(&self, query: &Message) -> Result<Message, String> {
        let question = &query.questions[0];
        if question.qtype != TYPE_A && question.qtype != TYPE_AAAA {
            return Err("only IP queries are supported by fakeip".to_string());
        }
        let v6 = question.qtype == TYPE_AAAA;
        if (!v6 && !self.v4) || (v6 && !self.v6) {
            return Ok(response::status(query, crate::message::RCODE_SUCCESS));
        }
        // One address per name, whatever case a resolver asks it in.
        let domain = question.name.to_ascii_lowercase().domain();
        if domain.len() > 255 {
            return Err("domain name too long for fakeip".to_string());
        }
        let address = self.store.create(&domain, v6)?;
        Ok(response::addresses(query.id, question, &[address], TTL))
    }
}

impl crate::transport::Transport for Transport {
    fn kind(&self) -> &'static str {
        "fakeip"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(async move { self.answer(query) })
    }

    fn fake_ip(&self) -> Option<&Arc<FakeIp>> {
        Some(&self.store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(v4: &str) -> FakeIp {
        let prefix = Prefix(ours_codec::types::IpPrefix::parse(v4).unwrap());
        FakeIp::new(Range::new(&prefix), None)
    }

    #[test]
    fn transport_rejects_ranges_without_assignable_addresses() {
        for cidr in ["198.18.0.0/31", "198.18.0.0/32", "fd00::/127", "fd00::/128"] {
            let prefix = Prefix(ours_codec::types::IpPrefix::parse(cidr).unwrap());
            let (options, field) = if cidr.contains(':') {
                (
                    FakeIPDNSServerOptions {
                        inet4_range: Some(Prefix(
                            ours_codec::types::IpPrefix::parse("198.18.0.0/30").unwrap(),
                        )),
                        inet6_range: Some(prefix),
                    },
                    "inet6_range",
                )
            } else {
                (
                    FakeIPDNSServerOptions {
                        inet4_range: Some(prefix),
                        inet6_range: None,
                    },
                    "inet4_range",
                )
            };
            let Err(error) = Transport::new("fake", &options) else {
                panic!("accepted {cidr}");
            };
            assert!(error.starts_with(field), "{error}");
        }
    }

    #[test]
    fn a_name_gets_one_address_in_any_case() {
        let options = FakeIPDNSServerOptions {
            inet4_range: Some(Prefix(
                ours_codec::types::IpPrefix::parse("198.18.0.0/15").unwrap(),
            )),
            inet6_range: None,
        };
        let transport = Transport::new("fake", &options).unwrap();
        let ask = |name: &str| {
            let query = Message::query(crate::Question::new(
                crate::Name::parse(name).unwrap(),
                crate::message::TYPE_A,
            ));
            transport.answer(&query).unwrap().addresses()
        };
        assert_eq!(ask("a.example"), ask("A.Example"));
    }

    #[test]
    fn a_range_with_host_bits_set_is_not_left() {
        for (cidr, addresses) in [
            ("198.19.255.254/15", ["198.18.0.2", "198.18.0.3"]),
            ("198.18.0.5/29", ["198.18.0.2", "198.18.0.3"]),
            ("fd00::fffe/112", ["fd00::2", "fd00::3"]),
        ] {
            let prefix = Prefix(ours_codec::types::IpPrefix::parse(cidr).unwrap());
            let mut range = Range::new(&prefix).unwrap();
            let given = [range.next_address(), range.next_address()];
            assert_eq!(given.map(|ip| ip.to_string()), addresses, "{cidr}");
        }
    }

    /// A family with no range gets an empty answer, so a client goes on with the other one; no
    /// other type is answered at all.
    #[test]
    fn only_the_families_with_a_range_are_answered() {
        let prefix = |cidr: &str| Some(Prefix(ours_codec::types::IpPrefix::parse(cidr).unwrap()));
        let (v4, v6) = (prefix("198.18.0.0/15"), prefix("fd00::/64"));
        for (inet4_range, inet6_range, a, aaaa) in [
            (v4.clone(), None, 1, 0),
            (None, v6.clone(), 0, 1),
            (v4, v6, 1, 1),
        ] {
            let options = FakeIPDNSServerOptions {
                inet4_range,
                inet6_range,
            };
            let transport = Transport::new("fake", &options).unwrap();
            let ask = |qtype| {
                transport.answer(&Message::query(crate::Question::new(
                    crate::Name::parse("a.example").unwrap(),
                    qtype,
                )))
            };
            for (qtype, answers) in [(TYPE_A, a), (TYPE_AAAA, aaaa)] {
                let response = ask(qtype).unwrap();
                assert_eq!(
                    (response.rcode(), response.answers.len()),
                    (RCODE_SUCCESS, answers),
                    "type {qtype} of {options:?}"
                );
            }
            assert_eq!(
                ask(TYPE_PTR).unwrap_err(),
                "only IP queries are supported by fakeip"
            );
        }
    }

    #[test]
    fn a_held_address_keeps_its_domain_when_the_range_wraps() {
        let store = Arc::new(store("198.18.0.0/29"));
        let held = IpAddr::from([198, 18, 0, 2]);
        assert_eq!(store.create("a.example", false).unwrap(), held);
        let first = store.hold(held).unwrap();
        let second = store
            .hold(IpAddr::from(Ipv4Addr::new(198, 18, 0, 2).to_ipv6_mapped()))
            .unwrap();
        assert!(
            store.hold(IpAddr::from([198, 18, 0, 3])).is_none(),
            "nobody was given .3"
        );
        let given: Vec<IpAddr> = (0..6)
            .map(|n| store.create(&format!("{n}.example"), false).unwrap())
            .collect();
        assert!(!given.contains(&held), "{given:?}");
        assert_eq!(store.lookup(held), Lookup::Domain("a.example".to_string()));
        drop(first);
        store.create("6.example", false).unwrap();
        assert_eq!(
            store.lookup(held),
            Lookup::Domain("a.example".to_string()),
            "the second flow still runs"
        );
        drop(second);
        let given: Vec<IpAddr> = (7..12)
            .map(|n| store.create(&format!("{n}.example"), false).unwrap())
            .collect();
        assert!(given.contains(&held), "{given:?}");
    }

    #[test]
    fn reverse_names_stand_for_full_addresses_only() {
        let name = |text: &str| reverse_address(&Name::parse(text).unwrap());
        assert_eq!(
            name("5.0.18.198.IN-ADDR.arpa."),
            Some(IpAddr::from([198, 18, 0, 5]))
        );
        let v6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa";
        assert_eq!(name(v6), Some("fc00::1".parse().unwrap()));
        for other in [
            "0.18.198.in-addr.arpa",
            "256.0.18.198.in-addr.arpa",
            "05.0.18.198.in-addr.arpa",
            "x.0.18.198.in-addr.arpa",
            "in-addr.arpa",
            "5.0.18.198.example",
            "10.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa",
        ] {
            assert_eq!(name(other), None, "{other}");
        }
    }

    #[test]
    fn a_ptr_query_for_the_range_is_answered_from_the_table() {
        let store = Arc::new(store("198.18.0.0/15"));
        store.create("a.example", false).unwrap();
        let ask = |name: &str| {
            store.answer_ptr(&Message::query(crate::message::Question::new(
                Name::parse(name).unwrap(),
                TYPE_PTR,
            )))
        };
        let answer = ask("2.0.18.198.in-addr.arpa").unwrap();
        assert_eq!(answer.rcode(), RCODE_SUCCESS);
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(
            answer.answers[0].data,
            Name::parse("a.example").unwrap().wire()
        );
        assert_eq!(
            ask("9.0.18.198.in-addr.arpa").unwrap().rcode(),
            RCODE_NAME_ERROR,
            "never given out"
        );
        assert!(
            ask("1.1.1.1.in-addr.arpa").is_none(),
            "a real address goes upstream"
        );
        let a = store.answer_ptr(&Message::query(crate::message::Question::new(
            Name::parse("2.0.18.198.in-addr.arpa").unwrap(),
            TYPE_A,
        )));
        assert!(a.is_none(), "only PTR");
    }

    #[test]
    fn with_every_address_held_the_range_still_gives_out() {
        let store = Arc::new(store("198.18.0.0/30"));
        let held = store.create("a.example", false).unwrap();
        let _hold = store.hold(held).unwrap();
        assert_eq!(store.create("b.example", false).unwrap(), held);
    }

    #[test]
    fn addresses_start_after_the_first_and_wrap_before_the_last() {
        let store = store("198.18.0.0/30");
        assert_eq!(
            store.create("a.example", false).unwrap(),
            IpAddr::from([198, 18, 0, 2])
        );
        assert_eq!(
            store.create("a.example", false).unwrap(),
            IpAddr::from([198, 18, 0, 2]),
            "kept"
        );
        // .3 is the broadcast address, so the range wraps to .2 and takes it from a.example.
        assert_eq!(
            store.create("b.example", false).unwrap(),
            IpAddr::from([198, 18, 0, 2])
        );
        assert_eq!(
            store.lookup(IpAddr::from([198, 18, 0, 2])),
            Lookup::Domain("b.example".to_string())
        );
        assert_eq!(store.find("a.example", false), None);
        assert_eq!(store.lookup(IpAddr::from([198, 18, 0, 1])), Lookup::Missing);
        assert_eq!(store.lookup(IpAddr::from([198, 19, 0, 1])), Lookup::Real);
        assert_eq!(
            store.create("c.example", true).unwrap_err(),
            "missing IPv6 fakeip address range"
        );
    }

    #[test]
    fn a_wide_range_counts_on() {
        let store = store("198.18.0.0/15");
        assert_eq!(
            store.create("a", false).unwrap(),
            IpAddr::from([198, 18, 0, 2])
        );
        assert_eq!(
            store.create("b", false).unwrap(),
            IpAddr::from([198, 18, 0, 3])
        );
        assert!(store.contains(IpAddr::from([198, 19, 255, 255])));
    }
}

#[cfg(test)]
mod cache_tests {
    use std::path::PathBuf;

    use ours_config::options::CacheFileOptions;
    use ours_mod_cache::CacheFile;

    use super::*;

    fn directory(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("ours-dns-fakeip-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    fn cache(path: &std::path::Path, previous: Option<&CacheFile>) -> Arc<CacheFile> {
        let options = CacheFileOptions {
            enabled: true,
            path: path.display().to_string(),
            store_fakeip: true,
            ..Default::default()
        };
        CacheFile::open(&options, previous).unwrap()
    }

    fn store(v4: &str) -> Arc<FakeIp> {
        let prefix = Prefix(ours_codec::types::IpPrefix::parse(v4).unwrap());
        Arc::new(FakeIp::new(Range::new(&prefix), None))
    }

    #[test]
    fn the_table_outlives_a_restart_with_the_same_ranges() {
        let path = directory("restart");
        let first: Arc<dyn Cache> = cache(&path, None);
        let table = store("198.18.0.0/16");
        table.attach("fake", Some(&first));
        assert_eq!(
            table.create("a.example", false).unwrap(),
            IpAddr::from([198, 18, 0, 2])
        );
        assert_eq!(
            table.create("b.example", false).unwrap(),
            IpAddr::from([198, 18, 0, 3])
        );
        drop(table);
        drop(first);

        let second: Arc<dyn Cache> = cache(&path, None);
        let table = store("198.18.0.0/16");
        table.attach("fake", Some(&second));
        assert_eq!(
            table.lookup(IpAddr::from([198, 18, 0, 2])),
            Lookup::Domain("a.example".to_string())
        );
        assert_eq!(
            table.create("b.example", false).unwrap(),
            IpAddr::from([198, 18, 0, 3]),
            "kept"
        );
        assert_eq!(
            table.create("c.example", false).unwrap(),
            IpAddr::from([198, 18, 0, 4]),
            "counts on"
        );
        drop(table);
        drop(second);

        let third: Arc<dyn Cache> = cache(&path, None);
        let table = store("198.19.0.0/16");
        table.attach("fake", Some(&third));
        assert_eq!(
            table.lookup(IpAddr::from([198, 19, 0, 2])),
            Lookup::Missing,
            "another range starts over"
        );
        assert_eq!(
            table.create("c.example", false).unwrap(),
            IpAddr::from([198, 19, 0, 2])
        );
    }

    #[test]
    fn a_reload_to_another_cache_file_takes_the_table_along() {
        let (one, two) = (directory("reload-one"), directory("reload-two"));
        let first = cache(&one, None);
        let table = store("198.18.0.0/16");
        let first_shared: Arc<dyn Cache> = Arc::clone(&first) as _;
        table.attach("fake", Some(&first_shared));
        table.create("a.example", false).unwrap();
        table.attach("fake", Some(&first_shared));
        let second: Arc<dyn Cache> = cache(&two, Some(&first));
        table.attach("fake", Some(&second));
        table.create("b.example", false).unwrap();
        drop(table);
        drop((first, first_shared, second));

        let restarted: Arc<dyn Cache> = cache(&two, None);
        let table = store("198.18.0.0/16");
        table.attach("fake", Some(&restarted));
        assert_eq!(
            table.lookup(IpAddr::from([198, 18, 0, 2])),
            Lookup::Domain("a.example".to_string())
        );
        assert_eq!(
            table.lookup(IpAddr::from([198, 18, 0, 3])),
            Lookup::Domain("b.example".to_string())
        );
    }

    #[test]
    fn without_store_fakeip_nothing_is_written() {
        let path = directory("off");
        let options = CacheFileOptions {
            enabled: true,
            path: path.display().to_string(),
            ..Default::default()
        };
        let cache = CacheFile::open(&options, None).unwrap();
        let table = store("198.18.0.0/16");
        table.attach("fake", Some(&(Arc::clone(&cache) as Arc<dyn Cache>)));
        table.create("a.example", false).unwrap();
        cache.flush();
        assert!(cache.load(Store::FakeIp("fake")).is_empty());
    }
}
