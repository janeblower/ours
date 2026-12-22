//! Policy routing written over rtnetlink: `ip rule` entries that send marked packets to a table,
//! and the `local default dev lo` route that delivers them to a local socket (tproxy).

pub use crate::netlink::{AF_INET, AF_INET6};
use crate::netlink::{RTA_DST, RTA_OIF, RTA_TABLE, RTM_DELROUTE, RTM_NEWROUTE, RTPROT_BOOT};
use crate::request::{EEXIST, ENOENT, ESRCH};
use std::io;

use crate::request::{Attributes, Message, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, Socket};

const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;

const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FR_ACT_TO_TBL: u8 = 1;

const RT_SCOPE_HOST: u8 = 254;
const RTN_LOCAL: u8 = 2;

/// `ip rule add [iif <iif>] fwmark <mark>/<mask> lookup <table> priority <priority>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub family: u8,
    pub priority: u32,
    pub mark: u32,
    pub mask: u32,
    pub table: u32,
    pub iif: Option<String>,
}

/// `ip route add local default dev <device> table <table>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalRoute {
    pub family: u8,
    pub table: u32,
    pub device: u32,
}

fn rule_message(kind: u16, flags: u16, rule: &Rule) -> Message {
    let table = u8::try_from(rule.table).unwrap_or(0);
    let mut attributes =
        Attributes::after(&[rule.family, 0, 0, 0, table, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0]);
    if let Some(iif) = &rule.iif {
        attributes.string(FRA_IIFNAME, iif);
    }
    attributes
        .u32(FRA_PRIORITY, rule.priority)
        .u32(FRA_FWMARK, rule.mark)
        .u32(FRA_FWMASK, rule.mask)
        .u32(FRA_TABLE, rule.table);
    Message {
        kind,
        flags: flags | NLM_F_ACK,
        payload: attributes.into_bytes(),
    }
}

fn route_message(kind: u16, flags: u16, route: &LocalRoute) -> Message {
    let table = u8::try_from(route.table).unwrap_or(0);
    let mut attributes = Attributes::after(&[
        route.family,
        0,
        0,
        0,
        table,
        RTPROT_BOOT,
        RT_SCOPE_HOST,
        RTN_LOCAL,
        0,
        0,
        0,
        0,
    ]);
    attributes
        .u32(RTA_TABLE, route.table)
        .u32(RTA_OIF, route.device);
    Message {
        kind,
        flags: flags | NLM_F_ACK,
        payload: attributes.into_bytes(),
    }
}

fn transact(message: Message) -> io::Result<()> {
    Socket::open(crate::request::ROUTE)?.transact(&[message])
}

/// Deletes what `message` names until there is none left; how many there were.
fn delete_all(message: impl Fn() -> Message) -> io::Result<usize> {
    let socket = Socket::open(crate::request::ROUTE)?;
    let mut deleted = 0;
    loop {
        match socket.transact(&[message()]) {
            Ok(()) => deleted += 1,
            // A family the kernel was built or booted without (`ipv6.disable=1`) has none.
            Err(error)
                if is_errno(&error, ENOENT)
                    || is_errno(&error, ESRCH)
                    || is_errno(&error, rustix::io::Errno::AFNOSUPPORT.raw_os_error()) =>
            {
                return Ok(deleted);
            }
            Err(error) => return Err(error),
        }
    }
}

fn is_errno(error: &io::Error, errno: i32) -> bool {
    crate::request::errno(error) == Some(errno)
}

pub fn add_rule(rule: &Rule) -> io::Result<()> {
    match transact(rule_message(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, rule)) {
        Err(error) if is_errno(&error, EEXIST) => Ok(()),
        result => result,
    }
}

/// Deletes every rule equal to `rule`; how many there were.
pub fn delete_rule(rule: &Rule) -> io::Result<usize> {
    delete_all(|| rule_message(RTM_DELRULE, 0, rule))
}

/// What a [`FibRule`] does with the packets it matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleAction {
    Table(u32),
    Goto(u32),
    Nop,
    Unreachable,
}

/// An `ip rule` with any of the selectors sing-tun writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FibRule {
    pub family: u8,
    pub priority: u32,
    pub action: RuleAction,
    pub invert: bool,
    pub source: Option<(std::net::IpAddr, u8)>,
    pub destination: Option<(std::net::IpAddr, u8)>,
    pub iif: Option<String>,
    pub oif: Option<String>,
    /// The mark and, if not every bit, its mask.
    pub mark: Option<(u32, Option<u32>)>,
    pub uid_range: Option<(u32, u32)>,
    pub dport_range: Option<(u16, u16)>,
    pub suppress_prefixlen: Option<u32>,
}

impl FibRule {
    pub fn new(family: u8, priority: u32, action: RuleAction) -> FibRule {
        FibRule {
            family,
            priority,
            action,
            invert: false,
            source: None,
            destination: None,
            iif: None,
            oif: None,
            mark: None,
            uid_range: None,
            dport_range: None,
            suppress_prefixlen: None,
        }
    }
}

const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
const FRA_GOTO: u16 = 4;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_OIFNAME: u16 = 17;
const FRA_UID_RANGE: u16 = 20;
const FRA_DPORT_RANGE: u16 = 24;
const FR_ACT_GOTO: u8 = 2;
const FR_ACT_NOP: u8 = 3;
const FR_ACT_UNREACHABLE: u8 = 7;
const FIB_RULE_INVERT: u32 = 2;

fn address_bytes(address: std::net::IpAddr) -> Vec<u8> {
    match address {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn fib_rule_message(kind: u16, flags: u16, rule: &FibRule) -> Message {
    let (action, table) = match rule.action {
        RuleAction::Table(table) => (FR_ACT_TO_TBL, table),
        RuleAction::Goto(_) => (FR_ACT_GOTO, 0),
        RuleAction::Nop => (FR_ACT_NOP, 0),
        RuleAction::Unreachable => (FR_ACT_UNREACHABLE, 0),
    };
    let dst_len = rule.destination.map_or(0, |(_, prefix)| prefix);
    let src_len = rule.source.map_or(0, |(_, prefix)| prefix);
    let mut header = vec![
        rule.family,
        dst_len,
        src_len,
        0,
        u8::try_from(table).unwrap_or(0),
        0,
        0,
        action,
    ];
    header.extend_from_slice(&(if rule.invert { FIB_RULE_INVERT } else { 0 }).to_ne_bytes());
    let mut attributes = Attributes::after(&header);
    if let Some(iif) = &rule.iif {
        attributes.string(FRA_IIFNAME, iif);
    }
    if let Some(oif) = &rule.oif {
        attributes.string(FRA_OIFNAME, oif);
    }
    if let Some((address, _)) = rule.destination {
        attributes.bytes(FRA_DST, &address_bytes(address));
    }
    if let Some((address, _)) = rule.source {
        attributes.bytes(FRA_SRC, &address_bytes(address));
    }
    attributes.u32(FRA_PRIORITY, rule.priority);
    if let Some((mark, mask)) = rule.mark {
        attributes.u32(FRA_FWMARK, mark);
        if let Some(mask) = mask {
            attributes.u32(FRA_FWMASK, mask);
        }
    }
    if let RuleAction::Goto(target) = rule.action {
        attributes.u32(FRA_GOTO, target);
    }
    if table > 0 {
        attributes.u32(FRA_TABLE, table);
    }
    if let Some(suppress) = rule.suppress_prefixlen {
        attributes.u32(FRA_SUPPRESS_PREFIXLEN, suppress);
    }
    if let Some((start, end)) = rule.uid_range {
        let mut range = start.to_ne_bytes().to_vec();
        range.extend_from_slice(&end.to_ne_bytes());
        attributes.bytes(FRA_UID_RANGE, &range);
    }
    if let Some((start, end)) = rule.dport_range {
        let mut range = start.to_ne_bytes().to_vec();
        range.extend_from_slice(&end.to_ne_bytes());
        attributes.bytes(FRA_DPORT_RANGE, &range);
    }
    Message {
        kind,
        flags: flags | NLM_F_ACK,
        payload: attributes.into_bytes(),
    }
}

/// Adds the rule; one already there is no error.
pub fn add_fib_rule(rule: &FibRule) -> io::Result<()> {
    match transact(fib_rule_message(
        RTM_NEWRULE,
        NLM_F_CREATE | NLM_F_EXCL,
        rule,
    )) {
        Err(error) if is_errno(&error, EEXIST) => Ok(()),
        result => result,
    }
}

/// Deletes every rule of `family` at `priority`, whatever it selects; how many there were.
pub fn delete_rules_at(family: u8, priority: u32) -> io::Result<usize> {
    let mut attributes = Attributes::after(&[family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    attributes.u32(FRA_PRIORITY, priority);
    let payload = attributes.into_bytes();
    delete_all(|| Message {
        kind: RTM_DELRULE,
        flags: NLM_F_ACK,
        payload: payload.clone(),
    })
}

/// Deletes every rule equal to `rule`; how many there were.
pub fn delete_fib_rule(rule: &FibRule) -> io::Result<usize> {
    delete_all(|| fib_rule_message(RTM_DELRULE, 0, rule))
}

/// The priority and table of each rule of `family`; table 0 for a rule that looks none up.
pub fn rule_tables(family: u8) -> io::Result<Vec<(u32, u32)>> {
    const RTM_GETRULE: u16 = 34;
    let replies = crate::netlink::dump(RTM_GETRULE, &[family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
    Ok(replies
        .iter()
        .filter(|reply| reply.kind == RTM_NEWRULE)
        .filter_map(|reply| {
            let attributes = crate::netlink::attributes(reply.payload.get(12..)?);
            let u32_of = |wanted: u16| {
                attributes
                    .iter()
                    .find(|(kind, _)| *kind == wanted)
                    .and_then(|(_, value)| Some(u32::from_ne_bytes((*value).try_into().ok()?)))
            };
            let table = if reply.payload.get(7) == Some(&FR_ACT_TO_TBL) {
                u32_of(FRA_TABLE).unwrap_or(u32::from(reply.payload[4]))
            } else {
                0
            };
            Some((u32_of(FRA_PRIORITY)?, table))
        })
        .collect())
}

/// The priorities of the rules of `family`.
pub fn rule_priorities(family: u8) -> io::Result<Vec<u32>> {
    Ok(rule_tables(family)?
        .into_iter()
        .map(|(priority, _)| priority)
        .collect())
}

/// `ip route add local <destination> dev <device> table <table>`: a full-length local route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRoute {
    pub destination: std::net::IpAddr,
    pub table: u32,
    pub device: u32,
}

fn host_route_message(kind: u16, flags: u16, route: &HostRoute) -> Message {
    let (family, len) = if route.destination.is_ipv4() {
        (AF_INET, 32)
    } else {
        (AF_INET6, 128)
    };
    let table = u8::try_from(route.table).unwrap_or(0);
    let mut attributes = Attributes::after(&[
        family,
        len,
        0,
        0,
        table,
        RTPROT_BOOT,
        RT_SCOPE_HOST,
        RTN_LOCAL,
        0,
        0,
        0,
        0,
    ]);
    attributes
        .bytes(RTA_DST, &address_bytes(route.destination))
        .u32(RTA_TABLE, route.table)
        .u32(RTA_OIF, route.device);
    Message {
        kind,
        flags: flags | NLM_F_ACK,
        payload: attributes.into_bytes(),
    }
}

pub fn add_host_route(route: &HostRoute) -> io::Result<()> {
    match transact(host_route_message(
        RTM_NEWROUTE,
        NLM_F_CREATE | NLM_F_EXCL,
        route,
    )) {
        Err(error) if is_errno(&error, EEXIST) => Ok(()),
        result => result,
    }
}

/// Deletes the route if it is there.
pub fn delete_host_route(route: &HostRoute) -> io::Result<()> {
    delete_all(|| host_route_message(RTM_DELROUTE, 0, route)).map(|_| ())
}

pub fn add_local_route(route: &LocalRoute) -> io::Result<()> {
    match transact(route_message(
        RTM_NEWROUTE,
        NLM_F_CREATE | NLM_F_EXCL,
        route,
    )) {
        Err(error) if is_errno(&error, EEXIST) => Ok(()),
        result => result,
    }
}

/// Deletes the route if it is there; whether it was.
pub fn delete_local_route(route: &LocalRoute) -> io::Result<bool> {
    delete_all(|| route_message(RTM_DELROUTE, 0, route)).map(|deleted| deleted > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_is_written_as_ip_rule_writes_it() {
        let rule = Rule {
            family: AF_INET,
            priority: 105,
            mark: 0x100_0000,
            mask: 0x100_0000,
            table: 100,
            iif: Some("lo".into()),
        };
        let message = rule_message(RTM_NEWRULE, NLM_F_CREATE, &rule);
        assert_eq!(message.flags, NLM_F_CREATE | NLM_F_ACK);
        let payload = message.payload;
        assert_eq!(
            &payload[..12],
            &[AF_INET, 0, 0, 0, 100, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0]
        );
        let attributes = crate::netlink::attributes(&payload[12..]);
        assert_eq!(attributes[0], (FRA_IIFNAME, &b"lo\0"[..]));
        assert_eq!(attributes[1], (FRA_PRIORITY, &105u32.to_ne_bytes()[..]));
        assert_eq!(attributes[4], (FRA_TABLE, &100u32.to_ne_bytes()[..]));
    }

    #[test]
    fn a_table_past_255_goes_in_the_attribute_only() {
        let route = LocalRoute {
            family: AF_INET6,
            table: 1000,
            device: 1,
        };
        let payload = route_message(RTM_NEWROUTE, 0, &route).payload;
        assert_eq!(
            &payload[..12],
            &[
                AF_INET6,
                0,
                0,
                0,
                0,
                RTPROT_BOOT,
                RT_SCOPE_HOST,
                RTN_LOCAL,
                0,
                0,
                0,
                0
            ]
        );
        assert_eq!(
            crate::netlink::attributes(&payload[12..])[0],
            (RTA_TABLE, &1000u32.to_ne_bytes()[..])
        );
    }
}
