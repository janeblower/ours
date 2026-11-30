//! Option values the contract's traits name; the option structs are in `ours-config`.

use std::fmt;

use ours_json::{Node, Value};

use ours_codec::{Cx, Decode, Encode, Result};

/// `DomainStrategy`; as-is is the empty string.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DomainStrategy {
    #[default]
    AsIs,
    PreferIPv4,
    PreferIPv6,
    IPv4Only,
    IPv6Only,
}

impl DomainStrategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            DomainStrategy::AsIs => "",
            DomainStrategy::PreferIPv4 => "prefer_ipv4",
            DomainStrategy::PreferIPv6 => "prefer_ipv6",
            DomainStrategy::IPv4Only => "ipv4_only",
            DomainStrategy::IPv6Only => "ipv6_only",
        }
    }
}

impl Decode for DomainStrategy {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut text = String::new();
        text.decode(node, cx)?;
        *self = match text.as_str() {
            "" | "as_is" => DomainStrategy::AsIs,
            "prefer_ipv4" => DomainStrategy::PreferIPv4,
            "prefer_ipv6" => DomainStrategy::PreferIPv6,
            "ipv4_only" => DomainStrategy::IPv4Only,
            "ipv6_only" => DomainStrategy::IPv6Only,
            _ => return Err(cx.error(node, format_args!("unknown domain strategy: {text}"))),
        };
        Ok(())
    }
}

impl Encode for DomainStrategy {
    fn encode(&self) -> Value {
        Value::String(self.as_str().to_string())
    }

    fn is_empty_value(&self) -> bool {
        *self == DomainStrategy::AsIs
    }
}

/// `DNSQueryType`: a query type number, written as its name when miekg/dns knows one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DNSQueryType(pub u16);

impl DNSQueryType {
    pub fn name(&self) -> Option<&'static str> {
        DNS_TYPE_NAMES
            .iter()
            .find(|(value, _)| *value == self.0)
            .map(|&(_, name)| name)
    }

    pub fn from_name(name: &str) -> Option<Self> {
        DNS_TYPE_NAMES
            .iter()
            .find(|(_, known)| *known == name)
            .map(|&(value, _)| DNSQueryType(value))
    }
}

impl fmt::Display for DNSQueryType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "{}", self.0),
        }
    }
}

impl Decode for DNSQueryType {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        // A plain `json.Unmarshal` into uint16 first, which leaves zero for `null`.
        let mut number: u16 = 0;
        if number.decode(node, cx).is_ok() {
            self.0 = number;
            return Ok(());
        }
        if let Value::String(name) = &node.value
            && let Some(query_type) = DNSQueryType::from_name(name)
        {
            *self = query_type;
            return Ok(());
        }
        let raw = match &node.value {
            Value::String(text) => format!("{text:?}"),
            Value::Number(number) => number.as_str().to_string(),
            Value::Bool(value) => value.to_string(),
            other => other.kind().to_string(),
        };
        Err(cx.error(node, format_args!("unknown DNS query type: {raw}")))
    }
}

impl Encode for DNSQueryType {
    fn encode(&self) -> Value {
        match self.name() {
            Some(name) => Value::String(name.to_string()),
            None => self.0.encode(),
        }
    }

    fn is_empty_value(&self) -> bool {
        self.0 == 0
    }
}

/// miekg/dns `TypeToString`.
const DNS_TYPE_NAMES: &[(u16, &str)] = &[
    (0, "None"),
    (1, "A"),
    (2, "NS"),
    (3, "MD"),
    (4, "MF"),
    (5, "CNAME"),
    (6, "SOA"),
    (7, "MB"),
    (8, "MG"),
    (9, "MR"),
    (10, "NULL"),
    (12, "PTR"),
    (13, "HINFO"),
    (14, "MINFO"),
    (15, "MX"),
    (16, "TXT"),
    (17, "RP"),
    (18, "AFSDB"),
    (19, "X25"),
    (20, "ISDN"),
    (21, "RT"),
    (23, "NSAP-PTR"),
    (24, "SIG"),
    (25, "KEY"),
    (26, "PX"),
    (27, "GPOS"),
    (28, "AAAA"),
    (29, "LOC"),
    (30, "NXT"),
    (31, "EID"),
    (32, "NIMLOC"),
    (33, "SRV"),
    (34, "ATMA"),
    (35, "NAPTR"),
    (36, "KX"),
    (37, "CERT"),
    (39, "DNAME"),
    (41, "OPT"),
    (42, "APL"),
    (43, "DS"),
    (44, "SSHFP"),
    (45, "IPSECKEY"),
    (46, "RRSIG"),
    (47, "NSEC"),
    (48, "DNSKEY"),
    (49, "DHCID"),
    (50, "NSEC3"),
    (51, "NSEC3PARAM"),
    (52, "TLSA"),
    (53, "SMIMEA"),
    (55, "HIP"),
    (56, "NINFO"),
    (57, "RKEY"),
    (58, "TALINK"),
    (59, "CDS"),
    (60, "CDNSKEY"),
    (61, "OPENPGPKEY"),
    (62, "CSYNC"),
    (63, "ZONEMD"),
    (64, "SVCB"),
    (65, "HTTPS"),
    (99, "SPF"),
    (100, "UINFO"),
    (101, "UID"),
    (102, "GID"),
    (103, "UNSPEC"),
    (104, "NID"),
    (105, "L32"),
    (106, "L64"),
    (107, "LP"),
    (108, "EUI48"),
    (109, "EUI64"),
    (128, "NXNAME"),
    (249, "TKEY"),
    (250, "TSIG"),
    (251, "IXFR"),
    (252, "AXFR"),
    (253, "MAILB"),
    (254, "MAILA"),
    (255, "ANY"),
    (256, "URI"),
    (257, "CAA"),
    (258, "AVC"),
    (260, "AMTRELAY"),
    (261, "RESINFO"),
    (32768, "TA"),
    (32769, "DLV"),
    (65535, "Reserved"),
];

// Both are Go uint8 types whose values count from zero in declaration order.
macro_rules! string_enum {
    ($(#[$meta:meta])* $name:ident, $what:literal { $($variant:ident => $text:literal,)* }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
        pub enum $name {
            #[default]
            $($variant,)*
        }

        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self {
                    $($name::$variant => $text,)*
                }
            }
        }

        impl Decode for $name {
            fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
                let mut text = String::new();
                text.decode(node, cx)?;
                *self = match text.as_str() {
                    $($text => $name::$variant,)*
                    _ => return Err(cx.error(node, format_args!(concat!("unknown ", $what, ": {}"), text))),
                };
                Ok(())
            }

            const GO_UINT8_KIND: bool = true;

            fn from_go_uint8(value: u8) -> std::result::Result<Self, String> {
                [$($name::$variant),*]
                    .get(usize::from(value))
                    .copied()
                    .ok_or_else(|| format!(concat!("unknown ", $what, ": {}"), value))
            }
        }

        impl ours_codec::References for $name {}

        impl Encode for $name {
            fn encode(&self) -> Value {
                Value::String(self.as_str().to_string())
            }

            fn is_empty_value(&self) -> bool {
                *self == $name::default()
            }
        }
    };
}

string_enum! {
    /// `NetworkStrategy`.
    NetworkStrategy, "network strategy" {
        Default => "default",
        Fallback => "fallback",
        Hybrid => "hybrid",
    }
}

string_enum! {
    /// `InterfaceType`.
    InterfaceType, "interface type" {
        WIFI => "wifi",
        Cellular => "cellular",
        Ethernet => "ethernet",
        Other => "other",
    }
}

impl ours_codec::References for DNSQueryType {}
impl ours_codec::References for DomainStrategy {}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_codec::decode_new;

    fn query_type(text: &str) -> Result<DNSQueryType> {
        decode_new(&ours_json::parse(text.as_bytes()).unwrap(), &mut Cx::new())
    }

    #[test]
    fn dns_query_types() {
        assert_eq!(query_type(r#""AAAA""#).unwrap(), DNSQueryType(28));
        assert_eq!(query_type(r#""NSAP-PTR""#).unwrap(), DNSQueryType(23));
        assert_eq!(
            query_type("65").unwrap().encode(),
            Value::String("HTTPS".into())
        );
        assert_eq!(
            query_type("1000").unwrap().encode(),
            Value::Number(1000u64.into())
        );
        assert_eq!(query_type("null").unwrap(), DNSQueryType(0));
        assert_eq!(DNSQueryType(0).encode(), Value::String("None".into()));
        assert_eq!(DNSQueryType(65535).to_string(), "Reserved");
        assert_eq!(DNSQueryType(1000).to_string(), "1000");
        assert_eq!(DNS_TYPE_NAMES.len(), 88);
        for bad in [r#""aaaa""#, "65536", "1.0", "-1", "true", "[1]"] {
            assert!(query_type(bad).is_err(), "{bad}");
        }
        assert_eq!(
            query_type(r#""X""#).unwrap_err().message,
            "unknown DNS query type: \"X\""
        );
    }
}

/// What happens to a live connection when the configuration is reloaded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ReloadPolicy {
    /// Closed if the new configuration routes it differently or rebuilt its outbound.
    #[default]
    RerouteChanged,
    /// Left on the outbound it was opened through, even one the configuration no longer has.
    Keep,
    Close,
}

impl ReloadPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReloadPolicy::RerouteChanged => "reroute_changed",
            ReloadPolicy::Keep => "keep",
            ReloadPolicy::Close => "close",
        }
    }
}

impl Decode for ReloadPolicy {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut text = String::new();
        text.decode(node, cx)?;
        *self = match text.as_str() {
            "" | "reroute_changed" => ReloadPolicy::RerouteChanged,
            "keep" => ReloadPolicy::Keep,
            "close" => ReloadPolicy::Close,
            _ => return Err(cx.error(node, format_args!("unknown reload policy: {text}"))),
        };
        Ok(())
    }
}

impl Encode for ReloadPolicy {
    fn encode(&self) -> Value {
        Value::String(self.as_str().to_string())
    }

    fn is_empty_value(&self) -> bool {
        *self == ReloadPolicy::default()
    }
}

impl ours_codec::References for ReloadPolicy {}

/// Flows one inbound keeps when `udp_nat_max` is unset. sing-box sizes the table from available
/// memory, between 4096 and 16384 entries; 4096 is that range's low end and fits a small router.
pub const UDP_NAT_MAX: u32 = 4096;

/// `UDPNATBehavior`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UDPNATBehavior {
    #[default]
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
}

impl Decode for UDPNATBehavior {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let text = match &node.value {
            Value::String(text) => text.as_str(),
            Value::Null => "",
            _ => return Err(cx.type_error(node, "string")),
        };
        *self = match text {
            "" | "endpoint_independent" => UDPNATBehavior::EndpointIndependent,
            "address_dependent" => UDPNATBehavior::AddressDependent,
            "address_and_port_dependent" => UDPNATBehavior::AddressAndPortDependent,
            _ => return Err(cx.error(node, format_args!("unknown UDP NAT behavior: {text}"))),
        };
        Ok(())
    }
}

impl Encode for UDPNATBehavior {
    fn encode(&self) -> Value {
        Value::String(
            match self {
                UDPNATBehavior::EndpointIndependent => "endpoint_independent",
                UDPNATBehavior::AddressDependent => "address_dependent",
                UDPNATBehavior::AddressAndPortDependent => "address_and_port_dependent",
            }
            .to_string(),
        )
    }

    fn is_empty_value(&self) -> bool {
        *self == UDPNATBehavior::EndpointIndependent
    }
}

impl ours_codec::References for UDPNATBehavior {}
