//! Query options, client subnet encoding and record formatting, independent of the DNS client.
use crate::message::{Message, OPTION_CLIENT_SUBNET, Record, TYPE_OPT};
use ours_api::options::DomainStrategy;
use std::{fmt, net::IpAddr, time::Duration};

/// A client subnet: the address as configured, not masked, and its length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Subnet {
    pub addr: IpAddr,
    pub bits: u8,
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

impl Subnet {
    pub fn from_config(prefix: &ours_codec::types::IpPrefix) -> Option<Subnet> {
        Some(Subnet {
            addr: prefix.addr.to_std()?,
            bits: prefix.bits,
        })
    }

    /// The EDNS0 option data: family, lengths and as many bytes of the masked address as the
    /// length covers, as miekg packs it.
    #[doc(hidden)]
    pub fn option(&self) -> Vec<u8> {
        let (family, octets): (u16, Vec<u8>) = match self.addr {
            IpAddr::V4(v4) => (1, v4.octets().to_vec()),
            IpAddr::V6(v6) => (2, v6.octets().to_vec()),
        };
        let bits = usize::from(self.bits).min(octets.len() * 8);
        let mut address: Vec<u8> = octets[..bits.div_ceil(8)].to_vec();
        if bits % 8 != 0 {
            let last = address.len() - 1;
            address[last] &= 0xffu8 << (8 - bits % 8);
        }
        [&family.to_be_bytes()[..], &[self.bits, 0], &address].concat()
    }

    #[doc(hidden)]
    pub fn parse(data: &[u8]) -> Option<Subnet> {
        let family = u16::from_be_bytes([*data.first()?, *data.get(1)?]);
        let bits = *data.get(2)?;
        let address = data.get(4..)?;
        let addr = match family {
            1 if address.len() <= 4 => {
                let mut octets = [0; 4];
                octets[..address.len()].copy_from_slice(address);
                IpAddr::from(octets)
            }
            2 if address.len() <= 16 => {
                let mut octets = [0; 16];
                octets[..address.len()].copy_from_slice(address);
                IpAddr::from(octets).to_canonical()
            }
            _ => return None,
        };
        Some(Subnet { addr, bits })
    }

    /// The client subnet a query carries.
    pub fn of(message: &Message) -> Option<Subnet> {
        let opt = message
            .additionals
            .iter()
            .find(|record| record.rtype == TYPE_OPT)?;
        let (_, data) = opt
            .options()
            .into_iter()
            .find(|(code, _)| *code == OPTION_CLIENT_SUBNET)?;
        Subnet::parse(data)
    }
}

/// What rules set about a query.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct QueryOptions {
    pub strategy: DomainStrategy,
    pub disable_cache: bool,
    pub disable_optimistic_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub timeout: Option<Duration>,
    pub client_subnet: Option<Subnet>,
    pub remove_client_subnet: bool,
}

/// miekg's `RcodeToString`, empty for codes it has no name for.
pub fn rcode_name(rcode: u16) -> String {
    crate::options::DNSRCode(i64::from(rcode))
        .name()
        .unwrap_or_default()
        .to_string()
}

/// miekg's text of a record; without the `records` feature, the generic form for a type it
/// cannot name.
pub fn record_string(record: &Record) -> String {
    #[cfg(feature = "records")]
    if let Ok(parsed) = crate::options::DNSRecord::unpack(&record.pack()) {
        return parsed.to_string();
    }
    format!(
        "{}\t{}\tCLASS{}\tTYPE{}",
        record.name, record.ttl, record.class, record.rtype
    )
}
