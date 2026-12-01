//! DHCP lease files, as sing-box reads them: dnsmasq/odhcpd, ISC dhcpd, Kea's CSV and bootpd's
//! plist. They name a client's address, MAC and hostname, which is all a neighbour rule needs
//! when the neighbour table has not heard from the client yet.
//!
//! A lease file is chosen by name: a file whose name matches one of the formats is parsed as
//! that one, anything else as dnsmasq's. Parsing never fails: a line in a shape the file's writer
//! does not produce is skipped, since a lease file is written by a daemon that may be another
//! version.

use std::net::IpAddr;

/// A lease's address, MAC and hostname; what the resolver looks up.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Leases {
    /// Address to MAC, and address to hostname, from one or more files.
    entries: Vec<Lease>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub address: IpAddr,
    pub mac: Option<[u8; 6]>,
    pub hostname: Option<String>,
}

/// A lease being read from a block-form file, before it is known to be whole.
type Block = (IpAddr, Option<[u8; 6]>, Option<String>, bool);

impl Leases {
    pub fn mac(&self, address: IpAddr) -> Option<[u8; 6]> {
        self.entries
            .iter()
            .find(|lease| lease.address == address)
            .and_then(|lease| lease.mac)
    }

    pub fn hostname(&self, address: IpAddr) -> Option<&str> {
        self.entries
            .iter()
            .find(|lease| lease.address == address)
            .and_then(|lease| lease.hostname.as_deref())
    }

    /// The addresses a hostname is leased to, by lease hostname or, for a lease without one, by
    /// the hostname of the same MAC.
    pub fn addresses(&self, hostname: &str) -> Vec<IpAddr> {
        let hostname = hostname.trim_end_matches('.').to_lowercase();
        if hostname.is_empty() {
            return Vec::new();
        }
        let mut macs: Vec<[u8; 6]> = Vec::new();
        let mut addresses = Vec::new();
        for lease in &self.entries {
            if lease
                .hostname
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(&hostname))
            {
                if let Some(mac) = lease.mac {
                    macs.push(mac);
                }
                if !addresses.contains(&lease.address) {
                    addresses.push(lease.address);
                }
            }
        }
        for lease in &self.entries {
            if lease.mac.is_some_and(|mac| macs.contains(&mac))
                && !addresses.contains(&lease.address)
            {
                addresses.push(lease.address);
            }
        }
        addresses
    }

    /// The MACs leased under a hostname.
    pub fn macs(&self, hostname: &str) -> Vec<[u8; 6]> {
        let hostname = hostname.trim_end_matches('.');
        let mut macs = Vec::new();
        for lease in &self.entries {
            if let Some(mac) = lease.mac
                && lease
                    .hostname
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(hostname))
                && !macs.contains(&mac)
            {
                macs.push(mac);
            }
        }
        macs
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds what `path` leases. A path that cannot be read leases nothing: sing-box watches the
    /// files it is given and starts without the ones that are not there.
    pub fn load(&mut self, path: &std::path::Path) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        self.parse(name, &text);
    }

    /// Adds one file's leases, choosing the format by the name sing-box chooses it by.
    #[expect(
        clippy::disallowed_methods,
        reason = "lease files hold the host's wall time"
    )]
    pub fn parse(&mut self, name: &str, text: &str) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        if name.ends_with("dhcpd_leases") {
            self.parse_bootpd(text, now);
        } else if name.ends_with("kea-leases4.csv") {
            self.parse_kea4(text);
        } else if name.ends_with("kea-leases6.csv") {
            self.parse_kea6(text);
        } else if name.ends_with("dhcpd.leases") {
            self.parse_isc(text);
        } else {
            self.parse_dnsmasq(text, now);
        }
    }

    fn add(&mut self, address: IpAddr, mac: Option<[u8; 6]>, hostname: Option<&str>) {
        let hostname = hostname.filter(|hostname| !hostname.is_empty());
        if let Some(lease) = self
            .entries
            .iter_mut()
            .find(|lease| lease.address == address)
        {
            lease.mac = mac.or(lease.mac);
            lease.hostname = hostname
                .map(ToString::to_string)
                .or_else(|| lease.hostname.take());
            return;
        }
        self.entries.push(Lease {
            address,
            mac,
            hostname: hostname.map(ToString::to_string),
        });
    }

    /// dnsmasq's `expiry mac address hostname client-id`, and odhcpd's `# ...` lines, which have
    /// the fields in another order.
    fn parse_dnsmasq(&mut self, text: &str, now: u64) {
        for line in text.lines() {
            if let Some(line) = line.strip_prefix("# ") {
                self.parse_odhcpd(line);
                continue;
            }
            if line.starts_with("duid ") {
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 4 {
                continue;
            }
            let Ok(expiry) = fields[0].parse::<u64>() else {
                // A client-id as the first field means the MAC is the second and the address the
                // third; dnsmasq writes this only for a lease whose MAC it does not know.
                let Ok(address) = fields[2].parse::<IpAddr>() else {
                    continue;
                };
                let hostname = (fields[3] != "*").then_some(fields[3]);
                let mac = parse_duid(&fields[1].replace(':', ""));
                self.add(address, mac, hostname);
                continue;
            };
            if expiry != 0 && expiry < now {
                continue;
            }
            let Ok(address) = fields[2].parse::<IpAddr>() else {
                continue;
            };
            let hostname = (fields[3] != "*").then_some(fields[3]);
            // The column holds a MAC, or a DUID for a lease whose MAC dnsmasq never saw; a MAC
            // is tried first, since a DUID is what is left when that fails.
            let mac = parse_mac(fields[1]).or_else(|| parse_duid(&fields[1].replace(':', "")));
            self.add(address, mac, hostname);
        }
    }

    /// `# <hostname> <duid or MAC> <family> <interface> <valid> <preferred> <flags> <address>[/prefix]`.
    fn parse_odhcpd(&mut self, line: &str) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            return;
        }
        // The times are absolute, not durations: a line is read as it stands.
        if fields[4].parse::<u64>().is_err() || fields[5].parse::<u64>().is_err() {
            return;
        }
        let hostname = fields[0];
        let hostname =
            (hostname != "-" && !hostname.starts_with("broken\\x20")).then_some(hostname);
        let mac = parse_odhcpd_mac(fields[1]);
        let family = fields[2];
        if family != "ipv4" && family != "ipv6" {
            return;
        }
        for field in &fields[7..] {
            let Some(address) = field
                .split('/')
                .next()
                .and_then(|address| address.parse::<IpAddr>().ok())
            else {
                continue;
            };
            self.add(address, mac, hostname);
        }
    }

    /// ISC dhcpd's block form; a lease is added only when it is `active`.
    fn parse_isc(&mut self, text: &str) {
        let mut current: Option<Block> = None;
        for line in text.lines() {
            let line = line.trim();
            if let Some(header) = line
                .strip_prefix("lease ")
                .and_then(|rest| rest.strip_suffix(" {"))
            {
                current = header
                    .parse()
                    .ok()
                    .map(|address| (address, None, None, false));
                continue;
            }
            let Some(lease) = current.as_mut() else {
                continue;
            };
            if line == "}" {
                let finished = current.take();
                if let Some((address, mac, hostname, true)) = finished {
                    self.add(address, mac, hostname.as_deref());
                }
                continue;
            }
            if let Some(value) = line
                .strip_prefix("hardware ethernet ")
                .and_then(|rest| rest.strip_suffix(';'))
            {
                lease.1 = parse_mac(value);
            } else if let Some(value) = line.strip_prefix("client-hostname ") {
                let value = value.trim_end_matches(';').trim_matches('"');
                lease.2 = (!value.is_empty()).then(|| value.to_string());
            } else if let Some(value) = line.strip_prefix("binding state ") {
                lease.3 = value.trim_end_matches(';') == "active";
            }
        }
    }

    /// Kea's `address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,
    /// hostname,state,...`; state 0 is a lease in use.
    fn parse_kea4(&mut self, text: &str) {
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split(',').collect();
            if fields.len() < 10 || fields[9].trim() != "0" {
                continue;
            }
            let Ok(address) = fields[0].trim().parse::<IpAddr>() else {
                continue;
            };
            let hostname = fields
                .get(8)
                .map(|hostname| hostname.trim())
                .filter(|hostname| !hostname.is_empty());
            self.add(address, parse_mac(fields[1].trim()), hostname);
        }
    }

    /// Kea's IPv6 CSV: `address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,
    /// iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state,...`.
    fn parse_kea6(&mut self, text: &str) {
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split(',').collect();
            if fields.len() < 14 || fields[13].trim() != "0" {
                continue;
            }
            let Ok(address) = fields[0].trim().parse::<IpAddr>() else {
                continue;
            };
            let mac =
                parse_mac(fields[12].trim()).or_else(|| parse_duid(&fields[1].replace(':', "")));
            let hostname = fields
                .get(11)
                .map(|hostname| hostname.trim())
                .filter(|hostname| !hostname.is_empty());
            self.add(address, mac, hostname);
        }
    }

    /// bootpd's `{ name=... ip_address=... hw_address=1,... lease=0x... }` blocks.
    fn parse_bootpd(&mut self, text: &str, now: u64) {
        let mut block: Option<([u8; 6], IpAddr, Option<String>, u64)> = None;
        for line in text.lines() {
            let line = line.trim();
            if line == "{" {
                block = None;
                continue;
            }
            if line == "}" {
                if let Some((mac, address, hostname, lease)) = block.take()
                    && (lease == 0 || lease >= now)
                {
                    self.add(address, Some(mac), hostname.as_deref());
                }
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let block =
                block.get_or_insert(([0; 6], IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), None, 0));
            match key {
                "name" => block.2 = (!value.is_empty()).then(|| value.to_string()),
                "ip_address" => {
                    if let Ok(address) = value.parse() {
                        block.1 = address;
                    }
                }
                "hw_address" => {
                    if let Some(mac) = value.strip_prefix("1,").and_then(parse_mac) {
                        block.0 = mac;
                    }
                }
                "lease" => {
                    if let Ok(lease) = u64::from_str_radix(value.trim_start_matches("0x"), 16) {
                        block.3 = lease;
                    }
                }
                _ => {}
            }
        }
    }
}

/// The address odhcpd writes in a lease line: a MAC with colons, or the MAC inside a DUID,
/// whose bytes are written without separators.
fn parse_odhcpd_mac(field: &str) -> Option<[u8; 6]> {
    parse_mac(field).or_else(|| parse_duid(field))
}

/// `aa:bb:cc:dd:ee:ff`, with single digits allowed as `net.ParseMAC` allows them.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut count = 0;
    for part in text.split(':') {
        if count == 6 || part.is_empty() || part.len() > 2 {
            return None;
        }
        mac[count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    (count == 6).then_some(mac)
}

/// A DHCP unique identifier's MAC: a link-layer address (type 1) carries it at bytes 8..14, a
/// client identifier (type 3) at 4..10. Only hardware type 1, Ethernet, is read.
pub fn parse_duid(text: &str) -> Option<[u8; 6]> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    for index in (0..text.len()).step_by(2) {
        bytes.push(u8::from_str_radix(text.get(index..index + 2)?, 16).ok()?);
    }
    if bytes.len() < 4 || u16::from_be_bytes([bytes[2], bytes[3]]) != 1 {
        return None;
    }
    let start = match u16::from_be_bytes([bytes[0], bytes[1]]) {
        1 => 8,
        3 => 4,
        _ => return None,
    };
    let mac = bytes.get(start..start + 6)?;
    Some([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]])
}

/// The MAC an IPv6 address embeds in its interface identifier, for a neighbour table that has
/// never seen it.
pub fn mac_from_eui64(address: std::net::Ipv6Addr) -> Option<[u8; 6]> {
    let bytes = address.octets();
    if bytes[11] != 0xff || bytes[12] != 0xfe {
        return None;
    }
    Some([
        bytes[8] ^ 0x02,
        bytes[9],
        bytes[10],
        bytes[13],
        bytes[14],
        bytes[15],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn mac(text: &str) -> [u8; 6] {
        parse_mac(text).unwrap()
    }

    #[test]
    fn dnsmasq_leases_an_address_to_a_mac_and_a_name() {
        let mut leases = Leases::default();
        leases.parse(
            "leases",
            "0 2:0:0:0:0:1 192.168.1.10 host-a *\n\
             0 2:0:0:0:0:2 192.168.1.11 * *\n\
             duid 00:01:00:01:11\n\
             not a lease at all\n",
        );
        assert_eq!(
            leases.mac(address("192.168.1.10")),
            Some(mac("02:00:00:00:00:01"))
        );
        assert_eq!(leases.hostname(address("192.168.1.10")), Some("host-a"));
        assert_eq!(
            leases.hostname(address("192.168.1.11")),
            None,
            "a `*` hostname is none"
        );
        assert_eq!(leases.addresses("host-a"), vec![address("192.168.1.10")]);
    }

    #[test]
    fn an_expired_dnsmasq_lease_is_left_out() {
        let mut leases = Leases::default();
        leases.parse("leases", "1 2:0:0:0:0:1 192.168.1.10 host-a *\n");
        assert!(leases.is_empty());
    }

    #[test]
    fn a_dnsmasq_line_with_a_duid_leases_the_mac_inside_it() {
        let mut leases = Leases::default();
        leases.parse(
            "leases",
            "0 00:01:00:01:11:22:33:44:02:00:00:00:00:09 192.168.1.10 host-a\n",
        );
        assert_eq!(
            leases.mac(address("192.168.1.10")),
            Some(mac("02:00:00:00:00:09"))
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "lease files hold the host's wall time"
    )]
    fn an_odhcpd_line_leases_both_families() {
        let mut leases = Leases::default();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        leases.parse(
            "leases",
            &format!(
                "# host-b 00:11:22:33:44:55 ipv4 br-lan {now} {now} 0 192.168.1.12/24\n\
                 # host-b 00010001112233445566 ipv6 br-lan {now} {now} 0 2001:db8::12/64 2001:db8::13/64\n"
            ),
        );
        assert_eq!(
            leases.mac(address("192.168.1.12")),
            Some(mac("00:11:22:33:44:55")),
            "{:?}",
            leases.entries
        );
        assert_eq!(leases.hostname(address("192.168.1.12")), Some("host-b"));
        assert_eq!(
            leases.addresses("host-b"),
            vec![
                address("192.168.1.12"),
                address("2001:db8::12"),
                address("2001:db8::13")
            ]
        );
    }

    #[test]
    fn isc_leases_only_count_while_active() {
        let mut leases = Leases::default();
        leases.parse(
            "dhcpd.leases",
            "lease 192.168.1.20 {\n  hardware ethernet 00:11:22:33:44:66;\n  client-hostname \"host-c\";\n  binding state active;\n}\n\
             lease 192.168.1.21 {\n  hardware ethernet 00:11:22:33:44:67;\n  binding state free;\n}\n",
        );
        assert_eq!(
            leases.mac(address("192.168.1.20")),
            Some(mac("00:11:22:33:44:66"))
        );
        assert_eq!(leases.hostname(address("192.168.1.20")), Some("host-c"));
        assert_eq!(leases.mac(address("192.168.1.21")), None);
    }

    #[test]
    fn a_kea_ipv4_lease_is_read_by_its_state() {
        let mut leases = Leases::default();
        leases.parse(
            "kea-leases4.csv",
            "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state\n\
             192.168.1.30,00:11:22:33:44:77,,3600,1700000000,1,0,0,host-d,0\n\
             192.168.1.31,00:11:22:33:44:78,,3600,1700000000,1,0,0,,1\n",
        );
        assert_eq!(
            leases.mac(address("192.168.1.30")),
            Some(mac("00:11:22:33:44:77"))
        );
        assert_eq!(leases.hostname(address("192.168.1.30")), Some("host-d"));
        assert_eq!(
            leases.mac(address("192.168.1.31")),
            None,
            "state 1 is a declined lease"
        );
    }

    #[test]
    fn a_kea_ipv6_lease_takes_its_mac_from_the_duid_when_the_column_is_empty() {
        let mut leases = Leases::default();
        let mut fields = vec![""; 14];
        fields[0] = "2001:db8::30";
        fields[1] = "00:01:00:01:11:22:33:44:02:00:00:00:00:0a";
        fields[11] = "host-e";
        fields[13] = "0";
        leases.parse(
            "kea-leases6.csv",
            &format!("header\n{}\n", fields.join(",")),
        );
        assert_eq!(
            leases.mac(address("2001:db8::30")),
            Some(mac("02:00:00:00:00:0a"))
        );
        assert_eq!(leases.hostname(address("2001:db8::30")), Some("host-e"));
    }

    #[test]
    fn a_bootpd_lease_is_read_from_its_block() {
        let mut leases = Leases::default();
        leases.parse(
            "dhcpd_leases",
            "{\n name=host-f\n ip_address=192.168.1.40\n hw_address=1,0:11:22:33:44:79\n lease=0x0\n}\n\
             {\n name=host-g\n ip_address=192.168.1.41\n hw_address=1,0:11:22:33:44:7a\n lease=0x1\n}\n",
        );
        assert_eq!(
            leases.mac(address("192.168.1.40")),
            Some(mac("00:11:22:33:44:79"))
        );
        assert_eq!(leases.hostname(address("192.168.1.40")), Some("host-f"));
        assert_eq!(
            leases.mac(address("192.168.1.41")),
            None,
            "an expired lease"
        );
    }

    #[test]
    fn a_hostname_finds_the_other_addresses_of_its_mac() {
        let mut leases = Leases::default();
        leases.parse(
            "leases",
            "0 2:0:0:0:0:1 192.168.1.50 host-h *\n0 2:0:0:0:0:1 192.168.1.51 * *\n",
        );
        assert_eq!(
            leases.addresses("HOST-H."),
            vec![address("192.168.1.50"), address("192.168.1.51")]
        );
        assert_eq!(leases.addresses(""), Vec::<IpAddr>::new());
    }

    #[test]
    fn a_mac_is_read_with_or_without_leading_zeros() {
        assert_eq!(
            parse_mac("0:11:22:33:44:55"),
            Some([0, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
        assert_eq!(parse_mac("00:11:22:33:44"), None);
        assert_eq!(parse_mac("00:11:22:33:44:55:66"), None);
        assert_eq!(parse_mac("00-11-22-33-44-55"), None);
        assert_eq!(parse_mac("00:11:22:33:44:zz"), None);
    }

    #[test]
    fn a_duid_carries_a_mac_only_for_ethernet() {
        assert_eq!(
            parse_duid("0001000111223344020000000009"),
            Some(mac("02:00:00:00:00:09"))
        );
        assert_eq!(
            parse_duid("0003000102000000000b"),
            Some(mac("02:00:00:00:00:0b"))
        );
        assert_eq!(
            parse_duid("0002000011223344"),
            None,
            "hardware type 0 is not Ethernet"
        );
        assert_eq!(parse_duid("0009"), None);
        assert_eq!(parse_duid("0"), None);
    }

    #[test]
    fn an_eui64_address_embeds_its_mac() {
        let address: Ipv6Addr = "fe80::0211:22ff:fe33:4455".parse().unwrap();
        assert_eq!(mac_from_eui64(address), Some(mac("00:11:22:33:44:55")));
        let address: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(mac_from_eui64(address), None);
    }
}
