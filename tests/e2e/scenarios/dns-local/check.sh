# The `local` server ahead of the system's resolvers: the hosts file, the neighbours a
# `neighbor_domain` names and mDNS for the link-local zones; and an `mdns` server of its own.
#
# The leases name nas, whose address is not on the link, and phone, under the client's MAC: phone
# answers at its leased address and at the client's, which the neighbour table ties to that MAC.
# The MAC is Docker's choice, so phone's lease is written once it is known; both read it again.
# sing-box collects mDNS answers until the DNS timeout (10s), hence the longer wait for those.

ask() {
	echo "python3 /e2e/bin/dns.py query 192.0.2.53 $* | tr ' ' '\n' | sort | xargs"
}

mac=$(on client cat /sys/class/net/lan0/address)
on proxy sh -c "echo '0 $mac 10.200.1.99 phone *' >>/run/proxy/dhcp.leases"
on client sh -c 'python3 /e2e/bin/dns.py mdns printer.local=10.200.1.10 scanner.mdns-only=10.200.1.11 >/dev/null 2>&1 &'
expect "the hosts file answers" 127.0.0.1 client sh -c "$(ask localhost)"
expect "a leased neighbour" 10.200.1.77 client sh -c "$(ask nas.lan)"
expect "a neighbour by its MAC too" "10.200.1.10 10.200.1.99" client sh -c "$(ask phone.lan)"
expect "two labels are not a neighbour" NXDOMAIN client sh -c "$(ask a.nas.lan)"
expect "mDNS for .local" 10.200.1.10 client sh -c "DNS_TIMEOUT=15 $(ask printer.local)"
expect "an mdns server" 10.200.1.11 client sh -c "DNS_TIMEOUT=15 $(ask scanner.mdns-only)"
