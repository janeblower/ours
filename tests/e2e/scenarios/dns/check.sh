# DNS: queries to any server are hijacked over UDP and TCP and answered by the DNS rules, a fake
# address routes by its domain, and domains are looked up for direct connections and for
# `resolve`. The same configuration runs on sing-box, so both must answer alike.

ask() {
	echo "python3 /e2e/bin/dns.py query 192.0.2.53 $*"
}

expect "hijacked over UDP" 203.0.113.10 client sh -c "$(ask www.target.example)"
expect "hijacked over TCP" 203.0.113.10 client sh -c "$(ask www.target.example tcp)"
expect "an error from the server passes" NXDOMAIN client sh -c "$(ask nx.example)"
expect "reject refuses" REFUSED client sh -c "$(ask blocked.example)"
expect "a fixed answer from hosts" 192.0.2.1 client sh -c "$(ask fixed.example)"
expect "a fake address" 198.18.0.2 client sh -c "$(ask www.fake.example)"
expect "the same domain keeps it" 198.18.0.2 client sh -c "$(ask www.fake.example tcp)"
expect "the fake address routes by its domain" ok client sh -c "curl -fsS --max-time 3 http://198.18.0.2:8080/ || echo failed"
expect_log "the domain behind it" proxy "found fakeip domain: www.fake.example"
# The hop answers from the domain's real address; the client must still hear its fake one.
expect "a UDP answer comes from the fake address" 198.18.0.3 client sh -c \
	"python3 /e2e/bin/udp_options.py raw \$($(ask udp.fake.example)) 9001 128 2>&1 | tail -n 1"
expect "a rewritten TTL holds for a fake address" ttl=42 client sh -c "$(ask ttl.fake.example ttl)"
expect "direct looks the domain up" ok client sh -c "curl -fsS --max-time 3 http://203.0.113.10:8081/ || echo failed"
expect "resolve feeds the address rules" failed client sh -c "curl -fsS --max-time 3 http://203.0.113.10:8082/ 2>/dev/null || echo failed"
