# SOCKS server and client: the client's traffic is taken by tproxy, sent through the socks
# outbound to a socks inbound in the same process, and from there to the target through direct.
# The second hop is on loopback, so both halves are the implementation under test and nothing
# else sits between them. The same configuration runs on sing-box, so both must decide alike.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "server speaks first" banner client sh -c 'sleep 2 | socat -T3 - TCP4:203.0.113.10:2222'
expect "udp" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect "udp flow of 3 packets" "one two three" client sh -c \
	'for word in one two three; do echo $word; sleep 0.2; done | socat -T1 - UDP4:203.0.113.10:9000 | paste -sd " "'

# The outbound and the inbound both log the same connection, with their own tags: the two lines
# together are what proves the traffic took the protocol rather than `direct`.
expect_log "tcp went through the socks outbound" proxy "outbound/socks[proxy]: outbound connection to 203.0.113.10:8080"
expect_log "the socks inbound took it" proxy "inbound/socks[socks-in]: [u] inbound connection to 203.0.113.10:8080"
expect_log "udp went through the socks outbound" proxy "outbound/socks[proxy]: outbound packet connection to 203.0.113.10:9000"

# The same inbound, asked by a socks client of the client container: authentication, by address.
expect "socks5 authenticates" ok client sh -c \
	'curl -fsS --max-time 5 --socks5 10.200.1.254:1080 -U u:p http://203.0.113.10:8080/'
expect "socks5 refuses without a password" failed client sh -c \
	'curl -fsS --max-time 5 --socks5 10.200.1.254:1080 http://203.0.113.10:8080/ 2>/dev/null || echo failed'

# UDP ASSOCIATE, spoken by the scenario's own client: the same echo target as tproxy-direct.
expect "socks5 udp associate" echoed client python3 /e2e/bin/socks5udp.py 10.200.1.254 1080 u p 203.0.113.10 9000 70696e67

# ours closes a connection that sends no request within `listener.first_request.timeout`, as
# Xray and nginx do; sing-box keeps it, so this is ours's alone.
if [ "$PROXY" = ours ]; then
	expect "a silent client is closed after the first request timeout" closed client python3 -c '
import socket, time
s = socket.create_connection(("10.200.1.254", 1080))
start = time.time()
s.settimeout(10)
try:
    data = s.recv(1)
except OSError as error:
    data = error
took = time.time() - start
print("closed" if data in (b"",) and 1.5 < took < 4 else "%r after %.1fs" % (data, took))'
fi
