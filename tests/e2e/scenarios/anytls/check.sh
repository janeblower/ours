# AnyTLS server and client: the client's traffic is taken by tproxy, sent through the anytls
# outbound over TLS to an anytls inbound in the same process, and from there to the target
# through direct. The server's padding scheme differs from the client's default, so the first
# session also carries the scheme update. The same configuration runs on sing-box.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "server speaks first" banner client sh -c 'sleep 2 | socat -T3 - TCP4:203.0.113.10:2222'
expect "tcp again, on the kept session" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "udp" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect "8 parallel downloads intact" 8 client sh -c \
	'sum=$(curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256); for i in 1 2 3 4 5 6 7 8; do (curl -fsS --max-time 30 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1) & done | grep -c "$sum"'
expect "udp flow of 3 packets" "one two three" client sh -c \
	'for word in one two three; do echo $word; sleep 0.2; done | socat -T1 - UDP4:203.0.113.10:9000 | paste -sd " "'
expect_log "the anytls inbound took it" proxy "inbound/anytls[anytls-in]: [user] inbound connection to 203.0.113.10:8080"

expect "a non-TLS client is refused" refused client sh -c \
	'printf "not a TLS record" | timeout 5 socat -T3 - TCP4:10.200.1.254:8443 2>/dev/null | grep -q "HTTP/1.1 200" && echo answered || echo refused'

expect "UDP burst boundaries, 1/8 clients" verified client python3 /e2e/bin/udp_batch.py client 203.0.113.10 9001
expect_udp_start "UDP flow start, 8 clients"
# No password in the first read, or the password of no user, is no client's: it gets what Caddy
# answers, then close_notify and FIN. sing-box resets it: an intended difference.
if [ "$PROXY" = ours ]; then
	expect "a GET inside TLS" "HTTP/1.1 200 OK close_notify fin" client python3 /e2e/bin/tls_close.py 10.200.1.254 8443 example.com get-close
	expect "a line of garbage inside TLS" "HTTP/1.1 400 Bad Request close_notify fin" client python3 /e2e/bin/tls_close.py 10.200.1.254 8443 example.com line:100
else
	echo "  skip (a refused client answered as Caddy answers is ours; sing-box resets it)"
fi
