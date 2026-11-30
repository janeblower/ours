# HTTP CONNECT server and client: the client's traffic is taken by tproxy, sent through the
# http outbound to an http inbound in the same process, and from there to the target through
# direct. The second hop is on loopback, so both halves are the implementation under test.
# HTTP proxies carry TCP only, which is why this scenario checks no UDP.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "server speaks first" banner client sh -c 'sleep 2 | socat -T3 - TCP4:203.0.113.10:2222'
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect_log "tcp went through the http outbound" proxy "outbound/http[proxy]: outbound connection to 203.0.113.10:8080"
expect_log "the http inbound took it" proxy "inbound/http[http-in]: [u] inbound connection to 203.0.113.10:8080"

# The same inbound, asked by an http client of the client container: authentication over
# CONNECT, by address and by name.
expect "connect authenticates" ok client sh -c \
	'curl -fsS --max-time 5 -x http://u:p@10.200.1.254:1080 http://203.0.113.10:8080/'
expect "connect by host name" ok client sh -c \
	'curl -fsS --max-time 5 -x http://u:p@10.200.1.254:1080 http://www.target.example:8080/'
expect "connect refuses without a password" failed client sh -c \
	'curl -fsS --max-time 5 -x http://10.200.1.254:1080 http://203.0.113.10:8080/ 2>/dev/null || echo failed'
