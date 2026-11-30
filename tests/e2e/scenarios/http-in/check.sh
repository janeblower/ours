# An HTTP proxy inbound with Basic authentication, and a second client container reaching it by
# an `http` outbound: tcp and https-like CONNECT through the proxy, refused without credentials.

# The in-process check: the client's default route is the gateway, so this only passes through
# the inbound when curl is pointed at it explicitly, which it is.
expect "tcp through the proxy" ok client curl -fsS --max-time 5 --proxy http://user:pass@10.200.1.254:7895 http://203.0.113.10:8080/
# This scenario has no tproxy inbound, so the client reaches the target only through the proxy:
# both the body and its expected hash are fetched through it.
expect "tcp 8 MiB intact" ok client sh -c \
	'[ "$(curl -fsS --max-time 20 --proxy http://user:pass@10.200.1.254:7895 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1)" = "$(curl -fsS --max-time 5 --proxy http://user:pass@10.200.1.254:7895 http://203.0.113.10:8080/big.sha256)" ] && echo ok'
expect "CONNECT tunnel" ok client curl -fsS --max-time 5 --proxy http://user:pass@10.200.1.254:7895 --proxytunnel http://203.0.113.10:8080/
expect "no credentials refused" failed client sh -c \
	'curl -fsS --max-time 5 --proxy http://10.200.1.254:7895 http://203.0.113.10:8080/ 2>/dev/null || echo failed'
expect "wrong credentials refused" failed client sh -c \
	'curl -fsS --max-time 5 --proxy http://user:wrong@10.200.1.254:7895 http://203.0.113.10:8080/ 2>/dev/null || echo failed'
