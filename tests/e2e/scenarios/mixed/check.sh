# A mixed inbound: one port that answers HTTP and SOCKS5 clients alike, with the same users.
# The scenario has no tproxy inbound, so the client reaches the target only through the port.

expect "http proxy" ok client curl -fsS --max-time 5 --proxy http://user:pass@10.200.1.254:7895 http://203.0.113.10:8080/
expect "CONNECT tunnel" ok client curl -fsS --max-time 5 --proxy http://user:pass@10.200.1.254:7895 --proxytunnel http://203.0.113.10:8080/
expect "socks5" ok client curl -fsS --max-time 5 --socks5 10.200.1.254:7895 -U user:pass http://203.0.113.10:8080/
expect "tcp 8 MiB intact over socks5" "$(on client curl -fsS --max-time 5 --socks5 10.200.1.254:7895 -U user:pass http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 --socks5 10.200.1.254:7895 -U user:pass http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect "http without credentials refused" failed client sh -c \
	'curl -fsS --max-time 5 --proxy http://10.200.1.254:7895 http://203.0.113.10:8080/ 2>/dev/null || echo failed'
expect "socks5 with a wrong password refused" failed client sh -c \
	'curl -fsS --max-time 5 --socks5 10.200.1.254:7895 -U user:wrong http://203.0.113.10:8080/ 2>/dev/null || echo failed'
