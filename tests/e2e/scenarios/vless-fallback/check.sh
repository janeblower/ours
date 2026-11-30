# VLESS with fallbacks, as Xray has them: a TLS client that speaks no VLESS meets the site behind
# the inbound, chosen by the server name it asked for, the ALPN TLS agreed on and the path of its
# request, with a PROXY header in front where the rule asks for one; VLESS itself still gets
# through. The reference is PROXY=xray: sing-box has no VLESS fallbacks. The default is the
# target's HTTP server; servers started here answer the h2 and /ws rules with their names and
# echo for the name's rule.

if [ "$PROXY" = sing-box ]; then
	echo "  skip (sing-box has no VLESS fallbacks; the reference is PROXY=xray)"
	return 0
fi

for rule in 8081:h2 8082:ws 8083:echo; do
	docker compose -p "$project" exec -d target python3 /e2e/bin/answer.py 203.0.113.10 ${rule%:*} ${rule#*:}
done
sleep 0.5

expect "vless still gets through" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "a prober without ALPN meets the default site" ok client python3 /e2e/bin/tls_probe.py 10.200.1.254 8443 example.com - \
	'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'
expect "an h2 prober meets the h2 rule" h2 client python3 /e2e/bin/tls_probe.py 10.200.1.254 8443 example.com h2 \
	'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'
expect "a request for /ws meets the path rule" ws client python3 /e2e/bin/tls_probe.py 10.200.1.254 8443 example.com http/1.1 \
	'GET /ws?ed=2048 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'
expect "another path meets the default site" ok client python3 /e2e/bin/tls_probe.py 10.200.1.254 8443 example.com http/1.1 \
	'GET /index.html HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'
expect "the name's rule writes a PROXY header first" 1 client sh -c \
	"python3 /e2e/bin/tls_probe.py 10.200.1.254 8443 www.site.example http/1.1 'GET / HTTP/1.1\r\nHost: www.site.example\r\n\r\n' | grep -c '^PROXY TCP4 10.200.1.10 10.200.1.254 [0-9]* 8443\\\\r\\\\nGET / HTTP/1.1'"
