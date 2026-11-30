# Trojan with fallbacks: a TLS client that speaks no Trojan meets the site behind the inbound,
# chosen by the ALPN TLS agreed on; Trojan itself still gets through. The default is the
# target's HTTP server, the h2 rule a server started here that answers "h2". sing-box writes
# them as `fallback` and `fallback_for_alpn`, ours as `fallbacks`.

docker compose -p "$project" exec -d target python3 /e2e/bin/answer.py 203.0.113.10 8081 h2
sleep 0.5
request='GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'

expect "trojan still gets through" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect_log "the trojan inbound took it" proxy "inbound/trojan[trojan-in]: [user] inbound connection to 203.0.113.10:8080"
expect "a prober without ALPN meets the default site" ok client python3 /e2e/bin/tls_probe.py 10.200.1.254 8443 example.com - "$request"
expect_log "the default fallback is logged" proxy "inbound/trojan[trojan-in]: fallback connection to 203.0.113.10:8080"
expect "an h2 prober meets the h2 fallback" h2 client python3 /e2e/bin/tls_probe.py 10.200.1.254 8443 example.com h2 "$request"
expect_log "the h2 fallback is logged" proxy "inbound/trojan[trojan-in]: fallback connection to 203.0.113.10:8081"
