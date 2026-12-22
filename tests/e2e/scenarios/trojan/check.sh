# Trojan server and client: the client's traffic is taken by tproxy, sent through the trojan
# outbound over TLS to a trojan inbound in the same process, and from there to the target
# through direct. The second hop is on loopback, so both halves are the implementation under
# test; the server's certificate is the test one, which names example.com and 127.0.0.1, and
# the client trusts it by path. The same configuration runs on sing-box, so both must decide
# alike.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "server speaks first" banner client sh -c 'sleep 2 | socat -T3 - TCP4:203.0.113.10:2222'
expect "udp" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect "udp flow of 3 packets" "one two three" client sh -c \
	'for word in one two three; do echo $word; sleep 0.2; done | socat -T1 - UDP4:203.0.113.10:9000 | paste -sd " "'
expect_log "tcp went through the trojan outbound" proxy "outbound/trojan[proxy]: outbound connection to 203.0.113.10:8080"
expect_log "the trojan inbound took it" proxy "inbound/trojan[trojan-in]: [user] inbound connection to 203.0.113.10:8080"
expect_log "udp went through the trojan outbound" proxy "outbound/trojan[proxy]: outbound packet connection to 203.0.113.10:9000"

# The TLS in front of the inbound is a real one: plain bytes sent to the port end the
# connection at the handshake rather than being answered, which is what distinguishes trojan
# from a plain proxy.
# The bytes are "not a TLS record". ours ends the connection; sing-box in front of a transport
# (ws, grpc, http, httpupgrade) leaves it open: neither answers.
if [ "$PROXY" = ours ]; then
	expect "a non-TLS client is refused" refused client python3 /e2e/bin/probe.py refused 10.200.1.254 8443 \
		6e6f74206120544c53207265636f7264
else
	expect "a non-TLS client is not answered" yes client sh -c \
		'case $(python3 /e2e/bin/probe.py refused 10.200.1.254 8443 6e6f74206120544c53207265636f7264) in refused | open) echo yes ;; *) echo no ;; esac'
fi

# What is no client of the inbound gets what Caddy answers on a host it serves no site for, and
# the connection ends with close_notify and FIN, over TLS 1.3 and 1.2. sing-box answers nothing
# and resets: an intended difference (docs/architecture/differences/protocols.md).
if [ "$SCENARIO" = trojan ] && [ "$PROXY" != ours ]; then
	echo "  skip (a refused client answered as Caddy answers is ours; sing-box resets it)"
elif [ "$SCENARIO" = trojan ]; then
	expect "a GET inside TLS is answered and kept" "HTTP/1.1 200 OK open" client python3 /e2e/bin/tls_close.py 10.200.1.254 8443 example.com get
	for version in 1.3 1.2; do
		tls=
		[ $version = 1.2 ] && tls=--tls12
		expect "a GET asking to close, TLS $version" "HTTP/1.1 200 OK close_notify fin" client python3 /e2e/bin/tls_close.py 10.200.1.254 8443 example.com get-close $tls
		expect "a line of garbage, TLS $version" "HTTP/1.1 400 Bad Request close_notify fin" client python3 /e2e/bin/tls_close.py 10.200.1.254 8443 example.com line:100 $tls
	done
	expect "garbage with no line end is waited for" "- open" client python3 /e2e/bin/tls_close.py 10.200.1.254 8443 example.com garbage:100
fi

expect "UDP burst boundaries, 1/8 clients" verified client python3 /e2e/bin/udp_batch.py client 203.0.113.10 9001
expect_udp_start "UDP flow start, 8 clients"

# What ours says: the build it is, that probes of the inbound open to other hosts get no real
# site, nothing else to warn of at a plain start, and the proxy server named apart from the
# destination when it refuses or hangs up unanswered.
if [ "$PROXY" = ours ]; then
	expect_log "the log starts with the build" proxy "ours $(on proxy ours version -n) ("
	if [ "$SCENARIO" = trojan ]; then
		expect_log "an open TLS inbound without fallbacks is warned of" proxy \
			"WARN inbound/trojan[trojan-in]: TLS on 0.0.0.0:8443 without \`fallbacks\` or REALITY"
	fi
	if docker compose -p "$project" logs --no-log-prefix proxy 2>&1 | grep " WARN " | grep -qv "without \`fallbacks\` or REALITY"; then
		echo "  FAIL warnings at a plain start: $(docker compose -p "$project" logs --no-log-prefix proxy 2>&1 | grep " WARN " | head -n 3)"
		failed=1
	else
		echo "  ok   no warnings at a plain start"
	fi
fi
# Only this scenario's configuration has the broken outbounds; the transport variants share
# the checks above but not them.
if [ "$PROXY" = ours ] && [ "$SCENARIO" = trojan ]; then
	# A wrong password gets the server's web answer to bytes that are no HTTP, as behind
	# fallbacks to a web server; the client's log names it, and a flow of packets, which cannot
	# carry it, as unanswered.
	expect "a wrong password gets a web server's 400" 400 client \
		curl -sS -o /dev/null -w '%{http_code}' --max-time 5 http://203.0.113.10:8090/
	on client curl -sS --max-time 5 http://203.0.113.10:8091/ >/dev/null 2>&1 || true
	on client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:8090' >/dev/null 2>&1 || true
	expect_log "the refusing server is named" proxy \
		"outbound/trojan[refused]: open connection to 203.0.113.10:8091 via server 127.0.0.1:8444: "
	expect_log "a wrong password is told for tcp" proxy \
		"outbound/trojan[bad-password]: connection to 203.0.113.10:8090 via server 127.0.0.1:8443: got a web server's HTTP 400: wrong credentials or not a trojan server"
	expect_log "a wrong password is told for udp" proxy \
		"outbound/trojan[bad-password]: packet connection to 203.0.113.10:8090 via server 127.0.0.1:8443 closed before any reply"
	# The server's side of it: a refused client is not an error of the server.
	expect_log "the server logs the refused client at info" proxy " INFO inbound/trojan[trojan-in]: process connection from "
	if docker compose -p "$project" logs --no-log-prefix proxy 2>&1 | grep -q "ERROR inbound/trojan\[trojan-in\]"; then
		echo "  FAIL a refused client is an error: $(docker compose -p "$project" logs --no-log-prefix proxy 2>&1 | grep "ERROR inbound/trojan" | head -n 1)"
		failed=1
	else
		echo "  ok   a refused client is not an error"
	fi
	expect_log "the user is on the line with the connection's id" proxy "inbound/trojan[trojan-in]: [user] inbound connection from "
fi
if [ "$PROXY" = ours ] && [ "$SCENARIO" = trojan-grpc ]; then
	on client curl -sS --max-time 5 http://203.0.113.10:8092/ >/dev/null 2>&1 || true
	expect_log "a gRPC status of the server is an error" proxy \
		"outbound/trojan[wrong-service]: connection to 203.0.113.10:8092 via server 127.0.0.1:8443 failed: gRPC status 12: "
fi
