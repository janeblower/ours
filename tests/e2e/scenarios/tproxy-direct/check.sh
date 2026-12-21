# TCP and UDP from the client reach the target through the tproxy inbound and a direct outbound.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "udp" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect "udp flow of 3 packets" "one two three" client sh -c \
	'for word in one two three; do echo $word; sleep 0.2; done | socat -T1 - UDP4:203.0.113.10:9000 | paste -sd " "'
expect_log "proxy saw tcp" proxy 203.0.113.10:8080
expect_log "proxy saw udp" proxy 203.0.113.10:9000

expect "UDP burst boundaries, 1/8 clients" verified client python3 /e2e/bin/udp_batch.py client 203.0.113.10 9001
expect_udp_start "UDP flow start, 8 clients"
