# Hysteria2 with what the base scenario leaves out: Gecko cuts the handshake into padded
# chunks, each side tunes BBR by a profile and reports Brutal's ack rate, the client opts out of
# parroting Chrome, and the server masquerades as a directory. The masquerade answers HTTP/3,
# which no tool here speaks; it is checked by the crate's tests.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect "udp flow of 3 packets" "one two three" client sh -c \
	'for word in one two three; do echo $word; sleep 0.2; done | socat -T1 - UDP4:203.0.113.10:9000 | paste -sd " "'
expect_log "the hysteria2 inbound took it" proxy "inbound/hysteria2[hysteria2-in]: [user] inbound connection to 203.0.113.10:8080"
expect_log "the server reports Brutal" proxy "inbound/hysteria2[hysteria2-in]: [brutal] "
expect_log "the client reports Brutal" proxy "outbound/hysteria2[proxy]: [brutal] "
