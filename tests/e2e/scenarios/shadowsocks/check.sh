# Shadowsocks server and client, 2022-blake3-aes-128-gcm: the client's traffic is taken by
# tproxy, sent through the shadowsocks outbound to a shadowsocks inbound in the same process,
# and from there to the target through direct. The second hop is on loopback, so both halves
# are the implementation under test. The same configuration runs on sing-box, so both must
# decide alike.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "server speaks first" banner client sh -c 'sleep 2 | socat -T3 - TCP4:203.0.113.10:2222'
expect "udp" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect "udp flow of 3 packets" "one two three" client sh -c \
	'for word in one two three; do echo $word; sleep 0.2; done | socat -T1 - UDP4:203.0.113.10:9000 | paste -sd " "'
expect_log "tcp went through the shadowsocks outbound" proxy "outbound/shadowsocks[proxy]: outbound connection to 203.0.113.10:8080"
expect_log "the shadowsocks inbound took it" proxy "inbound/shadowsocks[ss-in]: inbound connection to 203.0.113.10:8080"
expect_log "udp went through the shadowsocks outbound" proxy "outbound/shadowsocks[proxy]: outbound packet connection to 203.0.113.10:9000"

# 2022 has no plaintext header of its own: a client that sends garbage is dropped at the AEAD
# check rather than answered, so the target never sees a connection. The same bytes sent
# through the tproxy path reach the target, which is what makes this a check of the inbound.
# sing-box resets at once; ours closes at the first-request deadline, short of the probe's 3 s.
expect "garbage is dropped" closed client python3 /e2e/bin/probe.py stream 10.200.1.254 8388 00010203
expect "a whole header of garbage is dropped" closed client python3 /e2e/bin/probe.py stream 10.200.1.254 8388 "$(printf '5a%.0s' $(seq 64))"

expect "UDP burst boundaries, 1/8 clients" verified client python3 /e2e/bin/udp_batch.py client 203.0.113.10 9001
expect_udp_start "UDP flow start, 8 clients"
