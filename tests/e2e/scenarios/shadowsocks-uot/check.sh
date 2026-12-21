# Shadowsocks 2022 with UDP over TCP (version 2): the client's UDP is taken by tproxy and carried
# in a TCP stream to the UoT address through the shadowsocks outbound, then from the inbound in
# the same process to the target through direct. The same configuration runs on sing-box.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "udp" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
expect "udp flow of 3 packets" "one two three" client sh -c \
	'for word in one two three; do echo $word; sleep 0.2; done | socat -T1 - UDP4:203.0.113.10:9000 | paste -sd " "'
expect "UDP burst boundaries, 1/8 clients" verified client python3 /e2e/bin/udp_batch.py client 203.0.113.10 9001
expect_udp_start "UDP flow start, 8 clients"
expect_log "udp reached the inbound as UoT" proxy "inbound/shadowsocks[ss-in]: inbound connection to sp.v2.udp-over-tcp.arpa"
