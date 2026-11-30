# Shadowsocks 2022 with sing-mux (smux): the client's traffic is taken by tproxy and carried as
# streams of a multiplexed session through the shadowsocks outbound to the shadowsocks inbound in
# the same process, then to the target through direct. The same configuration runs on sing-box.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "server speaks first" banner client sh -c 'sleep 2 | socat -T3 - TCP4:203.0.113.10:2222'
expect "udp" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect "udp flow of 3 packets" "one two three" client sh -c \
	'for word in one two three; do echo $word; sleep 0.2; done | socat -T1 - UDP4:203.0.113.10:9000 | paste -sd " "'
expect "tcp again on the kept session" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect_log "the inbound took a multiplexed stream" proxy "inbound/shadowsocks[ss-in]: inbound multiplex connection to 203.0.113.10:8080"
expect_log "and a multiplexed packet stream" proxy "inbound/shadowsocks[ss-in]: inbound multiplex packet connection"
